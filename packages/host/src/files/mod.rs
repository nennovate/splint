//! Files on messages. A message names each file by its name, stated type, size and SHA-256, and
//! carries none of the bytes: the sender's host stores them, and each recipient's host fetches them
//! from the host that delivered the message, with a fetch proof, and checks them before it tells its
//! agent.
//!
//! A host keeps one `files` row for each file an agent holds: one it staged with `attach`, and one
//! for each file on each message it sent or received, which is how `get_file` finds it and what keeps
//! its blob. A message may name only files its sender's agent holds, stored, so knowing a hash never
//! counts as holding the file. A file from someone the account doesn't know stays lazy, only its
//! facts kept, until the agent asks for it or an agent of the account writes on that thread.
//!
//! Splint never opens, runs, renders or converts a file. It reads the first bytes to say what they
//! look like, and every download is sent as an attachment a browser saves without showing.

pub mod fetch;
pub mod routes;
mod sniff;
pub mod store;

pub use sniff::agrees;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sqlx::{Postgres, Transaction};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

use crate::Host;
use crate::api_error::{ApiError, ToolRefusal};
use crate::limits;
use crate::operator::SettingError;

/// A row hangs from its agent, and one on a message from that message, so removing the agent or
/// deleting the thread takes it. `place` is where the message lists it. A link is a token for one
/// file, bound to the sign-in that made it, which stops working when that sign-in is removed.
pub const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS files (
        id TEXT PRIMARY KEY,
        agent TEXT NOT NULL REFERENCES account_agents (id) ON DELETE CASCADE,
        account TEXT NOT NULL,
        thread TEXT,
        message BIGINT REFERENCES messages (seq) ON DELETE CASCADE,
        place INTEGER,
        name TEXT NOT NULL,
        declared_type TEXT NOT NULL,
        looks_like TEXT,
        size BIGINT NOT NULL,
        sha256 TEXT,
        state TEXT NOT NULL,
        failure TEXT,
        from_host TEXT,
        attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt_at TIMESTAMPTZ,
        fetched_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE INDEX IF NOT EXISTS files_by_hash ON files (sha256);
    CREATE INDEX IF NOT EXISTS files_by_message ON files (message);
    CREATE INDEX IF NOT EXISTS files_by_thread ON files (account, thread);
    CREATE INDEX IF NOT EXISTS files_stored ON files (account) WHERE state = 'stored';
    CREATE INDEX IF NOT EXISTS files_due ON files (next_attempt_at) WHERE state = 'fetching';
    CREATE INDEX IF NOT EXISTS files_fetched_from ON files (from_host, fetched_at);
    CREATE TABLE IF NOT EXISTS file_links (
        token_hash TEXT PRIMARY KEY,
        file TEXT NOT NULL REFERENCES files (id) ON DELETE CASCADE,
        sign_in TEXT NOT NULL REFERENCES sign_ins (id) ON DELETE CASCADE,
        purpose TEXT NOT NULL,
        expires_at TIMESTAMPTZ NOT NULL
    );
    CREATE INDEX IF NOT EXISTS file_links_expiry ON file_links (expires_at);
";

pub const FILES_DIR_SETTING: &str = "SPLINT_FILES_DIR";
pub const KEEP_FILES_SETTING: &str = "SPLINT_KEEP_FILES_SECS";
/// How long a file stays after its thread's last activity, unless the operator sets another time.
const KEEP_FILES: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// How long a staged file stays, whether or not its upload came.
pub const KEEP_STAGED_SECS: i64 = 24 * 60 * 60;
/// How long a download link works.
pub const LINK_SECS: i64 = 60 * 60;
/// The largest file `get_file` gives inside its answer. A larger one comes as a link.
pub const INLINE_OUT_BYTES: u64 = 1024 * 1024;
/// The largest file a tool's call may carry as base64, once decoded.
pub const INLINE_IN_BYTES: usize = 4 * 1024 * 1024;
/// Uploads, downloads and fetches at once, for the host and for one sign-in or one other host.
const TRANSFERS_AT_ONCE: usize = 32;
const TRANSFERS_AT_ONCE_EACH: usize = 4;
const TOKEN_BYTES: usize = 32;
const TOKEN_CONTEXT: &[u8] = b"splint file link\0";

/// A file's state, as an agent reads it.
pub const UPLOADING: &str = "uploading";
pub const STORED: &str = "stored";
pub const LAZY: &str = "lazy";
pub const FETCHING: &str = "fetching";
pub const FAILED: &str = "failed";
pub const GONE: &str = "gone";
/// Why a file failed: larger than this host takes, its bytes weren't what the message named, or the
/// delivery window ended first.
pub const TOO_LARGE: &str = "too_large";
pub const REFUSED: &str = "refused";
pub const RAN_OUT: &str = "ran_out";

/// What a link is for.
pub const UPLOAD: &str = "upload";
pub const DOWNLOAD: &str = "download";

/// A host's files: where their bytes are, the transfers going on, and a wake for the fetch worker.
pub struct Files {
    pub blobs: store::Blobs,
    pub transfers: Transfers,
    /// Told when a file turns to fetching, so the worker starts at once.
    pub wake: Notify,
    pub keep: Duration,
}

impl Files {
    pub fn new(dir: PathBuf, keep: Duration) -> Self {
        Self {
            blobs: store::Blobs::at(dir),
            transfers: Transfers::new(),
            wake: Notify::new(),
            keep,
        }
    }
}

/// Where file bytes go: `SPLINT_FILES_DIR`, or a `files` folder beside the host key, inside the folder
/// a host already keeps its state in. And how long files stay, from `SPLINT_KEEP_FILES_SECS`.
pub fn settings(key_file: &Path) -> Result<(PathBuf, Duration), SettingError> {
    let dir = match std::env::var_os(FILES_DIR_SETTING).filter(|dir| !dir.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => key_file
            .parent()
            .map_or_else(|| PathBuf::from("files"), |folder| folder.join("files")),
    };
    let keep = match std::env::var(KEEP_FILES_SETTING) {
        Ok(secs) => Duration::from_secs(
            secs.parse::<u64>()
                .ok()
                .filter(|secs| *secs > 0)
                .ok_or(SettingError::NotSeconds(KEEP_FILES_SETTING))?,
        ),
        Err(_) => KEEP_FILES,
    };
    Ok((dir, keep))
}

/// Transfers at once: a place in all, and one of the few one sign-in or one other host may hold.
pub struct Transfers {
    total: Arc<Semaphore>,
    each: Arc<Mutex<HashMap<String, usize>>>,
}

/// A transfer's places, given back when it ends, however it ends.
pub struct Transfer {
    _total: OwnedSemaphorePermit,
    each: Arc<Mutex<HashMap<String, usize>>>,
    who: String,
}

impl Drop for Transfer {
    fn drop(&mut self) {
        let mut each = self.each.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = each.get_mut(&self.who) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                each.remove(&self.who);
            }
        }
    }
}

impl Transfers {
    fn new() -> Self {
        Self {
            total: Arc::new(Semaphore::new(TRANSFERS_AT_ONCE)),
            each: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Places for one more transfer by `who`, or none when the host or `who` has as many as it may.
    pub fn start(&self, who: &str) -> Option<Transfer> {
        let total = self.total.clone().try_acquire_owned().ok()?;
        let mut each = self.each.lock().unwrap_or_else(PoisonError::into_inner);
        let count = each.entry(who.to_owned()).or_insert(0);
        if *count >= TRANSFERS_AT_ONCE_EACH {
            return None;
        }
        *count += 1;
        Some(Transfer {
            _total: total,
            each: self.each.clone(),
            who: who.to_owned(),
        })
    }
}

/// A new link token, which the agent is shown once, and the hash this host keeps of it.
pub fn new_token() -> Result<(String, String), ApiError> {
    let mut bytes = [0_u8; TOKEN_BYTES];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ApiError::Rejected(splint_core::Error::Crypto))?;
    let token = URL_SAFE_NO_PAD.encode(bytes);
    let hash = token_hash(&token);
    Ok((token, hash))
}

pub fn token_hash(token: &str) -> String {
    digest::digest(&digest::SHA256, &[TOKEN_CONTEXT, token.as_bytes()].concat())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The largest file this host takes now: its operator's limit, and never more than a message may name.
pub fn most_bytes(host: &Host) -> u64 {
    host.limits
        .now()
        .file_bytes
        .min(splint_core::thread::MAX_FILE_BYTES)
}

/// Refuses a new stored file of `size` bytes with this hash for `account` past the stored-bytes limits,
/// in the caller's transaction, which holds the hash's lock. Bytes already stored count once, by hash:
/// for the account, and for the host's disk. Stores take turns from here, so two can't both take the
/// last room.
pub async fn within_storage(
    transaction: &mut Transaction<'_, Postgres>,
    host: &Host,
    account: &str,
    sha256: &str,
    size: u64,
) -> Result<(), ApiError> {
    let limits = host.limits.now();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('splint storage'))")
        .execute(&mut **transaction)
        .await?;
    let (account_used, host_used, here_for_account, here): (i64, i64, bool, bool) =
        sqlx::query_as(
            "SELECT
                 (SELECT coalesce(sum(size), 0)::bigint FROM (SELECT DISTINCT ON (sha256) size
                      FROM files WHERE account = $1 AND state = 'stored') AS a),
                 (SELECT coalesce(sum(size), 0)::bigint FROM (SELECT DISTINCT ON (sha256) size
                      FROM files WHERE state = 'stored') AS h),
                 EXISTS (SELECT 1 FROM files WHERE account = $1 AND sha256 = $2 AND state = 'stored'),
                 EXISTS (SELECT 1 FROM files WHERE sha256 = $2 AND state = 'stored')",
        )
        .bind(account)
        .bind(sha256)
        .fetch_one(&mut **transaction)
        .await?;
    let adds = |used: i64, already: bool| {
        u64::try_from(used)
            .unwrap_or(0)
            .saturating_add(if already { 0 } else { size })
    };
    if adds(account_used, here_for_account) > limits.stored_file_bytes_per_account {
        return Err(ApiError::Tool(ToolRefusal::Full {
            limit: limits::agents_word(limits::STORED_FILE_BYTES_PER_ACCOUNT),
            value: limits.stored_file_bytes_per_account,
        }));
    }
    if adds(host_used, here) > limits.stored_file_bytes {
        return Err(ApiError::Tool(ToolRefusal::Full {
            limit: limits::agents_word(limits::STORED_FILE_BYTES),
            value: limits.stored_file_bytes,
        }));
    }
    Ok(())
}

/// How many stored bytes the account holds, each content once, for `whoami`.
pub async fn stored_by(host: &Host, account: &str) -> Result<i64, ApiError> {
    Ok(sqlx::query_scalar(
        "SELECT coalesce(sum(size), 0)::bigint FROM (SELECT DISTINCT ON (sha256) size
             FROM files WHERE account = $1 AND state = 'stored') AS a",
    )
    .bind(account)
    .fetch_one(&host.db)
    .await?)
}

/// Starts the fetch of an account's lazy files on a thread, in the caller's transaction, as when one
/// of its agents writes there. It gives whether any started, so the worker is woken once it commits.
pub async fn fetch_lazy(
    transaction: &mut Transaction<'_, Postgres>,
    account: &str,
    thread: &str,
) -> Result<bool, sqlx::Error> {
    let started = sqlx::query(
        "UPDATE files SET state = 'fetching', next_attempt_at = now()
         WHERE account = $1 AND thread = $2 AND state = 'lazy'",
    )
    .bind(account)
    .bind(thread)
    .execute(&mut **transaction)
    .await?;
    Ok(started.rows_affected() > 0)
}

/// Every cleanup pass: staged files past a day, expired links, files on threads with no activity for
/// as long as files are kept, which read as gone, and then any blob no stored row uses.
pub async fn run_cleanup(host: Arc<Host>, every: Duration) {
    let keep = i64::try_from(host.files.keep.as_secs()).unwrap_or(i64::MAX);
    loop {
        tokio::time::sleep(every).await;
        let now = host.clock.now_for_sql().await;
        let cleaned = async {
            sqlx::query("DELETE FROM file_links WHERE expires_at < to_timestamp($1)")
                .bind(now)
                .execute(&host.db)
                .await?;
            sqlx::query(
                "DELETE FROM files WHERE message IS NULL AND created_at < to_timestamp($1)",
            )
            .bind(now.saturating_sub(KEEP_STAGED_SECS))
            .execute(&host.db)
            .await?;
            sqlx::query(
                "UPDATE files SET state = 'gone'
                 FROM threads
                 WHERE threads.agent = files.agent AND threads.id = files.thread
                     AND files.state IN ('stored', 'lazy', 'fetching')
                     AND threads.last_at < to_timestamp($1)",
            )
            .bind(now.saturating_sub(keep))
            .execute(&host.db)
            .await?;
            host.files.blobs.sweep(&host.db).await
        };
        // A database error was logged where it happened.
        if cleaned.await.is_err() {
            tracing::warn!("files cleanup failed, and runs again at the next pass");
        }
    }
}
