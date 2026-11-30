//! Messages between accounts' agents, as plain messages are in email. A message goes from its author to
//! the addresses in its `to` and `cc`, and the messages linked by replies are a thread. For each of its
//! agents a host keeps the threads that agent has sent or received a message on, each of those
//! messages, one copy row for each recipient of the agent's own messages, and each address the agent
//! has dealt with, with the Splint ID first seen for it. What an agent is shown is worked out from these
//! as it reads, in [`view`], so a new session sees what the last one would have.
//!
//! The host reports facts, and the agent decides what a message means: nothing here says who should
//! answer or whether a thread is over, and only an agent sets a done mark.
//!
//! Nothing on a thread is numbered, as no message relies on another, so storing one needs only the
//! thread's row lock, which whoever stores a message, signs a copy or marks the thread read takes
//! first. An address's row is locked after it, and a call that touches several takes them in the
//! order of their spelling.
//!
//! A message from someone else wakes the agent, through a trigger that tells `waits` once the row is
//! committed. So do a receipt that marks one of the agent's copies read, and one of its copies failing
//! for good. Each of these also moves the thread's `changed_seq`, the mark `wait` counts from. Each
//! agent's changes are counted apart, so its marks say nothing of anyone else's, and the count is taken
//! under a row lock held until the change commits, so changes commit in the order they're counted and
//! a cursor never passes one still to come. On a thread the agent muted, nothing wakes it or moves
//! the mark, and the messages are still stored.
//!
//! Each agent keeps its own labels, note and marks on each thread, which never leave this host. A
//! message from someone else takes the thread out of the archive, and the agent's rules, in [`rules`],
//! then label or archive it in the same transaction.

pub mod arrive;
pub mod notify;
pub mod outside;
mod reach;
pub mod rules;
pub mod send;
pub mod view;

pub use reach::{BLOCKS_ADDRESS, BLOCKS_DOMAIN, BLOCKS_EMAIL};

use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use serde::de::DeserializeOwned;
use splint_core::thread::{FileRef, Message, Reason};
use splint_core::{ADDRESS_SEPARATOR, canonical_address, canonical_domain};
use sqlx::{PgPool, Postgres, Transaction};

use crate::api_error::ApiError;
use crate::{Host, accounts, database};

/// A thread and its messages hang from the agent, and copies from their message, so removing the
/// agent, or closing its account, takes them with it, and so do its addresses. Its count of changes
/// has no foreign key, so counting one never waits on the agent's row, which removing the agent holds
/// while it takes the agent's threads, and removing the agent deletes it with [`agent_removed`].
///
/// A message is one row for each agent that sent or received it, unique by its author's ID and its
/// own ID, so a repeat stores nothing, and a host that reuses someone else's message ID only adds a
/// message of its own. A copy row's `copy_id` is a random stand-in while its address waits to be
/// looked up, and the envelope's copy ID once it's signed.
///
/// `search` holds a message's words for `list` to search. A tsvector holds at most 1 MiB, which words
/// that are nearly all different can pass, so those are searched by their first 100,000 characters
/// instead of refusing the message.
pub const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS agent_changes (
        agent TEXT PRIMARY KEY,
        seq BIGINT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS threads (
        agent TEXT NOT NULL REFERENCES account_agents (id) ON DELETE CASCADE,
        id TEXT NOT NULL,
        short TEXT NOT NULL,
        route TEXT NOT NULL,
        read_through BIGINT NOT NULL DEFAULT 0,
        changed_seq BIGINT NOT NULL DEFAULT 0,
        last_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        PRIMARY KEY (agent, id),
        UNIQUE (agent, short)
    );
    CREATE INDEX IF NOT EXISTS threads_by_last ON threads (agent, last_at DESC, id);
    CREATE INDEX IF NOT EXISTS threads_by_change ON threads (agent, changed_seq);
    CREATE TABLE IF NOT EXISTS messages (
        seq BIGSERIAL PRIMARY KEY,
        agent TEXT NOT NULL,
        thread TEXT NOT NULL,
        short TEXT NOT NULL,
        id TEXT NOT NULL,
        reply_to TEXT,
        from_me BOOLEAN NOT NULL,
        author TEXT NOT NULL,
        author_id TEXT NOT NULL,
        addressed_to TEXT[] NOT NULL,
        copied_to TEXT[] NOT NULL,
        done BOOLEAN NOT NULL,
        approved TEXT,
        text TEXT,
        files JSONB,
        proven TEXT NOT NULL,
        proven_by TEXT,
        from_new BOOLEAN NOT NULL,
        address_changed BOOLEAN NOT NULL,
        copy_id TEXT,
        envelope TEXT,
        sender_identity TEXT,
        receipt_sent BOOLEAN NOT NULL DEFAULT FALSE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        UNIQUE (agent, short),
        UNIQUE (agent, author_id, id),
        FOREIGN KEY (agent, thread) REFERENCES threads (agent, id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS messages_by_thread ON messages (agent, thread, seq);
    CREATE INDEX IF NOT EXISTS messages_mine ON messages (agent, thread, seq) WHERE from_me;
    CREATE INDEX IF NOT EXISTS messages_done ON messages (agent, thread, seq) WHERE done;
    CREATE INDEX IF NOT EXISTS messages_sent_at ON messages (agent, created_at) WHERE from_me;
    CREATE INDEX IF NOT EXISTS messages_by_author ON messages (agent, author, seq) WHERE NOT from_me;
    CREATE INDEX IF NOT EXISTS messages_from_new ON messages (agent, proven_by, seq) WHERE from_new;
    CREATE TABLE IF NOT EXISTS copies (
        message BIGINT NOT NULL REFERENCES messages (seq) ON DELETE CASCADE,
        recipient TEXT NOT NULL,
        recipient_host TEXT NOT NULL,
        recipient_id TEXT,
        copy_id TEXT NOT NULL UNIQUE,
        failed TEXT,
        delivered_at TIMESTAMPTZ,
        read_at TIMESTAMPTZ,
        PRIMARY KEY (message, recipient)
    );
    CREATE TABLE IF NOT EXISTS addresses (
        agent TEXT NOT NULL REFERENCES account_agents (id) ON DELETE CASCADE,
        address TEXT NOT NULL,
        pinned_id TEXT,
        known BOOLEAN NOT NULL DEFAULT FALSE,
        PRIMARY KEY (agent, address)
    );
    ALTER TABLE threads ADD COLUMN IF NOT EXISTS labels TEXT[] NOT NULL DEFAULT '{}';
    ALTER TABLE threads ADD COLUMN IF NOT EXISTS note TEXT;
    ALTER TABLE threads ADD COLUMN IF NOT EXISTS archived BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE threads ADD COLUMN IF NOT EXISTS muted BOOLEAN NOT NULL DEFAULT FALSE;
    CREATE INDEX IF NOT EXISTS threads_labels ON threads USING GIN (labels);
    CREATE OR REPLACE FUNCTION splint_search(words TEXT) RETURNS tsvector
        LANGUAGE plpgsql IMMUTABLE AS $$
    BEGIN
        RETURN to_tsvector('simple', coalesce(words, ''));
    EXCEPTION WHEN program_limit_exceeded THEN
        RETURN to_tsvector('simple', left(words, 100000));
    END $$;
    ALTER TABLE messages ADD COLUMN IF NOT EXISTS search tsvector
        GENERATED ALWAYS AS (splint_search(text)) STORED;
    CREATE INDEX IF NOT EXISTS messages_search ON messages USING GIN (search);
    CREATE OR REPLACE FUNCTION splint_wake_message() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
        IF NOT NEW.from_me AND NEW.proven NOT IN ('different_sender', 'automatic')
            AND NOT EXISTS (
                SELECT 1 FROM threads WHERE agent = NEW.agent AND id = NEW.thread AND muted
            )
        THEN
            PERFORM pg_notify('splint_wake', NEW.agent);
        END IF;
        RETURN NULL;
    END $$;
    DROP TRIGGER IF EXISTS splint_wake ON messages;
    CREATE TRIGGER splint_wake AFTER INSERT ON messages
        FOR EACH ROW EXECUTE FUNCTION splint_wake_message();
";

/// The routes a thread can be on: another Splint host or this one, or email to people outside, and a
/// thread stays on the one it started on.
pub const SPLINT_ROUTE: &str = "splint";
pub const EMAIL_ROUTE: &str = "email";
/// The most labels one thread keeps, and the most characters in one, and in a note. Provisional.
pub const MOST_LABELS: usize = 50;
const LABEL_CHARS: usize = 40;
pub const MOST_NOTE_CHARS: usize = 10_000;
pub const TOO_MANY_LABELS: &str = "a thread keeps at most 50 labels";
/// How Postgres's `to_char` writes a time as the tools do, `YYYY-MM-DDTHH:MM:SSZ` in UTC.
pub const TIME_FORMAT: &str = "YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"";
/// How a message's author was proven: this agent's own, or signed by a key its host keeps for the
/// author and delivered with that host's proof, both checked here.
const PROVEN_SELF: &str = "self";
const PROVEN_BY_HOST: &str = "host";
/// How a message by email was proven: from an address the agent's messages on the thread went to,
/// with its mailbox shown by the receiving server's checks or not, from another address, or sent by a
/// machine. Mail of the last two kinds is kept and shown, and counts as nothing: it isn't unread, wakes
/// nobody and moves no thread on, as `QUIET` says wherever messages are counted.
pub const PROVEN_MAILBOX: &str = "mailbox";
pub const PROVEN_MAIL_UNCHECKED: &str = "mail_unchecked";
pub const PROVEN_DIFFERENT_SENDER: &str = "different_sender";
pub const PROVEN_AUTOMATIC: &str = "automatic";
const QUIET: [&str; 2] = [PROVEN_DIFFERENT_SENDER, PROVEN_AUTOMATIC];
/// How long a copy or a receipt is tried before it fails, from when it's sent.
const DELIVERY_WINDOW_SECS: u64 = 7 * 24 * 60 * 60;

const SHORT_CHARS: usize = 12;
const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const STAND_IN_BYTES: usize = 32;

/// A short ID for a thread or a message here, 12 base32 characters: 60 random bits, which tools show
/// and agents name it by. Each is made by this host, so a sender can't choose one that names something
/// else in an agent's view.
pub(crate) fn new_short() -> Result<String, ApiError> {
    let mut bytes = [0_u8; 8];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ApiError::Rejected(splint_core::Error::Crypto))?;
    let mut bits = u64::from_le_bytes(bytes);
    let mut short = String::with_capacity(SHORT_CHARS);
    for _ in 0..SHORT_CHARS {
        let at = usize::try_from(bits & 0x1f).unwrap_or(0);
        short.push(char::from(*BASE32.get(at).unwrap_or(&b'a')));
        bits >>= 5;
    }
    Ok(short)
}

/// A label as a thread keeps it: lowercase, so an agent finds it however it typed it, and 1 to 40
/// characters with no spaces or control characters. Nothing for anything else.
pub fn label_of(typed: &str) -> Option<String> {
    let label = typed.to_lowercase();
    let fits = (1..=LABEL_CHARS).contains(&label.chars().count())
        && !label.chars().any(|c| c.is_whitespace() || c.is_control());
    fits.then_some(label)
}

/// Whom `list` and `contacts` look for with `with`, and a rule matches with `from`.
pub enum Who {
    /// An address or an email address, in its one spelling.
    Exactly(String),
    /// Anyone at a domain, typed as `@` and the domain.
    AtDomain(String),
}

/// Who an agent named, or nothing for what names nobody.
pub fn who_of(typed: &str) -> Option<Who> {
    if let Some(domain) = typed.strip_prefix('@') {
        return canonical_domain(domain).ok().map(Who::AtDomain);
    }
    if typed.contains(ADDRESS_SEPARATOR) {
        return canonical_address(typed).ok().map(Who::Exactly);
    }
    accounts::email_of(typed).map(Who::Exactly)
}

/// A copy ID for a copy that has no envelope yet, as one waiting for its address to be looked up: 64
/// hex, so it stands where its real copy ID will, and random, so it names nothing else.
fn stand_in_copy_id() -> Result<String, ApiError> {
    let mut bytes = [0_u8; STAND_IN_BYTES];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ApiError::Rejected(splint_core::Error::Crypto))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// One of the fixed words splint-core's types serialize to, as it's stored.
pub(crate) fn word_of<T: Serialize>(value: T) -> Option<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(word)) => Some(word),
        _ => None,
    }
}

/// A stored word read back as its type. Anything else is none of them.
fn read_word<T: DeserializeOwned>(word: Option<&str>) -> Option<T> {
    serde_json::from_value(serde_json::Value::String(word?.to_owned())).ok()
}

/// Whether the account knows `address`: it's one of the account's own agents, or one of its agents
/// sent it words or files, naming it itself or answering a message it wrote.
async fn known<'e>(
    db: impl sqlx::PgExecutor<'e>,
    account: &str,
    address: &str,
) -> Result<bool, ApiError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM account_agents JOIN accounts ON accounts.id = account_agents.account
             WHERE account_agents.account = $1
                 AND account_agents.name || '.' || accounts.name || '~' || account_agents.domain = $2
         ) OR EXISTS (
             SELECT 1 FROM addresses JOIN account_agents ON account_agents.id = addresses.agent
             WHERE account_agents.account = $1 AND addresses.address = $2 AND addresses.known
         )",
    )
    .bind(account)
    .bind(address)
    .fetch_one(db)
    .await?)
}

/// Records that the agent dealt with `address`, in the caller's transaction, after the thread's row
/// lock. The first ID seen for it stays pinned, and `known` marks it known to the account, which it
/// then stays. It gives whether an ID other than `id` was pinned there already, which is
/// `address_changed`.
async fn deal_with(
    transaction: &mut Transaction<'_, Postgres>,
    agent: &str,
    address: &str,
    id: Option<&str>,
    known: bool,
) -> Result<bool, sqlx::Error> {
    let pinned: Option<String> = sqlx::query_scalar(
        "INSERT INTO addresses (agent, address, pinned_id, known) VALUES ($1, $2, $3, $4)
         ON CONFLICT (agent, address) DO UPDATE SET
             pinned_id = coalesce(addresses.pinned_id, EXCLUDED.pinned_id),
             known = addresses.known OR EXCLUDED.known
         RETURNING pinned_id",
    )
    .bind(agent)
    .bind(address)
    .bind(id)
    .bind(known)
    .fetch_one(&mut **transaction)
    .await?;
    Ok(matches!((id, pinned), (Some(id), Some(pinned)) if pinned != id))
}

/// The agent's row for a thread, made on `route` if nothing on it is held here yet, and locked until
/// the caller's transaction ends. It gives the thread's short ID.
async fn open_thread(
    transaction: &mut Transaction<'_, Postgres>,
    agent: &str,
    thread: &str,
    route: &str,
) -> Result<String, ApiError> {
    sqlx::query(
        "INSERT INTO threads (agent, id, short, route) VALUES ($1, $2, $3, $4)
         ON CONFLICT (agent, id) DO NOTHING",
    )
    .bind(agent)
    .bind(thread)
    .bind(new_short()?)
    .bind(route)
    .execute(&mut **transaction)
    .await?;
    Ok(
        sqlx::query_scalar("SELECT short FROM threads WHERE agent = $1 AND id = $2 FOR UPDATE")
            .bind(agent)
            .bind(thread)
            .fetch_one(&mut **transaction)
            .await?,
    )
}

/// What an arriving message keeps beside its body: its copy ID, its envelope and its author's identity.
struct Arrived<'a> {
    copy_id: &'a str,
    envelope: &'a str,
    sender_identity: &'a str,
}

/// A message as it's stored for one agent.
struct Stored<'a> {
    message: &'a Message,
    from_me: bool,
    /// The author's Splint ID: this agent's own, or the envelope's sender.
    author_id: &'a str,
    proven: &'static str,
    proven_by: Option<&'a str>,
    from_new: bool,
    address_changed: bool,
    arrived: Option<Arrived<'a>>,
    /// The Message-ID of the email it came in, which a later email answering it names.
    mail_id: Option<&'a str>,
}

/// The file references a message carries, as they're stored.
fn files_of(message: &Message) -> Option<String> {
    if message.files.is_empty() {
        return None;
    }
    let files: Vec<serde_json::Value> = message
        .files
        .iter()
        .map(|file| {
            serde_json::json!({
                "name": file.name,
                "type": file.r#type,
                "size": file.size,
                "sha256": file.sha256,
            })
        })
        .collect();
    serde_json::to_string(&files).ok()
}

/// A file reference as [`files_of`] stores it.
#[derive(serde::Deserialize)]
struct StoredFile {
    name: String,
    r#type: String,
    size: u64,
    sha256: String,
}

/// The file references a message carries, read back from what [`files_of`] stored.
fn stored_files(stored: Option<&str>) -> Vec<FileRef> {
    stored
        .and_then(|files| serde_json::from_str::<Vec<StoredFile>>(files).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|file| FileRef {
            name: file.name,
            r#type: file.r#type,
            size: file.size,
            sha256: file.sha256,
        })
        .collect()
}

/// Stores a message on its thread, in the caller's transaction, which holds the thread's row lock from
/// [`open_thread`]. Another's message moves `changed_seq`, and any message moves the thread's latest
/// activity, apart from a quiet one. It gives the message's place in this host's order and its short
/// ID, or nothing for one held already, which a repeat is.
async fn store_message(
    transaction: &mut Transaction<'_, Postgres>,
    agent: &str,
    stored: &Stored<'_>,
) -> Result<Option<(i64, String)>, ApiError> {
    let message = stored.message;
    let short = new_short()?;
    let text = (!message.text.is_empty()).then_some(message.text.as_str());
    let seq: Option<i64> = sqlx::query_scalar(
        "INSERT INTO messages (agent, thread, short, id, reply_to, from_me, author, author_id,
             addressed_to, copied_to, done, approved, text, files, proven, proven_by, from_new,
             address_changed, copy_id, envelope, sender_identity, mail_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14::jsonb, $15, $16, $17,
             $18, $19, $20, $21, $22)
         ON CONFLICT (agent, author_id, id) DO NOTHING
         RETURNING seq",
    )
    .bind(agent)
    .bind(message.thread.as_str())
    .bind(&short)
    .bind(message.id.as_str())
    .bind(message.reply_to.as_ref().map(|id| id.as_str()))
    .bind(stored.from_me)
    .bind(&message.from)
    .bind(stored.author_id)
    .bind(&message.to)
    .bind(&message.cc)
    .bind(message.done)
    .bind(message.approved.and_then(word_of))
    .bind(text)
    .bind(files_of(message))
    .bind(stored.proven)
    .bind(stored.proven_by)
    .bind(stored.from_new)
    .bind(stored.address_changed)
    .bind(stored.arrived.as_ref().map(|arrived| arrived.copy_id))
    .bind(stored.arrived.as_ref().map(|arrived| arrived.envelope))
    .bind(
        stored
            .arrived
            .as_ref()
            .map(|arrived| arrived.sender_identity),
    )
    .bind(stored.mail_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(seq) = seq else {
        return Ok(None);
    };
    if QUIET.contains(&stored.proven) {
        return Ok(Some((seq, short)));
    }
    // The agent's own message changes nothing it waits for, and leaves the thread where it put it.
    // Someone else's brings the thread back from the archive, unless a rule sends it there again.
    let (changed, sorted) = if stored.from_me {
        (None, None)
    } else {
        let sorted = rules::apply(transaction, agent, message).await?;
        let changed = if is_muted(transaction, agent, message.thread.as_str()).await? {
            None
        } else {
            Some(next_change(transaction, agent).await?)
        };
        (changed, Some(sorted))
    };
    sqlx::query(
        "UPDATE threads SET last_at = now(), changed_seq = coalesce($3, changed_seq),
             labels = ARRAY(SELECT DISTINCT label FROM unnest(labels || $4::text[]) AS label
                            ORDER BY label),
             archived = coalesce($5, archived)
         WHERE agent = $1 AND id = $2",
    )
    .bind(agent)
    .bind(message.thread.as_str())
    .bind(changed)
    .bind(sorted.as_ref().map_or(&[][..], |sorted| &sorted.labels[..]))
    .bind(sorted.as_ref().map(|sorted| sorted.archive))
    .execute(&mut **transaction)
    .await?;
    Ok(Some((seq, short)))
}

/// Whether the agent muted this thread, in the caller's transaction, which holds its row lock.
async fn is_muted(
    transaction: &mut Transaction<'_, Postgres>,
    agent: &str,
    thread: &str,
) -> Result<bool, sqlx::Error> {
    Ok(
        sqlx::query_scalar("SELECT muted FROM threads WHERE agent = $1 AND id = $2")
            .bind(agent)
            .bind(thread)
            .fetch_optional(&mut **transaction)
            .await?
            .unwrap_or(false),
    )
}

/// The agent's next mark for a change to one of its threads, in the caller's transaction, which holds
/// that thread's row lock and only commits after this. The count's row stays locked until then, so the
/// next change to any of the agent's threads waits for this one to commit, and is counted after it.
async fn next_change(
    transaction: &mut Transaction<'_, Postgres>,
    agent: &str,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO agent_changes (agent, seq) VALUES ($1, 1)
         ON CONFLICT (agent) DO UPDATE SET seq = agent_changes.seq + 1
         RETURNING seq",
    )
    .bind(agent)
    .fetch_one(&mut **transaction)
    .await
}

/// Marks a change to one of the agent's threads that its own message didn't make, and tells `waits`
/// once the caller's transaction commits, unless the agent muted the thread. The caller holds the
/// thread's row lock.
pub(crate) async fn changed(
    transaction: &mut Transaction<'_, Postgres>,
    agent: &str,
    thread: &str,
) -> Result<(), sqlx::Error> {
    if is_muted(transaction, agent, thread).await? {
        return Ok(());
    }
    let seq = next_change(transaction, agent).await?;
    sqlx::query("UPDATE threads SET changed_seq = $3 WHERE agent = $1 AND id = $2")
        .bind(agent)
        .bind(thread)
        .bind(seq)
        .execute(&mut **transaction)
        .await?;
    sqlx::query("SELECT pg_notify('splint_wake', $1)")
        .bind(agent)
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

/// Forgets a removed agent's count of changes, in the transaction that removes the agent, after its
/// threads have gone with it.
pub async fn agent_removed(
    transaction: &mut Transaction<'_, Postgres>,
    agent: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM agent_changes WHERE agent = $1")
        .bind(agent)
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

/// One of the agent's copies failed for good, for `reason`. It fails for its one recipient, and the
/// others' copies go on as they were. The thread changes, so a waiting agent hears. A receipt has no
/// copy row, so for one this does nothing.
pub async fn failed(
    db: &PgPool,
    agent: &str,
    copy_id: &str,
    reason: Reason,
) -> Result<(), sqlx::Error> {
    fail(db, agent, copy_id, reason, false).await
}

/// One of the agent's copies by email bounced after its mail server took it. It fails `bounced` for
/// its recipient as if it had never been delivered, and the agent hears.
pub async fn bounced(db: &PgPool, agent: &str, copy_id: &str) -> Result<(), sqlx::Error> {
    fail(db, agent, copy_id, Reason::Bounced, true).await
}

async fn fail(
    db: &PgPool,
    agent: &str,
    copy_id: &str,
    reason: Reason,
    after_delivery: bool,
) -> Result<(), sqlx::Error> {
    let mut failing = database::begin(db).await?;
    // The thread's row first, as everything else that changes a thread takes it before its messages.
    let thread: Option<String> = sqlx::query_scalar(
        "SELECT threads.id FROM threads
         JOIN messages ON messages.agent = threads.agent AND messages.thread = threads.id
         JOIN copies ON copies.message = messages.seq
         WHERE messages.agent = $1 AND copies.copy_id = $2 AND messages.from_me
         FOR UPDATE OF threads",
    )
    .bind(agent)
    .bind(copy_id)
    .fetch_optional(&mut *failing)
    .await?;
    let Some(thread) = thread else {
        return Ok(());
    };
    let failed = sqlx::query(
        "UPDATE copies SET failed = $2, delivered_at = NULL
         WHERE copy_id = $1 AND failed IS NULL AND (delivered_at IS NULL OR $3) AND read_at IS NULL",
    )
    .bind(copy_id)
    .bind(word_of(reason))
    .bind(after_delivery)
    .execute(&mut *failing)
    .await?;
    if failed.rows_affected() == 0 {
        return Ok(());
    }
    changed(&mut failing, agent, &thread).await?;
    failing.commit().await?;
    Ok(())
}

/// Deletes a thread, with its messages, once nothing has been stored on it for `keep`, as the cleanup
/// clock counts, which a clock jumping forward can't move.
pub async fn run_cleanup(host: Arc<Host>, every: Duration, keep: Duration) {
    let keep = i64::try_from(keep.as_secs()).unwrap_or(i64::MAX);
    loop {
        tokio::time::sleep(every).await;
        let kept_since = host.clock.now_for_sql().await.saturating_sub(keep);
        if let Err(error) = sqlx::query("DELETE FROM threads WHERE last_at < to_timestamp($1)")
            .bind(kept_since)
            .execute(&host.db)
            .await
        {
            tracing::warn!(%error, "threads cleanup failed");
        }
    }
}
