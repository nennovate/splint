//! Where a host keeps file bytes: one blob for each content, named by its SHA-256, in one folder.
//!
//! Bytes arrive in `tmp/` under a random name, hashed and counted as they come, and the first of them
//! kept to tell their type. Linking is how a files row comes to use a blob: under the hash's lock, in
//! the transaction that writes the row as stored, the staged bytes are renamed into place, or dropped
//! when that blob is here already. Removing a blob takes the same lock and looks again for a row that
//! uses it, so a row being linked can't lose its blob. Staged bytes nothing linked are removed when
//! they're dropped, and a sweep removes what a crash left.

use std::io;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use sqlx::{PgPool, Postgres, Transaction};
use tokio::io::AsyncWriteExt;

use super::sniff;
use crate::api_error::ApiError;

const TMP: &str = "tmp";
/// Staged bytes older than this were left by a crash, as no transfer takes longer.
const STALE_TMP: Duration = Duration::from_secs(6 * 60 * 60);
/// Hashes checked against the database at once by a sweep.
const SWEEP_BATCH: usize = 500;

/// The folder of blobs.
pub struct Blobs {
    dir: PathBuf,
}

impl Blobs {
    pub fn at(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// Makes the folder and its `tmp/`, as a host starts.
    pub async fn ready(&self) -> io::Result<()> {
        tokio::fs::create_dir_all(self.dir.join(TMP)).await
    }

    /// Where the blob for a hash is, for a hash in its one spelling only, so no name reaches a path.
    fn path_of(&self, sha256: &str) -> io::Result<PathBuf> {
        if splint_core::is_sha256_hex(sha256) {
            Ok(self.dir.join(sha256))
        } else {
            Err(io::ErrorKind::InvalidInput.into())
        }
    }

    pub async fn open(&self, sha256: &str) -> io::Result<tokio::fs::File> {
        tokio::fs::File::open(self.path_of(sha256)?).await
    }

    /// New bytes, staged under a random name until they're linked.
    pub async fn staging(&self) -> io::Result<Staging> {
        let mut name = [0_u8; 16];
        SystemRandom::new()
            .fill(&mut name)
            .map_err(|_| io::Error::other("no randomness"))?;
        let name: String = name.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = self.dir.join(TMP).join(name);
        let file = tokio::fs::File::create_new(&path).await?;
        Ok(Staging {
            file,
            path: Removed(Some(path)),
            hash: digest::Context::new(&digest::SHA256),
            size: 0,
            head: Vec::with_capacity(sniff::HEAD_BYTES),
        })
    }

    /// Bytes given whole, as in a tool's call, staged as an upload is.
    pub async fn stage(&self, bytes: &[u8]) -> io::Result<Staged> {
        let mut staging = self.staging().await?;
        staging.write(bytes).await?;
        staging.finish().await
    }

    /// Puts staged bytes in place as their hash's blob, in the caller's transaction, which holds the
    /// hash's lock from [`hold`]: renamed into place, or dropped when that blob is here already.
    pub async fn link(&self, staged: &mut Staged) -> io::Result<()> {
        let Some(from) = staged.path.0.take() else {
            return Ok(());
        };
        let to = self.path_of(&staged.sha256)?;
        if tokio::fs::try_exists(&to).await? {
            tokio::fs::remove_file(&from).await
        } else {
            tokio::fs::rename(&from, &to).await
        }
    }

    /// Removes every blob no stored row uses, each under its hash's lock, and staged bytes a crash
    /// left. A blob a stored row names but this folder lacks, as after a restore, is found when it's
    /// opened, and read as gone.
    pub async fn sweep(&self, db: &PgPool) -> Result<(), ApiError> {
        let mut hashes = Vec::new();
        let mut entries = tokio::fs::read_dir(&self.dir).await.map_err(io_error)?;
        while let Some(entry) = entries.next_entry().await.map_err(io_error)? {
            if let Some(name) = entry.file_name().to_str()
                && splint_core::is_sha256_hex(name)
            {
                hashes.push(name.to_owned());
            }
        }
        for batch in hashes.chunks(SWEEP_BATCH) {
            let unused: Vec<String> = sqlx::query_scalar(
                "SELECT h FROM unnest($1::text[]) AS h
                 WHERE NOT EXISTS (SELECT 1 FROM files WHERE sha256 = h AND state = 'stored')",
            )
            .bind(batch)
            .fetch_all(db)
            .await?;
            for sha256 in unused {
                self.remove_if_unused(db, &sha256).await?;
            }
        }
        self.sweep_tmp().await;
        Ok(())
    }

    async fn remove_if_unused(&self, db: &PgPool, sha256: &str) -> Result<(), ApiError> {
        let mut removing = crate::database::begin(db).await?;
        hold(&mut removing, sha256).await?;
        let used: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM files WHERE sha256 = $1 AND state = 'stored')",
        )
        .bind(sha256)
        .fetch_one(&mut *removing)
        .await?;
        if !used {
            match tokio::fs::remove_file(self.path_of(sha256).map_err(io_error)?).await {
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    return Err(io_error(error));
                }
                _ => {}
            }
        }
        removing.commit().await?;
        Ok(())
    }

    async fn sweep_tmp(&self) {
        let Ok(mut entries) = tokio::fs::read_dir(self.dir.join(TMP)).await else {
            return;
        };
        while let Ok(Some(entry)) = entries.next_entry().await {
            let stale = entry
                .metadata()
                .await
                .and_then(|meta| meta.modified())
                .is_ok_and(|modified| {
                    SystemTime::now()
                        .duration_since(modified)
                        .is_ok_and(|age| age > STALE_TMP)
                });
            if stale {
                let _ = tokio::fs::remove_file(entry.path()).await;
            }
        }
    }
}

fn io_error(error: io::Error) -> ApiError {
    tracing::error!(%error, "couldn't read or write the files folder");
    ApiError::Unavailable
}

/// Holds a hash's lock until the caller's transaction ends, so no sweep removes its blob meanwhile.
pub async fn hold(
    transaction: &mut Transaction<'_, Postgres>,
    sha256: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("splint file {sha256}"))
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

/// A staged file's path, removed when it's dropped unless it was linked.
struct Removed(Option<PathBuf>);

impl Drop for Removed {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Bytes being staged: written, hashed and counted as they come.
pub struct Staging {
    file: tokio::fs::File,
    path: Removed,
    hash: digest::Context,
    size: u64,
    head: Vec<u8>,
}

impl Staging {
    pub fn size(&self) -> u64 {
        self.size
    }

    pub async fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        let room = sniff::HEAD_BYTES.saturating_sub(self.head.len());
        self.head
            .extend_from_slice(bytes.get(..room.min(bytes.len())).unwrap_or_default());
        self.hash.update(bytes);
        self.size = self
            .size
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        self.file.write_all(bytes).await
    }

    /// The bytes on disk, with their hash, size and what they look like.
    pub async fn finish(mut self) -> io::Result<Staged> {
        self.file.flush().await?;
        self.file.sync_all().await?;
        let sha256 = self
            .hash
            .finish()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(Staged {
            sha256,
            size: self.size,
            looks_like: sniff::looks_like(&self.head),
            path: Removed(self.path.0.take()),
        })
    }
}

/// Staged bytes, whole, waiting to be linked.
pub struct Staged {
    pub sha256: String,
    pub size: u64,
    pub looks_like: &'static str,
    path: Removed,
}
