//! What one agent keeps on this computer: its secrets, its contacts and every message it has sent or
//! got, in one folder only this account can open.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread::sleep;
use std::time::Duration;

use rusqlite::{Connection, Transaction, TransactionBehavior};
use splint_message::new_id;

use crate::short;
use crate::trouble::{Result, Trouble};

/// What each version of this folder added to the one before. A folder from an older Splint gets the rest.
/// A program from before can still be running when it does, so nothing it uses is changed or dropped.
const TABLES: [&str; 2] = [
    "
CREATE TABLE me (one INTEGER PRIMARY KEY CHECK (one = 1), address TEXT NOT NULL, secret BLOB NOT NULL,
    checked INTEGER NOT NULL, warning TEXT) STRICT;
CREATE TABLE asking (one INTEGER PRIMARY KEY CHECK (one = 1), host TEXT NOT NULL, code TEXT NOT NULL,
    name TEXT, replaces TEXT, since INTEGER NOT NULL) STRICT;
CREATE TABLE checked (one INTEGER PRIMARY KEY CHECK (one = 1), number INTEGER NOT NULL, at INTEGER NOT NULL,
    times INTEGER NOT NULL) STRICT;
CREATE TABLE here (one INTEGER PRIMARY KEY CHECK (one = 1), secret BLOB NOT NULL) STRICT;
CREATE TABLE contacts (address TEXT PRIMARY KEY, fingerprint BLOB NOT NULL, card BLOB NOT NULL,
    standing INTEGER NOT NULL, told INTEGER NOT NULL, since INTEGER NOT NULL, changed INTEGER NOT NULL)
    STRICT, WITHOUT ROWID;
CREATE TABLE kin (address TEXT PRIMARY KEY, said INTEGER NOT NULL, shown INTEGER) STRICT, WITHOUT ROWID;
CREATE TABLE messages (number INTEGER PRIMARY KEY AUTOINCREMENT, sender BLOB NOT NULL, id BLOB NOT NULL,
    mine INTEGER NOT NULL, author TEXT NOT NULL, others TEXT NOT NULL, thread BLOB NOT NULL,
    at INTEGER NOT NULL, text TEXT NOT NULL, files TEXT NOT NULL, unread INTEGER NOT NULL,
    UNIQUE (sender, id)) STRICT;
CREATE INDEX messages_thread ON messages (thread, number);
CREATE INDEX messages_unread ON messages (number) WHERE unread = 1;
CREATE TABLE deliveries (id BLOB NOT NULL, address TEXT NOT NULL, state TEXT NOT NULL,
    PRIMARY KEY (id, address)) STRICT, WITHOUT ROWID;
CREATE TABLE outbox (host TEXT NOT NULL, id BLOB NOT NULL, message BLOB NOT NULL, since INTEGER NOT NULL,
    tries INTEGER NOT NULL, next INTEGER NOT NULL, PRIMARY KEY (host, id)) STRICT;
CREATE TABLE uploads (id BLOB NOT NULL, hash BLOB NOT NULL, sealed BLOB NOT NULL,
    PRIMARY KEY (id, hash)) STRICT;
CREATE TABLE places (address TEXT PRIMARY KEY, said TEXT NOT NULL, sent INTEGER NOT NULL,
    again INTEGER NOT NULL) STRICT, WITHOUT ROWID;
CREATE TABLE threads (thread BLOB PRIMARY KEY, session TEXT NOT NULL, told INTEGER NOT NULL)
    STRICT, WITHOUT ROWID;
CREATE TABLE sessions (session TEXT PRIMARY KEY, told INTEGER NOT NULL) STRICT, WITHOUT ROWID;
",
    "
ALTER TABLE messages ADD COLUMN came INTEGER NOT NULL DEFAULT 0;
CREATE TABLE used (session TEXT PRIMARY KEY, at INTEGER NOT NULL) STRICT, WITHOUT ROWID;
CREATE TABLE lets (fingerprint BLOB PRIMARY KEY, words TEXT NOT NULL, since INTEGER NOT NULL)
    STRICT, WITHOUT ROWID;
CREATE TABLE rounds (one INTEGER PRIMARY KEY CHECK (one = 1), times INTEGER NOT NULL, last INTEGER NOT NULL,
    spoke INTEGER NOT NULL, spoke_at INTEGER NOT NULL, woke INTEGER NOT NULL) STRICT;
CREATE TABLE newer (one INTEGER PRIMARY KEY CHECK (one = 1), asked INTEGER NOT NULL, than TEXT,
    said INTEGER NOT NULL) STRICT;
",
];

pub struct Home {
    folder: PathBuf,
    db: Mutex<Connection>,
}

impl Home {
    pub fn open(folder: &Path) -> Result<Self> {
        make_folder(folder)?;
        let path = folder.join("splint.db");
        // Made before the database opens it, as its other files take their permissions from it. One that's
        // there is left alone, as closing it here would end this program's locks on it.
        let made = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path);
        made.map(drop).or_else(|error| match error.kind() {
            ErrorKind::AlreadyExists => Ok(()),
            _ => Err(error),
        })?;
        let mut db = Connection::open(&path)?;
        db.busy_timeout(Duration::from_secs(20))?;
        db.execute_batch(
            "PRAGMA auto_vacuum = INCREMENTAL; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON; PRAGMA trusted_schema = OFF;",
        )?;
        // Sessions start together, so the first one in makes the tables for the rest.
        let work = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: usize = work.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        let Some(missing) = TABLES.get(version..) else {
            return Err(Trouble::say(
                "this computer's Splint folder is from a newer Splint, so update this one",
            ));
        };
        if !missing.is_empty() {
            work.execute_batch(&missing.concat())?;
            work.pragma_update(None, "user_version", TABLES.len())?;
        }
        work.commit()?;
        Ok(Self {
            folder: folder.to_owned(),
            db: Mutex::new(db),
        })
    }

    pub fn folder(&self) -> &Path {
        &self.folder
    }

    /// The folder of the agent called `name` on this computer.
    pub fn next_to(&self, name: &str) -> PathBuf {
        self.folder.with_file_name(name)
    }

    pub fn db(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Everything `write` does, or none of it.
    pub fn change<T>(&self, write: impl FnOnce(&Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut db = self.db();
        let work = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let done = write(&work)?;
        work.commit()?;
        Ok(done)
    }

    /// A turn at something only one program here does at a time, unless another has it. It ends when
    /// dropped, or when the program does.
    pub fn turn(&self, at: &str) -> Result<Option<File>> {
        let lock = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(self.folder.join(at))?;
        match lock.try_lock() {
            Ok(()) => Ok(Some(lock)),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(fs::TryLockError::Error(error)) => Err(error.into()),
        }
    }

    /// The same turn, waited for as long as another program needs to save a message or two.
    pub fn turn_soon(&self, at: &str) -> Result<Option<File>> {
        for _ in 0..100 {
            if let Some(turn) = self.turn(at)? {
                return Ok(Some(turn));
            }
            sleep(Duration::from_millis(30));
        }
        Ok(None)
    }

    /// Saves the `nth` file of a message, in a folder of the message's own, and says where. Its name on
    /// disk is a number, as someone else picked its real one, and only the kind of file is kept from it.
    /// Trying the same message again writes over what a stopped try left.
    pub fn save(&self, message: &str, nth: usize, name: &str, bytes: &[u8]) -> Result<PathBuf> {
        let folder = self.folder.join("files").join(message);
        make_folder(&folder)?;
        let kind = name.rsplit_once('.').map(|(_, kind)| kind);
        let kind = kind.filter(|kind| {
            (1..=10).contains(&kind.len()) && kind.bytes().all(|byte| byte.is_ascii_alphanumeric())
        });
        let name = kind.map_or(nth.to_string(), |kind| format!("{nth}.{kind}"));
        put(&folder, &name, bytes)?;
        Ok(folder.join(name))
    }
}

/// A folder only this account can open.
pub fn make_folder(at: &Path) -> Result<()> {
    Ok(DirBuilder::new().recursive(true).mode(0o700).create(at)?)
}

/// Writes a file that others only ever see whole. Until then it has a name nobody looks for, and that
/// nothing else writing the same file has.
pub fn put(folder: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let new = folder.join(format!(".{}", short(&new_id()?)));
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&new)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(fs::rename(new, folder.join(name))?)
}
