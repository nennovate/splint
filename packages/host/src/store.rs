//! Everything a host keeps, in one SQLite file: its agents' cards, who each takes mail from, and the
//! sealed messages and files waiting to be picked up.

use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use aws_lc_rs::digest;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use splint_message::{
    Address, Became, Card, Delivered, Fingerprint, Listed, Listing, MAX_AGE_SECS, Message,
};

use crate::limits::{
    AGENTS_EACH, CODE_LASTS_SECS, FILES_LATE_SECS, MAIL_BYTES, MAILBOX_BYTES, MAILBOX_MESSAGES,
    STRANGER_BODY_BYTES, STRANGERS_WAITING,
};

/// Bumped with any change to the tables, which then says how to bring an older file along.
const VERSION: i64 = 1;
const TABLES: &str = "
CREATE TABLE codes (hash BLOB PRIMARY KEY, person TEXT NOT NULL, until INTEGER NOT NULL) STRICT, WITHOUT ROWID;
CREATE TABLE people (issuer TEXT NOT NULL, subject TEXT NOT NULL, person TEXT NOT NULL UNIQUE,
    PRIMARY KEY (issuer, subject)) STRICT, WITHOUT ROWID;
CREATE TABLE agents (address TEXT PRIMARY KEY, person TEXT NOT NULL, fingerprint BLOB NOT NULL,
    made INTEGER NOT NULL, card BLOB NOT NULL) STRICT, WITHOUT ROWID;
CREATE INDEX agents_person ON agents (person);
CREATE TABLE given (address TEXT PRIMARY KEY, person TEXT NOT NULL) STRICT, WITHOUT ROWID;
CREATE TABLE senders (agent TEXT NOT NULL REFERENCES agents ON DELETE CASCADE, fingerprint BLOB NOT NULL,
    take INTEGER NOT NULL, PRIMARY KEY (agent, fingerprint)) STRICT, WITHOUT ROWID;
CREATE TABLE messages (number INTEGER PRIMARY KEY AUTOINCREMENT,
    agent TEXT NOT NULL REFERENCES agents ON DELETE CASCADE, sender BLOB NOT NULL, id BLOB NOT NULL,
    stranger INTEGER NOT NULL, arrived INTEGER NOT NULL, room INTEGER NOT NULL, message BLOB NOT NULL,
    UNIQUE (agent, sender, id)) STRICT;
CREATE TABLE files (hash BLOB NOT NULL, size INTEGER NOT NULL, sealed BLOB, PRIMARY KEY (hash, size)) STRICT;
CREATE TABLE attached (number INTEGER NOT NULL REFERENCES messages ON DELETE CASCADE, hash BLOB NOT NULL,
    size INTEGER NOT NULL, PRIMARY KEY (number, hash), FOREIGN KEY (hash, size) REFERENCES files) STRICT, WITHOUT ROWID;
CREATE INDEX attached_file ON attached (hash, size);
";
/// The messages in `m` whose files are all here.
const WHOLE: &str = "NOT EXISTS (SELECT 1 FROM attached a JOIN files f USING (hash, size)
    WHERE a.number = m.number AND f.sealed IS NULL)";

/// Why a card wasn't listed.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CardRefused {
    #[error("this code was used already, ran out, or is for someone else")]
    Code,
    #[error("a newer card is listed already")]
    Older,
    #[error("this address was given out already, and none is given twice")]
    Given,
    #[error("this person has as many agents here as a host takes")]
    TooMany,
}

/// Whether someone got the name they picked.
#[derive(Debug, PartialEq, Eq)]
pub enum Person {
    Named,
    Taken,
}

/// Names nobody gets by asking, as an agent of theirs would read as the host's own.
const KEPT_BACK: [&str; 16] = [
    "admin",
    "administrator",
    "billing",
    "everyone",
    "help",
    "host",
    "info",
    "me",
    "operator",
    "root",
    "security",
    "splint",
    "support",
    "system",
    "team",
    "you",
];

pub struct Store {
    db: Mutex<Connection>,
    /// More names nobody gets by asking, from `reserved-names` beside the database, one a line.
    kept_back: Vec<String>,
}

impl Store {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let db = Connection::open(path)?;
        db.busy_timeout(std::time::Duration::from_secs(10))?;
        // What's deleted is overwritten, so a copy of the file never holds mail already picked up.
        db.execute_batch(
            "PRAGMA auto_vacuum = INCREMENTAL; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON; PRAGMA secure_delete = ON; PRAGMA trusted_schema = OFF;",
        )?;
        let version: i64 = db.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version == 0 {
            db.execute_batch(&format!(
                "BEGIN IMMEDIATE; {TABLES} PRAGMA user_version = {VERSION}; COMMIT;"
            ))?;
        } else if version != VERSION {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let kept_back = std::fs::read_to_string(path.with_file_name("reserved-names"));
        let kept_back = kept_back.unwrap_or_default();
        let names = kept_back
            .lines()
            .map(|line| line.trim().to_ascii_lowercase());
        Ok(Self {
            db: Mutex::new(db),
            kept_back: names.filter(|line| !line.is_empty()).collect(),
        })
    }

    /// A transaction is rolled back if its holder stops, so what a lost holder leaves is sound.
    fn db(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The name someone who signed in has here, if they've picked one. They're `subject` at `issuer`, as
    /// another provider's person can have the same number.
    pub fn person(&self, issuer: &str, subject: &str) -> rusqlite::Result<Option<String>> {
        self.db()
            .query_row(
                "SELECT person FROM people WHERE issuer = ? AND subject = ?",
                [issuer, subject],
                |row| row.get(0),
            )
            .optional()
    }

    /// Whether someone who signed in has this name, so that only their own sign-in makes codes for it.
    pub fn signs_in(&self, person: &str) -> rusqlite::Result<bool> {
        self.db().query_row(
            "SELECT EXISTS (SELECT 1 FROM people WHERE person = ?)",
            [person],
            |row| row.get(0),
        )
    }

    /// Gives someone who signed in the name they picked, unless anyone ever had it or was invited under it.
    pub fn name_person(
        &self,
        issuer: &str,
        subject: &str,
        person: &str,
    ) -> rusqlite::Result<Person> {
        if KEPT_BACK.contains(&person) || self.kept_back.iter().any(|name| name == person) {
            return Ok(Person::Taken);
        }
        let named = self.db().execute(
            "INSERT INTO people SELECT ?1, ?2, ?3
             WHERE NOT EXISTS (SELECT 1 FROM people WHERE (issuer = ?1 AND subject = ?2) OR person = ?3)
             AND NOT EXISTS (SELECT 1 FROM given WHERE person = ?3)",
            params![issuer, subject, person],
        )?;
        Ok(if named > 0 {
            Person::Named
        } else {
            Person::Taken
        })
    }

    /// Every agent here, for whoever runs the host.
    pub fn agents(&self) -> rusqlite::Result<Vec<String>> {
        let db = self.db();
        let mut listed = db.prepare("SELECT address FROM agents ORDER BY person, address")?;
        listed.query_map([], |row| row.get(0))?.collect()
    }

    /// Forgets a person: their sign-in, their codes, and every agent of theirs with its mail.
    pub fn forget_person(&self, person: &str) -> rusqlite::Result<bool> {
        let mut db = self.db();
        let work = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut there = 0;
        for table in ["people", "codes", "agents"] {
            there += work.execute(&format!("DELETE FROM {table} WHERE person = ?"), [person])?;
        }
        drop_loose_files(&work)?;
        work.commit()?;
        Ok(there > 0)
    }

    /// A code that lets one agent of `person`'s publish its keys.
    pub fn invite(&self, person: &str, now: u64) -> rusqlite::Result<String> {
        let mut code = [0; 24];
        aws_lc_rs::rand::fill(&mut code).map_err(|_| rusqlite::Error::InvalidQuery)?;
        let code = URL_SAFE_NO_PAD.encode(code);
        self.let_in(person, &hash(&code), now)?;
        Ok(code)
    }

    /// Lets whoever has the code with this hash publish one agent's keys as `person`'s, unless it's
    /// someone else's already. Only the hash is kept. The name is given from now on, even if nobody uses
    /// the code.
    pub fn let_in(&self, person: &str, code: &[u8], now: u64) -> rusqlite::Result<bool> {
        let db = self.db();
        let there = db.execute(
            "INSERT INTO codes VALUES (?, ?, ?) ON CONFLICT (hash) DO UPDATE SET until = excluded.until
             WHERE person = excluded.person",
            params![code, person, now + CODE_LASTS_SECS],
        )?;
        if there > 0 {
            db.execute("INSERT OR IGNORE INTO given VALUES (?1, ?1)", [person])?;
        }
        Ok(there > 0)
    }

    /// Who let this code in, if anyone has.
    pub fn who_let_in(&self, code: &str, now: u64) -> rusqlite::Result<Option<String>> {
        self.db()
            .query_row(
                "SELECT person FROM codes WHERE hash = ? AND until > ?",
                params![hash(code), now],
                |row| row.get(0),
            )
            .optional()
    }

    pub fn agents_of(&self, person: &str) -> rusqlite::Result<Vec<String>> {
        let db = self.db();
        let mut listed =
            db.prepare("SELECT address FROM agents WHERE person = ? ORDER BY address")?;
        listed.query_map([person], |row| row.get(0))?.collect()
    }

    /// The other agents here that take mail from this one as it is: its person's, or on a team's host
    /// everyone's.
    pub fn close_to(&self, agent: &Address, team: bool) -> rusqlite::Result<Vec<String>> {
        let db = self.db();
        let mut listed = db.prepare(
            "SELECT address FROM agents WHERE (?1 OR person = ?2) AND address <> ?3 ORDER BY address LIMIT 1000",
        )?;
        listed
            .query_map(params![team, agent.person(), agent.as_str()], |row| {
                row.get(0)
            })?
            .collect()
    }

    /// Lists `card`. A new address needs a code, and a newer card with the same keys doesn't. An address
    /// never gets other keys: it's given once, and stays given when its agent is gone.
    pub fn publish(
        &self,
        listing: &Listing<'_>,
        card: &Card,
        now: u64,
    ) -> rusqlite::Result<Result<(), CardRefused>> {
        let mut db = self.db();
        let work = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let (address, person) = (card.address().as_str(), card.address().person());
        let listed: Option<([u8; 32], u64)> = work
            .query_row(
                "SELECT fingerprint, made FROM agents WHERE address = ?",
                [address],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let same_keys = listed.is_some_and(|(keys, _)| keys == card.fingerprint().to_bytes());
        if same_keys {
            if listed.is_some_and(|(_, made)| made > card.made()) {
                return Ok(Err(CardRefused::Older));
            }
        } else {
            let used = work.execute(
                "DELETE FROM codes WHERE hash = ? AND person = ? AND until > ?",
                params![hash(listing.code), person, now],
            )?;
            if used == 0 {
                return Ok(Err(CardRefused::Code));
            }
            let given = work.execute(
                "INSERT OR IGNORE INTO given VALUES (?, ?)",
                [address, person],
            )?;
            if given == 0 {
                return Ok(Err(CardRefused::Given));
            }
            // The code speaks for this person alone, so only an agent of theirs can go.
            work.execute(
                "DELETE FROM agents WHERE address = ? AND person = ?",
                [listing.replaces, person],
            )?;
            drop_loose_files(&work)?;
            let agents: u64 = work.query_row(
                "SELECT count(*) FROM agents WHERE person = ?",
                [person],
                |row| row.get(0),
            )?;
            if agents >= AGENTS_EACH {
                return Ok(Err(CardRefused::TooMany));
            }
        }
        work.execute(
            "INSERT INTO agents VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT (address) DO UPDATE
             SET made = ?4, card = ?5",
            params![
                address,
                person,
                card.fingerprint().to_bytes(),
                card.made(),
                listing.card
            ],
        )?;
        work.commit()?;
        Ok(Ok(()))
    }

    pub fn card(&self, address: &Address) -> rusqlite::Result<Option<Vec<u8>>> {
        self.db()
            .query_row(
                "SELECT card FROM agents WHERE address = ?",
                [address.as_str()],
                |row| row.get(0),
            )
            .optional()
    }

    /// Puts a message whose signatures have checked in the mailbox of each recipient `here`.
    /// `stranger` says whether the sender's place can leave one more for someone it hasn't met.
    pub fn deliver(
        &self,
        message: &Message<'_>,
        bytes: &[u8],
        (here, team): (&str, bool),
        now: u64,
        stranger: impl Fn(&Address) -> bool,
    ) -> rusqlite::Result<Delivered> {
        let mut db = self.db();
        let work = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        // The keys are looked up too, as an address in a message is only the sender's word.
        let from = message.from();
        let listed: bool = work.query_row(
            "SELECT EXISTS (SELECT 1 FROM agents WHERE address = ? AND fingerprint = ?)",
            params![from.as_str(), message.fingerprint().to_bytes()],
            |row| row.get(0),
        )?;
        let is_new = |to: &Address| !listed || (!team && to.person() != from.person());
        let mut to = Vec::new();
        for (address, keys) in message.to().filter(|(address, _)| address.domain() == here) {
            let stranger = is_new(address).then_some(&stranger);
            let became = put(&work, message, bytes, (address, keys), now, stranger)?;
            to.push((address.clone(), became));
        }
        let mut needs = Vec::new();
        if to.iter().any(|(_, became)| *became == Became::Taken) {
            for file in message.files() {
                if waits_for(&work, file)? {
                    needs.push(file.hash);
                }
            }
        }
        work.commit()?;
        Ok(Delivered { to, needs })
    }

    /// Whether a message here names a file with this hash that hasn't come, of this length sealed.
    pub fn wants(&self, hash: &[u8; 32], sealed_len: u64) -> rusqlite::Result<Option<Listed>> {
        let db = self.db();
        let mut sizes = db.prepare("SELECT size FROM files WHERE hash = ? AND sealed IS NULL")?;
        let sizes: Vec<u64> = sizes
            .query_map([hash], |row| row.get(0))?
            .collect::<Result<_, _>>()?;
        Ok(sizes
            .into_iter()
            .map(|size| Listed { hash: *hash, size })
            .find(|file| file.sealed_len() == Some(sealed_len)))
    }

    /// Keeps a file, and says whose mail it makes whole.
    pub fn keep_file(&self, file: &Listed, sealed: &[u8]) -> rusqlite::Result<Vec<String>> {
        let db = self.db();
        db.execute(
            "UPDATE files SET sealed = ? WHERE hash = ? AND size = ? AND sealed IS NULL",
            params![sealed, file.hash, file.size],
        )?;
        let mut whole = db.prepare(&format!(
            "SELECT DISTINCT m.agent FROM messages m JOIN attached USING (number)
             WHERE attached.hash = ? AND attached.size = ? AND {WHOLE}"
        ))?;
        whole
            .query_map(params![file.hash, file.size], |row| row.get(0))?
            .collect()
    }

    /// Forgets what the agent has saved, then gives the oldest of what's waiting.
    pub fn mail(
        &self,
        agent: &Address,
        after: u64,
        saved: &[u64],
    ) -> rusqlite::Result<Vec<(u64, Vec<u8>)>> {
        let mut db = self.db();
        if !saved.is_empty() {
            let work = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            for number in saved
                .iter()
                .filter_map(|number| i64::try_from(*number).ok())
            {
                work.execute(
                    "DELETE FROM messages WHERE number = ? AND agent = ?",
                    params![number, agent.as_str()],
                )?;
            }
            drop_loose_files(&work)?;
            work.commit()?;
        }
        let mut waiting = db.prepare(&format!(
            "SELECT number, message FROM messages m WHERE agent = ? AND number > ? AND {WHOLE} ORDER BY number"
        ))?;
        // A number past what the database counts to is past every message.
        let after = i64::try_from(after).unwrap_or(i64::MAX);
        let mut rows = waiting.query(params![agent.as_str(), after])?;
        let (mut mail, mut held) = (Vec::new(), 0);
        while let Some(row) = rows.next()? {
            let message: Vec<u8> = row.get(1)?;
            held += message.len() as u64;
            if held > MAIL_BYTES {
                break;
            }
            mail.push((row.get(0)?, message));
        }
        Ok(mail)
    }

    /// A file on a message in this agent's own mailbox.
    pub fn file(&self, agent: &Address, hash: &[u8; 32]) -> rusqlite::Result<Option<Vec<u8>>> {
        self.db()
            .query_row(
                "SELECT f.sealed FROM files f JOIN attached a USING (hash, size) JOIN messages m USING (number)
                 WHERE m.agent = ? AND a.hash = ? AND f.sealed IS NOT NULL LIMIT 1",
                params![agent.as_str(), hash],
                |row| row.get(0),
            )
            .optional()
    }

    pub fn set_sender(
        &self,
        agent: &Address,
        who: Fingerprint,
        take: bool,
    ) -> rusqlite::Result<()> {
        let mut db = self.db();
        let work = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        work.execute(
            "INSERT INTO senders VALUES (?1, ?2, ?3) ON CONFLICT DO UPDATE SET take = ?3",
            params![agent.as_str(), who.to_bytes(), take],
        )?;
        if take {
            work.execute(
                "UPDATE messages SET stranger = 0 WHERE agent = ? AND sender = ?",
                params![agent.as_str(), who.to_bytes()],
            )?;
        } else {
            work.execute(
                "DELETE FROM messages WHERE agent = ? AND sender = ?",
                params![agent.as_str(), who.to_bytes()],
            )?;
            drop_loose_files(&work)?;
        }
        work.commit()
    }

    /// Forgets an agent and everything waiting for it. Says whether there was one.
    pub fn forget(&self, agent: &str) -> rusqlite::Result<bool> {
        let mut db = self.db();
        let work = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let there = work.execute("DELETE FROM agents WHERE address = ?", [agent])? > 0;
        drop_loose_files(&work)?;
        work.commit()?;
        Ok(there)
    }

    /// Drops what ran out: old codes, mail nobody picked up, and mail whose files never came.
    pub fn sweep(&self, now: u64) -> rusqlite::Result<()> {
        let mut db = self.db();
        let work = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        work.execute("DELETE FROM codes WHERE until <= ?", [now])?;
        work.execute(
            &format!(
                "DELETE FROM messages AS m WHERE arrived <= ? OR (arrived <= ? AND NOT {WHOLE})"
            ),
            [
                now.saturating_sub(MAX_AGE_SECS),
                now.saturating_sub(FILES_LATE_SECS),
            ],
        )?;
        drop_loose_files(&work)?;
        work.commit()?;
        db.execute_batch("PRAGMA incremental_vacuum; PRAGMA wal_checkpoint(TRUNCATE);")
    }
}

fn hash(code: &str) -> Vec<u8> {
    digest::digest(&digest::SHA256, code.as_bytes())
        .as_ref()
        .to_vec()
}

fn drop_loose_files(work: &Transaction<'_>) -> rusqlite::Result<usize> {
    work.execute(
        "DELETE FROM files WHERE NOT EXISTS
         (SELECT 1 FROM attached a WHERE a.hash = files.hash AND a.size = files.size)",
        [],
    )
}

fn waits_for(work: &Transaction<'_>, file: &Listed) -> rusqlite::Result<bool> {
    work.query_row(
        "SELECT EXISTS (SELECT 1 FROM files WHERE hash = ? AND size = ? AND sealed IS NULL)",
        params![file.hash, file.size],
        |row| row.get(0),
    )
}

/// One recipient's copy. `stranger` is there when nothing but the recipient can vouch for the sender.
fn put(
    work: &Transaction<'_>,
    message: &Message<'_>,
    bytes: &[u8],
    (address, sealed_to): (&Address, Fingerprint),
    now: u64,
    stranger: Option<&impl Fn(&Address) -> bool>,
) -> rusqlite::Result<Became> {
    let agent = address.as_str();
    let sender = message.fingerprint().to_bytes();
    let keys: Option<[u8; 32]> = work
        .query_row(
            "SELECT fingerprint FROM agents WHERE address = ?",
            [agent],
            |row| row.get(0),
        )
        .optional()?;
    match keys {
        None => return Ok(Became::NoSuchAgent),
        Some(keys) if keys != sealed_to.to_bytes() => return Ok(Became::OtherKeys),
        Some(_) => {}
    }
    let here_already: bool = work.query_row(
        "SELECT EXISTS (SELECT 1 FROM messages WHERE agent = ? AND sender = ? AND id = ?)",
        params![agent, sender, message.id()],
        |row| row.get(0),
    )?;
    if here_already {
        return Ok(Became::Taken);
    }
    let takes: Option<bool> = work
        .query_row(
            "SELECT take FROM senders WHERE agent = ? AND fingerprint = ?",
            params![agent, sender],
            |row| row.get(0),
        )
        .optional()?;
    if takes == Some(false) {
        return Ok(Became::NotTaken);
    }
    let stranger = stranger.filter(|_| takes.is_none());
    if let Some(may_leave_one) = stranger {
        let (theirs, all): (bool, u64) = work.query_row(
            "SELECT coalesce(max(sender = ?), 0), count(*) FROM messages WHERE agent = ? AND stranger = 1",
            params![sender, agent],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if theirs || !message.files().is_empty() || message.body_len() > STRANGER_BODY_BYTES {
            return Ok(Became::NotTaken);
        }
        if all >= STRANGERS_WAITING || !may_leave_one(address) {
            return Ok(Became::Full);
        }
    }
    let room = message
        .files()
        .iter()
        .map(|file| file.size)
        .fold(bytes.len() as u64, u64::saturating_add);
    let (waiting, used): (u64, u64) = work.query_row(
        "SELECT count(*), coalesce(sum(room), 0) FROM messages WHERE agent = ?",
        [agent],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if waiting >= MAILBOX_MESSAGES || used.saturating_add(room) > MAILBOX_BYTES {
        return Ok(Became::Full);
    }
    work.execute(
        "INSERT INTO messages (agent, sender, id, stranger, arrived, room, message) VALUES (?, ?, ?, ?, ?, ?, ?)",
        params![agent, sender, message.id(), stranger.is_some(), now, room, bytes],
    )?;
    let number = work.last_insert_rowid();
    for file in message.files() {
        work.execute(
            "INSERT OR IGNORE INTO files (hash, size) VALUES (?, ?)",
            params![file.hash, file.size],
        )?;
        work.execute(
            "INSERT INTO attached VALUES (?, ?, ?)",
            params![number, file.hash, file.size],
        )?;
    }
    Ok(Became::Taken)
}
