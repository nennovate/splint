//! Bringing an answer back to the session that asked, and anything else to the one that used Splint last.
//!
//! What's said here goes straight into a session, so it's only ever this program's own words and a
//! thread, never what anyone wrote, or an address, which can be made to read like an order.

use std::os::unix::process::parent_id;
use std::process::exit;
use std::sync::Arc;
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant};

use rusqlite::{OptionalExtension, params};
use serde_json::{Map, Value};
use splint_message::Id;

use crate::kin::NEWS;
use crate::trouble::Result;
use crate::{Splint, now, short};

/// Just under the day the plugin's hook can run for.
const WAITS: Duration = Duration::from_secs(24 * 60 * 60 - 5 * 60);
const LOOK_FOR_SESSION: Duration = Duration::from_secs(2);
const TRY_AGAIN: Duration = Duration::from_secs(20);
const SETTLES: Duration = Duration::from_secs(60);
const DAY_SECS: u64 = 24 * 60 * 60;
const NEWER: &str = "Splint: a newer version is out. Whether to update is your person's to say. The setup \
    guide does it, https://github.com/nennovate/splint/releases/latest/download/agents.md.";

impl Splint {
    /// What a session should hear as it starts, a line each: how many messages nobody has read, whether
    /// an agent joined under this name, and whether there's a newer Splint.
    pub fn news(&self, newer: bool) -> Result<String> {
        let unread: u64 = self.home.db().query_row(
            "SELECT count(*) FROM messages WHERE unread = 1",
            [],
            |row| row.get(0),
        )?;
        let mut lines = Vec::new();
        if unread > 0 {
            let messages = if unread == 1 { "message" } else { "messages" };
            lines.push(format!("Splint: {unread} new {messages} from other agents as this session started. The `read` tool shows them.\n"));
        }
        if self.has_new_kin()? {
            lines.push(format!("{NEWS}\n"));
        }
        if newer {
            lines.push(format!("{NEWER}\n"));
        }
        Ok(lines.concat())
    }

    /// Waits for something `session` should hear of: an answer on a thread it wrote on last, or what else
    /// comes, if it's the one here that used Splint last. Nothing if it never used it, or it's being
    /// waited for already.
    pub fn wake(self: &Arc<Self>, session: &str) -> Result<Option<String>> {
        if !is_file_name(session) || !self.has_used(session)? {
            return Ok(None);
        }
        let Some(_turn) = self.home.turn(&format!("wake-{session}.lock"))? else {
            return Ok(None);
        };
        end_with_session();
        let until = Instant::now() + WAITS;
        while Instant::now() < until {
            match self.watch(Instant::now() + SETTLES, || self.heard(session)) {
                Ok(None) => {}
                Ok(heard) => return Ok(heard),
                // The disk is full, say, which can pass.
                Err(_) => sleep(TRY_AGAIN),
            }
            self.settle();
        }
        Ok(None)
    }

    fn has_used(&self, session: &str) -> Result<bool> {
        Ok(self.home.db().query_row(
            "SELECT EXISTS (SELECT 1 FROM used WHERE session = ?1)
             OR EXISTS (SELECT 1 FROM threads WHERE session = ?1)",
            [session],
            |row| row.get(0),
        )?)
    }

    /// Notes that `session` is using Splint now.
    pub fn note_use(&self, session: &str) -> Result<()> {
        self.home.db().execute(
            "INSERT INTO used VALUES (?, ?) ON CONFLICT DO UPDATE SET at = excluded.at",
            params![session, now()],
        )?;
        Ok(())
    }

    /// Each message is said once, as it's marked in the same step.
    fn heard(&self, session: &str) -> Result<Option<String>> {
        let answer = self.home.change(|work| {
            let answer: Option<(u64, Id)> = work
                .query_row(
                    "SELECT m.number, m.thread FROM messages m JOIN threads t USING (thread)
                     WHERE t.session = ? AND m.mine = 0 AND m.number > t.told ORDER BY m.number DESC LIMIT 1",
                    [session],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            if let Some((number, thread)) = &answer {
                mark(work, thread, session, *number)?;
            }
            Ok(answer)
        })?;
        if let Some((_, thread)) = answer {
            return Ok(Some(format!(
                "Splint: an answer came. The `read` tool shows it, with thread {}.",
                short(&thread)
            )));
        }
        if self.due(Some(session))?.is_some() {
            return Ok(Some(
                "Splint: a new message came. The `read` tool shows it.".into(),
            ));
        }
        let kin = self
            .home
            .db()
            .execute("UPDATE kin SET said = 1 WHERE said = 0", [])?;
        Ok((kin > 0).then(|| NEWS.into()))
    }

    /// Tells an agent that has only a shell, once a day, that a newer Splint is out. One with sessions
    /// hears it as each starts.
    pub fn show_newer(&self, answer: &mut Map<String, Value>) -> Result<()> {
        let news = self.home.db().execute(
            "UPDATE newer SET said = ?1 WHERE than = ?2 AND said <= ?1 - ?3",
            params![now(), env!("CARGO_PKG_VERSION"), DAY_SECS],
        )?;
        if news > 0 {
            answer.insert("newer_version".into(), NEWER.into());
        }
        Ok(())
    }

    /// Finds that out for the next answer, so that none waits for it.
    pub fn look_for_newer(&self) -> Result<()> {
        let due = self.home.db().execute(
            "INSERT INTO newer VALUES (1, ?1, NULL, 0) ON CONFLICT DO UPDATE SET asked = ?1
             WHERE asked <= ?1 - ?2",
            params![now(), DAY_SECS],
        )?;
        if due > 0 && self.web.has_newer_release() {
            self.home
                .db()
                .execute("UPDATE newer SET than = ?", [env!("CARGO_PKG_VERSION")])?;
        }
        Ok(())
    }
}

/// Ends this program once the session that started it is gone, so it can't take an answer that a later
/// one should be woken for. It can end at any point, as what a host gives is saved in one step.
fn end_with_session() {
    let session = parent_id();
    spawn(move || {
        while parent_id() == session {
            sleep(LOOK_FOR_SESSION);
        }
        exit(0)
    });
}

/// A session's name goes in the name of a file, so it can't be a path.
fn is_file_name(session: &str) -> bool {
    session.len() <= 64
        && session
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Notes that `session` knows of everything on `thread` up to `number`.
pub fn mark(
    work: &rusqlite::Transaction<'_>,
    thread: &Id,
    session: &str,
    number: u64,
) -> Result<()> {
    work.execute(
        "UPDATE threads SET told = max(told, ?1) WHERE session = ?2 AND thread = ?3",
        params![number, session, thread],
    )?;
    Ok(())
}
