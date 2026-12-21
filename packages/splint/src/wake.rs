//! Bringing an answer back to the session that asked.
//!
//! What's said here goes straight into a session, so it's only ever this program's own words and a
//! thread, never what anyone wrote, or an address, which can be made to read like an order.

use std::os::unix::process::parent_id;
use std::process::exit;
use std::sync::Arc;
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant};

use rusqlite::{OptionalExtension, params};
use splint_message::Id;

use crate::kin::NEWS;
use crate::trouble::Result;
use crate::{Splint, short};

/// Just under the day the plugin's hook can run for.
const WAITS: Duration = Duration::from_secs(24 * 60 * 60 - 5 * 60);
const LOOK_FOR_SESSION: Duration = Duration::from_secs(2);
const TRY_AGAIN: Duration = Duration::from_secs(20);
const SETTLES: Duration = Duration::from_secs(60);
const NEWER: &str = "Splint: a newer version is out. Ask your person whether to update, and to do it, \
    follow https://github.com/nennovate/splint/releases/latest/download/agents.md again.";

impl Splint {
    /// What a session should hear as it starts, a line each: how many messages nobody has read, whether
    /// an agent joined under this name, and whether there's a newer Splint.
    pub fn news(&self) -> Result<String> {
        // What's saved already is worth saying, even when the host can't be reached.
        let _ = self.catch_up();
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
        if self.web.has_newer_release() {
            lines.push(format!("{NEWER}\n"));
        }
        Ok(lines.concat())
    }

    /// Waits for something `session` should hear of: an answer on a thread it wrote on last, or, if it
    /// used `wait`, anything. Nothing if there's nothing to wait for, or it's being waited for already.
    pub fn wake(self: &Arc<Self>, session: &str) -> Result<Option<String>> {
        if !is_file_name(session) || !self.expects(session)? {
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

    fn expects(&self, session: &str) -> Result<bool> {
        Ok(self.home.db().query_row(
            "SELECT EXISTS (SELECT 1 FROM threads WHERE session = ?1)
             OR EXISTS (SELECT 1 FROM sessions WHERE session = ?1)",
            [session],
            |row| row.get(0),
        )?)
    }

    /// Each message is said once, as it's marked in the same step.
    fn heard(&self, session: &str) -> Result<Option<String>> {
        self.home.change(|work| {
            let answer: Option<(u64, Id)> = work
                .query_row(
                    "SELECT m.number, m.thread FROM messages m JOIN threads t USING (thread)
                     WHERE t.session = ? AND m.mine = 0 AND m.number > t.told ORDER BY m.number DESC LIMIT 1",
                    [session],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            if let Some((number, thread)) = answer {
                mark(work, Some(&thread), session, number)?;
                return Ok(Some(format!(
                    "Splint: an answer came. The `read` tool shows it, with thread {}.",
                    short(&thread)
                )));
            }
            let any: Option<u64> = work
                .query_row(
                    "SELECT m.number FROM messages m JOIN sessions s ON s.session = ?
                     WHERE m.unread = 1 AND m.number > s.told ORDER BY m.number DESC LIMIT 1",
                    [session],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(number) = any else {
                let new = work.execute("UPDATE kin SET said = 1 WHERE said = 0", [])?;
                return Ok((new > 0).then(|| NEWS.into()));
            };
            mark(work, None, session, number)?;
            Ok(Some("Splint: a new message came. The `read` tool shows it.".into()))
        })
    }

    /// From now on `session` hears of every new message.
    pub fn listen(&self, session: &str) -> Result<()> {
        self.home.db().execute(
            "INSERT INTO sessions SELECT ?, coalesce(max(number), 0) FROM messages WHERE true
             ON CONFLICT DO NOTHING",
            [session],
        )?;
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

/// Notes that `session` knows of everything up to `number`.
pub fn mark(
    work: &rusqlite::Transaction<'_>,
    thread: Option<&Id>,
    session: &str,
    number: u64,
) -> Result<()> {
    work.execute(
        "UPDATE threads SET told = max(told, ?1) WHERE session = ?2 AND thread = ?3",
        params![number, session, thread],
    )?;
    work.execute(
        "UPDATE sessions SET told = max(told, ?1) WHERE session = ?2",
        params![number, session],
    )?;
    Ok(())
}
