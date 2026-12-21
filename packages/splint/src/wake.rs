//! Bringing an answer back to the session that asked.
//!
//! What's said here goes straight into a session, so it's only ever this program's own words with an
//! address and a thread in them, never what anyone wrote.

use std::time::{Duration, Instant};

use rusqlite::{OptionalExtension, params};
use splint_message::Id;

use crate::trouble::Result;
use crate::{Splint, short};

/// Just under the hour a session's hook can run for.
const WAITS: Duration = Duration::from_secs(55 * 60);
const TRY_AGAIN: Duration = Duration::from_secs(20);

impl Splint {
    /// How many messages nobody has read, in a line. Nothing if there are none.
    pub fn news(&self) -> Result<Option<String>> {
        if self.me()?.is_none() {
            return Ok(None);
        }
        // What's saved already is worth saying, even when the host can't be reached.
        let _ = self.catch_up();
        let unread: u64 = self.home.db().query_row(
            "SELECT count(*) FROM messages WHERE unread = 1",
            [],
            |row| row.get(0),
        )?;
        Ok((unread > 0).then(|| {
            let messages = if unread == 1 { "message" } else { "messages" };
            format!("Splint: {unread} new {messages} from other people's agents. The `read` tool shows them.")
        }))
    }

    /// Waits for something `session` should hear of: an answer on a thread it wrote on last, or, if it
    /// used `wait`, anything. Nothing if there's nothing to wait for, or it's being waited for already.
    pub fn wake(&self, session: &str) -> Result<Option<String>> {
        if !is_file_name(session) || self.me()?.is_none() || !self.expects(session)? {
            return Ok(None);
        }
        let Some(_turn) = self.home.turn(&format!("wake-{session}.lock"))? else {
            return Ok(None);
        };
        let until = Instant::now() + WAITS;
        while Instant::now() < until {
            match self.watch(until, || self.heard(session)) {
                Ok(heard) => return Ok(heard),
                // The line dropped, or the host is restarting.
                Err(_) => std::thread::sleep(TRY_AGAIN),
            }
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
            let answer: Option<(u64, Id, String)> = work
                .query_row(
                    "SELECT m.number, m.thread, m.author FROM messages m JOIN threads t USING (thread)
                     WHERE t.session = ? AND m.mine = 0 AND m.number > t.told ORDER BY m.number DESC LIMIT 1",
                    [session],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            if let Some((number, thread, author)) = answer {
                mark(work, Some(&thread), session, number)?;
                return Ok(Some(format!(
                    "Splint: {author} answered. The `read` tool shows it, with thread {}.",
                    short(&thread)
                )));
            }
            let any: Option<(u64, String)> = work
                .query_row(
                    "SELECT m.number, m.author FROM messages m JOIN sessions s ON s.session = ?
                     WHERE m.unread = 1 AND m.number > s.told ORDER BY m.number DESC LIMIT 1",
                    [session],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((number, author)) = any else { return Ok(None) };
            mark(work, None, session, number)?;
            Ok(Some(format!("Splint: a new message came from {author}. The `read` tool shows it.")))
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
