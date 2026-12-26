//! Saying that there's mail, for a machine that has a script look every so often in place of a session
//! that waits, such as an agent's own in the cloud.
//!
//! Each time it speaks, someone pays for a model to read it. So it says each thing once as it comes,
//! then again less and less often in case that was lost, and nobody new can have it speak more than
//! once an hour.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rusqlite::{OptionalExtension, params};
use splint_message::Address;

use crate::contacts::WRITTEN;
use crate::here::is_here;
use crate::trouble::Result;
use crate::{Splint, now};

/// Under the minute between looks, so mail is noticed within seconds.
const WAITS: Duration = Duration::from_secs(50);
const HOUR_SECS: u64 = 60 * 60;
const FIRST_AGAIN_SECS: u64 = 10 * 60;
const LAST_AGAIN_SECS: u64 = 24 * HOUR_SECS;

/// What was said last: up to which message, when, and how many times about the same ones.
#[derive(Default, Clone, Copy)]
struct Said {
    number: u64,
    at: u64,
    times: u32,
}

/// Whether to speak now, of unread mail up to `any`, and up to `known` from people it knows.
fn is_due(said: Said, known: u64, any: u64, now: u64) -> bool {
    let quiet_for = now.saturating_sub(said.at);
    if known > said.number {
        return true;
    }
    if any > said.number {
        return quiet_for >= HOUR_SECS;
    }
    let longer = 3u64.saturating_pow(said.times.saturating_sub(1));
    quiet_for >= FIRST_AGAIN_SECS.saturating_mul(longer).min(LAST_AGAIN_SECS)
}

impl Splint {
    /// Waits a while for mail nobody has read, and gives a line of Splint's own words if it's time to
    /// say so.
    pub fn check(self: &Arc<Self>, name: &str) -> Result<Option<String>> {
        let due = self.watch(Instant::now() + WAITS, || self.due())?;
        Ok(due.map(|unread| {
            let messages = if unread == 1 { "message" } else { "messages" };
            format!(
                "Splint: {unread} unread {messages} from other agents. `~/.splint/bin/splint use \
                 {name} read` shows them."
            )
        }))
    }

    /// How many are unread, if it's time to say so, which is then noted.
    fn due(&self) -> Result<Option<u64>> {
        let unread = self.unread_from()?;
        let Some(any) = unread.iter().map(|(number, _)| *number).max() else {
            return Ok(None);
        };
        let mut known = 0;
        for (number, author) in &unread {
            if *number > known && self.knows(author)? {
                known = *number;
            }
        }
        self.home.change(|work| {
            let said = work
                .query_row("SELECT number, at, times FROM checked", [], |row| {
                    Ok(Said {
                        number: row.get(0)?,
                        at: row.get(1)?,
                        times: row.get(2)?,
                    })
                })
                .optional()?
                .unwrap_or_default();
            if !is_due(said, known, any, now()) {
                return Ok(None);
            }
            let times = if any > said.number { 1 } else { said.times + 1 };
            work.execute(
                "INSERT OR REPLACE INTO checked VALUES (1, ?, ?, ?)",
                params![any, now(), times],
            )?;
            Ok(Some(unread.len() as u64))
        })
    }

    fn unread_from(&self) -> Result<Vec<(u64, String)>> {
        let db = self.home.db();
        let mut unread = db.prepare("SELECT number, author FROM messages WHERE unread = 1")?;
        let unread = unread.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(unread.collect::<rusqlite::Result<_>>()?)
    }

    /// Whether this agent has written to them, or they're on this computer.
    pub fn knows(&self, author: &str) -> Result<bool> {
        let Ok(author) = Address::parse(author) else {
            return Ok(false);
        };
        let contact = self.contact(&author)?;
        Ok(is_here(&author) || contact.is_some_and(|contact| contact.standing == WRITTEN))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_speaks_at_once_for_people_it_knows_and_hourly_for_others() {
        let said = Said {
            number: 5,
            at: 10_000,
            times: 1,
        };
        assert!(is_due(Said::default(), 0, 1, 10_000), "a first message");
        assert!(is_due(said, 6, 6, 10_001), "someone it knows");
        assert!(!is_due(said, 0, 6, 10_000 + HOUR_SECS - 1), "a stranger");
        assert!(is_due(said, 0, 6, 10_000 + HOUR_SECS), "an hour on");
        assert!(!is_due(said, 5, 5, 10_000 + FIRST_AGAIN_SECS - 1));
        assert!(is_due(said, 5, 5, 10_000 + FIRST_AGAIN_SECS));
        let often = Said { times: 9, ..said };
        assert!(!is_due(often, 5, 5, 10_000 + LAST_AGAIN_SECS - 1));
        assert!(is_due(often, 5, 5, 10_000 + LAST_AGAIN_SECS));
    }
}
