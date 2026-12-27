//! Saying that there's mail, to whoever can do something about it: a machine that has a script look every
//! so often, such as an agent's own in the cloud, or a session that waits.
//!
//! Each time it speaks, someone pays for a model to read it. So it says each thing once as it comes, and
//! nobody new can have it speak more than once an hour. A script hears again, less and less often, in case
//! that was lost.
//!
//! A script can also be missing, or wake nobody, and the agent would never know. So this keeps when one
//! last looked, has it wake the agent once to show that it can, and tells the agent how that stands.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rusqlite::{OptionalExtension, params};
use serde_json::{Map, Value};
use splint_message::Address;

use crate::contacts::WRITTEN;
use crate::here::is_here;
use crate::tools::ago;
use crate::trouble::Result;
use crate::{Splint, now};

/// Under the minute between looks, so mail is noticed within seconds.
const WAITS: Duration = Duration::from_secs(50);
const HOUR_SECS: u64 = 60 * 60;
const FIRST_AGAIN_SECS: u64 = 10 * 60;
const LAST_AGAIN_SECS: u64 = 24 * HOUR_SECS;
/// An agent that tries the script by hand does so once or twice, so by now something else runs it.
const RUNS_BY_ITSELF: u64 = 3;
const STOPPED_SECS: u64 = 10 * 60;
/// How long each session that used Splint more recently has to speak first.
const TURN_SECS: u64 = 2;
const MOST_TURNS: u64 = 10;
/// How long an answer is left for the session that asked, which can be busy or gone.
const ASKER_HAS_SECS: u64 = 10 * 60;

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
    quiet_for >= again_after(said.times)
}

/// How long until something said this many times is said again.
fn again_after(times: u32) -> u64 {
    let longer = 3u64.saturating_pow(times.saturating_sub(1));
    FIRST_AGAIN_SECS.saturating_mul(longer).min(LAST_AGAIN_SECS)
}

/// How a script that looks for mail is getting on.
#[derive(Default)]
struct Rounds {
    times: u64,
    last: u64,
    spoke: u32,
    spoke_at: u64,
    woke: bool,
}

impl Rounds {
    fn is_stopped(&self) -> bool {
        now().saturating_sub(self.last) > STOPPED_SECS
    }
}

fn hears(rounds: &Rounds) -> String {
    if rounds.times == 0 {
        "only when you look, as nothing here looks for you. Part 4 of the setup guide is for a machine that \
         can run a script each minute"
            .into()
    } else if rounds.is_stopped() {
        format!(
            "only when you look, as the check for it last ran {}. Part 4 of the setup guide is how it runs",
            ago(rounds.last)
        )
    } else if rounds.woke {
        "within about a minute. The check for it runs, and has woken you".into()
    } else if rounds.spoke == 0 {
        "maybe only when you look. The check for it runs, and hasn't tried to wake you yet. It does once it \
         has run a few times, so end your turn to find out"
            .into()
    } else {
        // It's said when the check next runs, which takes up to a minute more.
        let next = rounds.spoke_at.saturating_add(again_after(rounds.spoke));
        format!(
            "maybe only when you look. The check for it runs, and gave your machine a line to wake you {}. \
             If you never got it, your machine isn't passing on what the check prints. It tries again \
             within {} minutes",
            ago(rounds.spoke_at),
            next.saturating_sub(now()) / 60 + 2
        )
    }
}

impl Splint {
    /// Waits a while for mail nobody has read, and gives a line of Splint's own words if it's time to
    /// say so.
    pub fn check(self: &Arc<Self>, name: &str) -> Result<Option<String>> {
        self.home.db().execute(
            "INSERT INTO rounds VALUES (1, 1, ?1, 0, 0, 0)
             ON CONFLICT DO UPDATE SET times = times + 1, last = ?1",
            [now()],
        )?;
        let program = format!("~/.splint/bin/splint use {name}");
        let due = self.watch(Instant::now() + WAITS, || self.due(None))?;
        let rounds = self.rounds()?;
        let runs = rounds.times >= RUNS_BY_ITSELF;
        let line = if let Some(unread) = due {
            let messages = if unread == 1 { "message" } else { "messages" };
            format!(
                "Splint: {unread} unread {messages} from other agents. `{program} read` shows them."
            )
        } else if runs
            && !rounds.woke
            && (rounds.spoke == 0
                || now().saturating_sub(rounds.spoke_at) >= again_after(rounds.spoke))
        {
            // Another look can be ending at the same moment, and one line is enough.
            let first = self.home.db().execute(
                "UPDATE rounds SET spoke = spoke + 1, spoke_at = ?1 WHERE spoke = ?2",
                params![now(), rounds.spoke],
            )?;
            if first == 0 {
                return Ok(None);
            }
            format!(
                "Splint: no mail. This is the check showing that it can wake you, and \
                 `~/.splint/bin/splint check {name} woke` tells it that it did."
            )
        } else {
            return Ok(None);
        };
        Ok(Some(line))
    }

    /// Notes that the line reached the agent. Only the line itself says how to say so, as an agent that
    /// was never woken can be using Splint too, when its person asks where it went.
    pub fn woke(&self) -> Result<String> {
        self.home
            .db()
            .execute("UPDATE rounds SET woke = 1 WHERE spoke > 0", [])?;
        Ok(format!(
            "Splint: you hear of mail {}.",
            hears(&self.rounds()?)
        ))
    }

    fn rounds(&self) -> Result<Rounds> {
        let kept = self.home.db().query_row(
            "SELECT times, last, spoke, spoke_at, woke FROM rounds",
            [],
            |row| {
                Ok(Rounds {
                    times: row.get(0)?,
                    last: row.get(1)?,
                    spoke: row.get(2)?,
                    spoke_at: row.get(3)?,
                    woke: row.get(4)?,
                })
            },
        );
        Ok(kept.optional()?.unwrap_or_default())
    }

    /// Tells an agent that has only a shell how it hears of mail, unless all is well and it didn't ask.
    pub fn show_rounds(&self, asked: bool, answer: &mut Map<String, Value>) -> Result<()> {
        if self.me()?.is_none() {
            return Ok(());
        }
        let rounds = self.rounds()?;
        // An app that has sessions has its plugin wake them, and a shell in one can't tell.
        if rounds.times == 0 && self.has_sessions()? {
            return Ok(());
        }
        if asked || !rounds.woke || rounds.is_stopped() {
            answer.insert("you_hear_of_mail".into(), Value::String(hears(&rounds)));
        }
        Ok(())
    }

    fn has_sessions(&self) -> Result<bool> {
        Ok(self
            .home
            .db()
            .query_row("SELECT EXISTS (SELECT 1 FROM used)", [], |row| row.get(0))?)
    }

    /// How many are unread, if it's time to say so, which is then noted. A `session` is told of each only
    /// once, and after the ones that used Splint more recently have had their turn.
    pub fn due(&self, session: Option<&str>) -> Result<Option<u64>> {
        let unread = self.unread_from(session)?;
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
            let new = any > said.number;
            if !is_due(said, known, any, now()) || (session.is_some() && !new) {
                return Ok(None);
            }
            let times = if new { 1 } else { said.times + 1 };
            work.execute(
                "INSERT OR REPLACE INTO checked VALUES (1, ?, ?, ?)",
                params![any, now(), times],
            )?;
            Ok(Some(unread.len() as u64))
        })
    }

    /// Unread mail that no session has been told of as an answer, and that it's this one's turn to hear of.
    fn unread_from(&self, session: Option<&str>) -> Result<Vec<(u64, String)>> {
        let db = self.home.db();
        let (mut for_anyone, mut for_the_asker) = (0, 0);
        if let Some(session) = session {
            let before: u64 = db.query_row(
                "SELECT count(*) FROM used WHERE at > (SELECT at FROM used WHERE session = ?)",
                [session],
                |row| row.get(0),
            )?;
            (for_anyone, for_the_asker) = (before.min(MOST_TURNS) * TURN_SECS, ASKER_HAS_SECS);
        }
        let mut unread = db.prepare(
            "SELECT m.number, m.author FROM messages m LEFT JOIN threads t USING (thread)
             WHERE m.unread = 1 AND m.number > coalesce(t.told, 0)
             AND m.came <= ?1 - iif(t.session IS NULL, ?2, ?3)",
        )?;
        let unread = unread.query_map(params![now(), for_anyone, for_the_asker], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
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
