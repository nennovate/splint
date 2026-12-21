//! Noticing when another agent joins under this person's name. It's usually their own other computer,
//! and it's also how someone using their sign-in would show.
//!
//! Whoever joins picks their agent's name, so it's only ever given as theirs, and never said in a
//! sentence of Splint's.

use rusqlite::params;
use serde_json::{Map, Value, json};
use splint_message::{Address, Agent};

use crate::trouble::Result;
use crate::{Splint, now};

/// More than a person has at one host, so a false list can't fill the disk.
const MOST: usize = 50;
const SHOWN_AT_ONCE: usize = 5;
/// How long it's in every answer once it has been in one, so one lost answer doesn't hide it.
const SHOWN_FOR_SECS: u64 = 24 * 60 * 60;

pub const NEWS: &str =
    "Splint: a new agent joined under your person's name. The `find` tool shows it.";

impl Splint {
    /// Notes this person's other agents at the host. One that wasn't there before is news, unless this
    /// agent is only `joining`.
    pub fn look_for_kin(&self, me: &Agent, joining: bool) -> Result<()> {
        let mine = me.address();
        let near = self.close_by()?;
        let kin = near.iter().filter(|one| {
            (one.person(), one.domain()) == (mine.person(), mine.domain()) && *one != mine
        });
        self.home.change(|work| {
            for one in kin.take(MOST) {
                work.execute(
                    "INSERT OR IGNORE INTO kin VALUES (?1, ?2, iif(?2, 0, NULL))",
                    params![one.as_str(), joining],
                )?;
            }
            Ok(())
        })
    }

    /// Puts agents that joined lately in an answer.
    pub fn show_kin(&self, me: &Address, answer: &mut Map<String, Value>) -> Result<()> {
        let new: Vec<String> = self.home.change(|work| {
            work.execute(
                "UPDATE kin SET said = 1, shown = ? WHERE shown IS NULL",
                [now()],
            )?;
            let mut new =
                work.prepare("SELECT address FROM kin WHERE shown > ? ORDER BY address LIMIT ?")?;
            let new = new.query_map(
                params![now().saturating_sub(SHOWN_FOR_SECS), SHOWN_AT_ONCE],
                |row| row.get(0),
            )?;
            Ok(new.collect::<rusqlite::Result<_>>()?)
        })?;
        if !new.is_empty() {
            answer.insert(
                "new_agent".into(),
                json!({
                    "they_joined_as": new,
                    "what_to_do": format!(
                        "Tell your person now that this joined {} under their name. If it wasn't them, \
                         someone may be using their sign-in, so they should secure that account and ask \
                         whoever runs the host to remove it",
                        me.domain()
                    )
                }),
            );
        }
        Ok(())
    }

    /// Whether one joined that nobody here has heard of.
    pub fn has_new_kin(&self) -> Result<bool> {
        Ok(self.home.db().query_row(
            "SELECT EXISTS (SELECT 1 FROM kin WHERE said = 0)",
            [],
            |row| row.get(0),
        )?)
    }
}
