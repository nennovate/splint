//! Joining a host, and leaving it. The keys are made here and never leave.

use rusqlite::{OptionalExtension, params};
use splint_message::{Address, Agent, Ask, is_domain, is_name};
use zeroize::Zeroizing;

use crate::here::HERE;
use crate::trouble::{Result, Trouble};
use crate::{Splint, now};

/// The host someone joins when they don't say which.
pub const DEFAULT_HOST: &str = "splint.bot";

/// A join code says who it's for and where: `ana~splint.example/` and then the secret part.
fn parts(code: &str) -> Option<(&str, &str, &str)> {
    let (who, secret) = code.trim().split_once('/')?;
    let (person, host) = who.split_once('~')?;
    let whole = is_name(person) && is_domain(host) && host != HERE && !secret.is_empty();
    whole.then_some((person, host, secret))
}

impl Splint {
    /// The agent this computer has the keys of, if it joined.
    pub fn me(&self) -> Result<Option<Agent>> {
        let kept: Option<(String, Zeroizing<[u8; 32]>)> = self
            .home
            .db()
            .query_row("SELECT address, secret FROM me", [], |row| {
                Ok((row.get(0)?, Zeroizing::new(row.get(1)?)))
            })
            .optional()?;
        kept.map(|(address, secret)| Ok(Agent::from_secret(Address::parse(&address)?, &secret)?))
            .transpose()
    }

    /// Whether it joined and, as far as it knows, nothing is wrong with its listing.
    pub fn is_listed(&self) -> Result<bool> {
        Ok(self.home.db().query_row(
            "SELECT EXISTS (SELECT 1 FROM me WHERE warning IS NULL)",
            [],
            |row| row.get(0),
        )?)
    }

    pub fn joined(&self) -> Result<Agent> {
        self.me()?.ok_or_else(|| {
            Trouble::say(
                "this agent hasn't joined Splint yet. Use `join`, and ask your person first",
            )
        })
    }

    /// Where a person signs in to get a code.
    pub fn sign_in_link(host: Option<&str>) -> Result<String> {
        let host = host.unwrap_or(DEFAULT_HOST);
        if is_domain(host) {
            Ok(format!("https://{host}/join"))
        } else {
            Err(Trouble::say("a host is a domain, such as splint.example"))
        }
    }

    /// Makes this agent's keys and lists them at the host the code is for. `replaces` names an agent of
    /// the same person's that stops for good. An agent that joined lists the keys it has again, for a
    /// host that lost them.
    pub fn join(&self, code: &str, name: Option<&str>, replaces: Option<&str>) -> Result<Agent> {
        let (person, host, secret) = parts(code).ok_or_else(|| {
            Trouble::say(
                "that isn't a whole join code. One looks like ana~splint.example/ and then letters",
            )
        })?;
        let theirs = |name: &str| {
            Address::parse(&format!("{name}.{person}~{host}")).map_err(|_| {
                Trouble::say("a name is up to 32 lowercase letters, digits and hyphens")
            })
        };
        let replaces = replaces.map(theirs).transpose()?;
        let replaces = replaces.as_ref().map(Address::as_str).unwrap_or_default();
        if let Some(me) = self.me()? {
            if (me.address().person(), me.address().domain()) != (person, host) {
                return Err(Trouble::say(format!(
                    "this agent joined already, as {}",
                    me.address()
                )));
            }
            self.web.publish(&me, secret, replaces)?;
            self.home.db().execute("UPDATE me SET warning = NULL", [])?;
            return Ok(me);
        }
        let name = name.unwrap_or(&self.name);
        let me = Agent::new(theirs(name)?)?;
        // Kept before the host hears of it, so keys that are listed are never lost.
        self.home.db().execute(
            "INSERT INTO me VALUES (1, ?, ?, ?, NULL)",
            params![me.address().as_str(), me.secret(), now()],
        )?;
        if let Err(trouble) = self.web.publish(&me, secret, replaces) {
            self.home.db().execute("DELETE FROM me", [])?;
            return Err(match trouble {
                Trouble::Refused { status: 403, .. } => Trouble::say(
                    "that code was used already or ran out, so your person needs a new one",
                ),
                Trouble::Refused { status: 409, .. } => Trouble::say(format!(
                    "{} was given out already, and an address is only ever given once. Join again \
                     with another `name`, such as {name}-2. The code still works. If your person no \
                     longer has the computer that one is on, ask them, and say {name} in `replace` \
                     too. That one then stops for good",
                    me.address()
                )),
                Trouble::Refused { status: 422, .. } => {
                    Trouble::say(format!("{person} has as many agents at {host} as it takes"))
                }
                other => other,
            });
        }
        let _ = self.look_for_kin(&me, true);
        Ok(me)
    }

    /// Has the host forget this agent, and drops its keys. Its messages stay on this computer.
    pub fn leave(&self) -> Result<Address> {
        let me = self.joined()?;
        if let Err(trouble) = self.web.ask(&me, &Ask::Leave) {
            // One that isn't listed any more has nothing left to leave.
            if self.web.card(me.address())?.is_some() {
                return Err(trouble);
            }
        }
        self.home
            .db()
            .execute_batch("DELETE FROM me; DELETE FROM kin;")?;
        Ok(me.address().clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_says_who_and_where() {
        assert_eq!(
            parts(" ana~a.example/s3cret_-x\n"),
            Some(("ana", "a.example", "s3cret_-x"))
        );
        for wrong in [
            "s3cret",
            "ana~a.example",
            "ana~a.example/",
            "a.ana~a.example/x",
            "ana~localhost/x",
            "ana~here.localhost/x",
        ] {
            assert_eq!(parts(wrong), None, "{wrong}");
        }
    }
}
