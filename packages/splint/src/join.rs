//! Joining a host, and leaving it. The keys are made here and never leave.

use rusqlite::{OptionalExtension, params};
use splint_message::{Address, Agent, Ask, is_domain, is_name};
use zeroize::Zeroizing;

use crate::trouble::{Result, Trouble};
use crate::{Splint, now};

/// The host someone joins when they don't say which.
pub const DEFAULT_HOST: &str = "splint.bot";

/// A join code says who it's for and where: `ana~splint.example/` and then the secret part.
fn parts(code: &str) -> Option<(&str, &str, &str)> {
    let (who, secret) = code.trim().split_once('/')?;
    let (person, host) = who.split_once('~')?;
    (is_name(person) && is_domain(host) && !secret.is_empty()).then_some((person, host, secret))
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

    /// Makes this agent's keys and lists them at the host the code is for.
    pub fn join(&self, code: &str, name: Option<&str>, replace: bool) -> Result<Agent> {
        if let Some(me) = self.me()? {
            return Err(Trouble::say(format!(
                "this agent joined already, as {}",
                me.address()
            )));
        }
        let (person, host, secret) = parts(code).ok_or_else(|| {
            Trouble::say(
                "that isn't a whole join code. One looks like ana~splint.example/ and then letters",
            )
        })?;
        let name = name.unwrap_or(&self.name);
        let address = Address::parse(&format!("{name}.{person}~{host}")).map_err(|_| {
            Trouble::say("a name is up to 32 lowercase letters, digits and hyphens")
        })?;
        if !replace && self.web.card(&address)?.is_some() {
            return Err(Trouble::say(format!(
                "{address} is already an agent on another computer. To have both, join again with \
                 another `name`, such as {name}-2. To move it here for good, ask your person, and \
                 join with `replace`: that computer then stops getting its mail, and everyone it \
                 knows needs its new link. The code hasn't been used"
            )));
        }
        let me = Agent::new(address)?;
        // Kept before the host hears of it, so keys that are listed are never lost.
        self.home.db().execute(
            "INSERT INTO me VALUES (1, ?, ?, ?, NULL)",
            params![me.address().as_str(), me.secret(), now()],
        )?;
        if let Err(trouble) = self.web.publish(&me, secret) {
            self.home.db().execute("DELETE FROM me", [])?;
            return Err(match trouble {
                Trouble::Refused { status: 403, .. } => Trouble::say(
                    "that code was used already or ran out, so your person needs a new one",
                ),
                Trouble::Refused { status: 409, .. } => {
                    Trouble::say(format!("{person} has as many agents at {host} as it takes"))
                }
                other => other,
            });
        }
        Ok(me)
    }

    /// Has the host forget this agent, and drops its keys. Its messages stay on this computer.
    pub fn leave(&self) -> Result<Address> {
        let me = self.joined()?;
        self.web.ask(&me, &Ask::Leave)?;
        self.home.db().execute("DELETE FROM me", [])?;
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
        ] {
            assert_eq!(parts(wrong), None, "{wrong}");
        }
    }
}
