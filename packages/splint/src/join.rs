//! Joining a host, and leaving it. The keys are made here and never leave.

use std::thread::sleep;
use std::time::{Duration, Instant};

use aws_lc_rs::{digest, rand};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::{OptionalExtension, params};
use splint_message::{Address, Agent, Ask, is_domain, is_name};
use zeroize::Zeroizing;

use crate::here::HERE;
use crate::trouble::{Result, Trouble};
use crate::{Splint, now};

/// The host someone joins when they don't say which.
pub const DEFAULT_HOST: &str = "splint.bot";
/// How long a link is waited on, from when it was made.
const LINK_LASTS_SECS: u64 = 24 * 60 * 60;
/// Under the minute some programs give a tool.
const WAITS: Duration = Duration::from_secs(50);
const LOOKS: Duration = Duration::from_secs(2);

/// How joining is going.
pub enum Joining {
    In(Box<Agent>),
    /// Its person has yet to sign in at this link.
    At(String),
}

/// A link that was given out. The code never leaves this computer but for its host: the link has only
/// its hash, so whoever sees the link can't join with it.
struct Asking {
    host: String,
    code: String,
    name: Option<String>,
    replaces: Option<String>,
}

impl Asking {
    fn link(&self) -> String {
        let hash = digest::digest(&digest::SHA256, self.code.as_bytes());
        let hash = URL_SAFE_NO_PAD.encode(hash);
        format!("https://{}/join?for={hash}", self.host)
    }
}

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

    /// Gives a link for this agent's person to sign in at, or, once it's been given, waits a while for
    /// them and joins.
    pub fn join_by_link(
        &self,
        host: Option<&str>,
        name: Option<&str>,
        replaces: Option<&str>,
    ) -> Result<Joining> {
        let kept = self.asking()?;
        let host = host.or(kept.as_ref().map(|kept| kept.host.as_str()));
        let host = host.unwrap_or(DEFAULT_HOST).to_owned();
        if !is_domain(&host) || host == HERE {
            return Err(Trouble::say("a host is a domain, such as splint.example"));
        }
        let Some(kept) = kept.filter(|kept| kept.host == host) else {
            return Ok(Joining::At(self.ask_at(host, name, replaces)?.link()));
        };
        let until = Instant::now() + WAITS;
        loop {
            if let Some(person) = self.web.who_let_in(&host, &kept.code)? {
                let me = self.join(
                    &format!("{person}~{host}/{}", kept.code),
                    name.or(kept.name.as_deref()),
                    replaces.or(kept.replaces.as_deref()),
                )?;
                return Ok(Joining::In(Box::new(me)));
            }
            if Instant::now() >= until {
                return Ok(Joining::At(kept.link()));
            }
            sleep(LOOKS);
        }
    }

    fn asking(&self) -> Result<Option<Asking>> {
        let made_after = now().saturating_sub(LINK_LASTS_SECS);
        Ok(self
            .home
            .db()
            .query_row(
                "SELECT host, code, name, replaces FROM asking WHERE since > ?",
                [made_after],
                |row| {
                    Ok(Asking {
                        host: row.get(0)?,
                        code: row.get(1)?,
                        name: row.get(2)?,
                        replaces: row.get(3)?,
                    })
                },
            )
            .optional()?)
    }

    fn ask_at(&self, host: String, name: Option<&str>, replaces: Option<&str>) -> Result<Asking> {
        let mut code = [0; 24];
        rand::fill(&mut code).map_err(|_| Trouble::Format(splint_message::Error::Crypto))?;
        let asking = Asking {
            host,
            code: URL_SAFE_NO_PAD.encode(code),
            name: name.map(str::to_owned),
            replaces: replaces.map(str::to_owned),
        };
        self.home.db().execute(
            "INSERT OR REPLACE INTO asking VALUES (1, ?, ?, ?, ?, ?)",
            params![
                asking.host,
                asking.code,
                asking.name,
                asking.replaces,
                now()
            ],
        )?;
        Ok(asking)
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
            self.home
                .db()
                .execute_batch("UPDATE me SET warning = NULL; DELETE FROM asking;")?;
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
        self.home.db().execute("DELETE FROM asking", [])?;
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
