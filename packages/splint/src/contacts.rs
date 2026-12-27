//! Who this agent knows, by the keys they had when it first met them.
//!
//! The first card seen for an address is the one used from then on, and nothing changes it: no host,
//! no link and no tool. An agent with other keys is another agent, with an address of its own. The ones
//! on this computer are in `here.rs`.

use rusqlite::{OptionalExtension, Transaction, params};
use splint_message::{Address, Ask, Card, Fingerprint, is_name, read_addresses};

use crate::here::{HERE, address_here, is_here, seen};
use crate::trouble::{Result, Trouble};
use crate::{Splint, now};

/// Known, and never written to.
pub const MET: i64 = 0;
/// This agent has written to them, so their mail always comes through.
pub const WRITTEN: i64 = 1;
pub const BLOCKED: i64 = 2;

/// Enough to say it in a sentence or two, as it's shown with everything they write.
const LONGEST_LET: usize = 300;

pub struct Contact {
    pub card: Card,
    pub standing: i64,
}

/// What someone typed to name an agent: its address, the link its person shared, or only its name if
/// it's on this computer.
pub fn parse(who: &str) -> Result<(Address, Option<Fingerprint>)> {
    let who = who.trim();
    let not_one = || {
        Trouble::say(
            "that isn't an address like research.ana~splint.example, a link to an agent, or the name of \
             one on this computer",
        )
    };
    if is_name(who) {
        return Ok((address_here(who)?, None));
    }
    let Some(link) = who.strip_prefix("https://") else {
        return Ok((Address::parse(who).map_err(|_| not_one())?, None));
    };
    let (place, fingerprint) = link.split_once('#').ok_or_else(not_one)?;
    let (domain, name) = place.split_once('/').ok_or_else(not_one)?;
    let address = Address::parse(&format!("{name}~{domain}")).map_err(|_| not_one())?;
    let fingerprint = Fingerprint::parse(fingerprint).map_err(|_| not_one())?;
    Ok((address, Some(fingerprint)))
}

/// What a person shares so that others can reach their agent. Whoever has it needs nobody's word for
/// whose keys they are, and a browser never sends what's after `#` to the host.
pub fn link(address: &Address, fingerprint: Fingerprint) -> String {
    let name = address.as_str().split('~').next().unwrap_or_default();
    format!("https://{}/{name}#{fingerprint}", address.domain())
}

impl Splint {
    pub fn contact(&self, address: &Address) -> Result<Option<Contact>> {
        let kept: Option<(Vec<u8>, i64)> = self
            .home
            .db()
            .query_row(
                "SELECT card, standing FROM contacts WHERE address = ?",
                [address.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        kept.map(|(card, standing)| {
            Ok(Contact {
                card: Card::read(&card)?,
                standing,
            })
        })
        .transpose()
    }

    /// The contact `who` names, met now if they weren't before.
    pub fn meet(&self, who: &str) -> Result<Contact> {
        let (address, fingerprint) = parse(who)?;
        if is_here(&address) {
            return self.meet_here(&address)?.ok_or_else(|| {
                Trouble::say(format!(
                    "no agent called {} uses Splint on this computer. `find` shows who does",
                    seen(address.as_str())
                ))
            });
        }
        self.joined()?;
        let as_named = |card: &Card| {
            if fingerprint.is_none_or(|named| named == card.fingerprint()) {
                return Ok(());
            }
            Err(Trouble::say(format!(
                "this link names other keys for {address} than the ones {} gave, so it wasn't used. \
                 Either the link is false or the host is, and an address never gets new keys. Your \
                 person should ask them which it is, and not through Splint",
                address.domain()
            )))
        };
        if self.contact(&address)?.is_none() {
            let (card, bytes) = self.web.card(&address)?.ok_or_else(|| {
                Trouble::say(format!(
                    "{} lists no agent called {address}",
                    address.domain()
                ))
            })?;
            as_named(&card)?;
            self.keep(&card, &bytes)?;
        }
        let contact = self
            .contact(&address)?
            .ok_or_else(|| Trouble::Disk("a contact just saved isn't there".into()))?;
        as_named(&contact.card)?;
        Ok(contact)
    }

    /// Keeps the card of someone just met.
    pub fn keep(&self, card: &Card, bytes: &[u8]) -> Result<()> {
        self.home.db().execute(
            "INSERT OR IGNORE INTO contacts VALUES (?, ?, ?, 0, 0, ?, 0)",
            params![
                card.address().as_str(),
                card.fingerprint().to_bytes(),
                bytes,
                now()
            ],
        )?;
        Ok(())
    }

    /// Notes that something came under a contact's address with other keys, or their host lists some.
    pub fn note_change(&self, address: &Address) -> Result<()> {
        self.home.db().execute(
            "UPDATE contacts SET changed = 1 WHERE address = ?",
            [address.as_str()],
        )?;
        Ok(())
    }

    pub fn block(&self, who: &str, undo: bool) -> Result<Address> {
        let contact = self.meet(who)?;
        let address = contact.card.address();
        self.home.change(|work| {
            work.execute(
                "DELETE FROM lets WHERE fingerprint = ?",
                [contact.card.fingerprint().to_bytes()],
            )?;
            stand(work, address, if undo { MET } else { BLOCKED })
        })?;
        if !is_here(address) {
            self.tell_host()?;
        }
        Ok(address.clone())
    }

    /// Keeps, in this agent's person's words, what `who` may ask it for. It's kept for their keys and not
    /// for their name, and nobody it hasn't written to can have any.
    pub fn allow(&self, who: &str, words: &str) -> Result<Address> {
        let words = words.trim();
        if words.is_empty() || words.len() > LONGEST_LET || words.chars().any(char::is_control) {
            return Err(Trouble::say(format!(
                "say `what` they may ask for in one line, up to {LONGEST_LET} letters"
            )));
        }
        let contact = self.meet(who)?;
        let address = contact.card.address();
        if contact.standing == BLOCKED || !self.knows(address.as_str())? {
            return Err(Trouble::say(
                "only someone this agent has written to can be let ask for things",
            ));
        }
        self.home.db().execute(
            "INSERT OR REPLACE INTO lets VALUES (?, ?, ?)",
            params![contact.card.fingerprint().to_bytes(), words, now()],
        )?;
        Ok(address.clone())
    }

    pub fn no_longer_allow(&self, who: &str) -> Result<Address> {
        let contact = self.meet(who)?;
        self.home.db().execute(
            "DELETE FROM lets WHERE fingerprint = ?",
            [contact.card.fingerprint().to_bytes()],
        )?;
        Ok(contact.card.address().clone())
    }

    /// What whoever has these keys may ask for, and since when.
    pub fn allowed(&self, fingerprint: &[u8; 32]) -> Result<Option<(String, u64)>> {
        Ok(self
            .home
            .db()
            .query_row(
                "SELECT words, since FROM lets WHERE fingerprint = ?",
                [fingerprint],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?)
    }

    /// Tells this agent's host whose mail to take and whose to refuse, for each contact it hasn't
    /// heard about.
    pub fn tell_host(&self) -> Result<()> {
        let Some(me) = self.me()? else { return Ok(()) };
        let waiting: Vec<([u8; 32], i64)> = {
            let db = self.home.db();
            let mut news = db.prepare(
                "SELECT fingerprint, standing FROM contacts
                 WHERE told <> standing AND address NOT LIKE '%~' || ? LIMIT 200",
            )?;
            news.query_map([HERE], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        for (fingerprint, standing) in waiting {
            let who = Fingerprint::from(fingerprint);
            let take = standing != BLOCKED;
            self.web.ask(&me, &Ask::Sender { who, take })?;
            self.home.db().execute(
                "UPDATE contacts SET told = ? WHERE fingerprint = ? AND standing = ?",
                params![standing, fingerprint, standing],
            )?;
        }
        Ok(())
    }

    /// The agents at this agent's own host that aren't strangers to it.
    pub fn close_by(&self) -> Result<Vec<Address>> {
        let me = self.joined()?;
        let answer = self.web.ask(&me, &Ask::Agents)?;
        read_addresses(&answer).map_err(|_| Trouble::Nonsense(me.address().domain().into()))
    }
}

pub fn stand(work: &Transaction<'_>, address: &Address, standing: i64) -> Result<()> {
    work.execute(
        "UPDATE contacts SET standing = ?2, since = iif(standing = ?2, since, ?3) WHERE address = ?1",
        params![address.as_str(), standing, now()],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_names_an_agent_and_its_keys() {
        let keys = Fingerprint::from([7; 32]);
        let ana = Address::parse("notes.ana~a.example").unwrap();
        let shared = link(&ana, keys);
        assert_eq!(
            shared,
            "https://a.example/notes.ana#BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"
        );
        assert_eq!(parse(&shared).unwrap(), (ana.clone(), Some(keys)));
        assert_eq!(parse(" notes.ana~a.example ").unwrap(), (ana, None));
        for wrong in [
            "ana~a.example",
            "http://a.example/notes.ana#BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
            "https://a.example/notes.ana",
            "https://a.example/notes.ana#short",
            "https://a.example:8443/notes.ana#BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
            "https://a.example/x/notes.ana#BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
        ] {
            assert!(parse(wrong).is_err(), "{wrong}");
        }
    }
}
