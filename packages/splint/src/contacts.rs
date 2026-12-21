//! Who this agent knows, by the keys they had when it first met them.
//!
//! The first card seen for an address is the one used from then on. A host that lists other keys later
//! changes nothing here: only a link with the new fingerprint does, and the person gets that from the
//! contact themselves.

use rusqlite::{OptionalExtension, Transaction, params};
use splint_message::{Address, Ask, Card, Fingerprint, read_addresses};

use crate::trouble::{Result, Trouble};
use crate::{Splint, now};

/// Known, and never written to.
pub const MET: i64 = 0;
/// This agent has written to them, so their mail always comes through.
pub const WRITTEN: i64 = 1;
pub const BLOCKED: i64 = 2;

pub struct Contact {
    pub card: Card,
    pub standing: i64,
}

/// What someone typed to name an agent: its address, or the link its person shared.
pub fn parse(who: &str) -> Result<(Address, Option<Fingerprint>)> {
    let who = who.trim();
    let not_one = || {
        Trouble::say(
            "that isn't an address like research.ana~splint.example, or a link to an agent",
        )
    };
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
        let known =
            |contact: &Contact| fingerprint.is_none_or(|named| named == contact.card.fingerprint());
        if let Some(contact) = self.contact(&address)?.filter(known) {
            return Ok(contact);
        }
        let (card, bytes) = self.web.card(&address)?.ok_or_else(|| {
            Trouble::say(format!(
                "{} lists no agent called {address}",
                address.domain()
            ))
        })?;
        if fingerprint.is_some_and(|expected| expected != card.fingerprint()) {
            return Err(Trouble::say(format!(
                "{} lists other keys for {address} than this link names, so nothing was sent. The \
                 link is old, or someone is in the way. Your person should get a new link from \
                 whoever gave them this one",
                address.domain()
            )));
        }
        self.keep(&card, &bytes)?;
        self.contact(&address)?
            .ok_or_else(|| Trouble::Disk("a contact just saved isn't there".into()))
    }

    /// Keeps a contact's card. New keys take the old ones' place, and start again as someone only met.
    pub fn keep(&self, card: &Card, bytes: &[u8]) -> Result<()> {
        self.home.db().execute(
            "INSERT INTO contacts VALUES (?1, ?2, ?3, 0, 0, ?4, 0) ON CONFLICT DO UPDATE SET
             standing = iif(standing = 2, 2, 0), told = 0, since = ?4, changed = 0,
             fingerprint = ?2, card = ?3 WHERE fingerprint <> ?2",
            params![
                card.address().as_str(),
                card.fingerprint().to_bytes(),
                bytes,
                now()
            ],
        )?;
        Ok(())
    }

    /// Notes that a contact's messages, or their host, have other keys now.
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
        self.home
            .change(|work| stand(work, address, if undo { MET } else { BLOCKED }))?;
        self.tell_host()?;
        Ok(address.clone())
    }

    /// Tells this agent's host whose mail to take and whose to refuse, for each contact it hasn't
    /// heard about.
    pub fn tell_host(&self) -> Result<()> {
        let Some(me) = self.me()? else { return Ok(()) };
        let waiting: Vec<([u8; 32], i64)> = {
            let db = self.home.db();
            let mut news = db.prepare(
                "SELECT fingerprint, standing FROM contacts WHERE told <> standing LIMIT 200",
            )?;
            news.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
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
