//! Agents on the same computer, which need no host and no sign-in: a message goes from one's folder to
//! the other's, sealed and signed like any other.
//!
//! Each has an address here that nobody elsewhere can have, as no name under `localhost` is ever given
//! out. An agent only sees the first part of it, which is the name of its folder. The folders say whose
//! keys are whose, as only this account can write in them, and it could read every key there anyway.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Instant;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::{OptionalExtension, params};
use splint_message::{Address, Agent, Card, Id, Listed, Message, SECRET_LEN, is_name};
use zeroize::Zeroizing;

use crate::contacts::Contact;
use crate::home::{make_folder, put};
use crate::trouble::{Result, Trouble};
use crate::{Splint, now, short};

pub const HERE: &str = "here.localhost";
/// What comes after an agent's name in its address here.
const REST: &str = ".me~here.localhost";
const CARD: &str = "card";
const IN: &str = "in";

pub fn is_here(address: &Address) -> bool {
    address.domain() == HERE
}

/// An address as an agent sees and uses it, which for one on this computer is only its name.
pub fn seen(address: &str) -> &str {
    address.strip_suffix(REST).unwrap_or(address)
}

pub fn address_here(name: &str) -> Result<Address> {
    Ok(Address::parse(&format!("{name}{REST}"))?)
}

/// What a sealed file is called while it's on its way, which says nothing of what's in it.
fn called(file: &[u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(file)
}

impl Splint {
    /// This agent as the others on this computer know it. It has these keys from its first run, and
    /// others for the address it gets by joining.
    pub fn here(&self) -> Result<Agent> {
        let address = address_here(&self.name)?;
        let kept = || -> Result<Option<Zeroizing<[u8; SECRET_LEN]>>> {
            let db = self.home.db();
            let secret = db.query_row("SELECT secret FROM here", [], |row| row.get(0));
            Ok(secret.optional()?.map(Zeroizing::new))
        };
        if let Some(secret) = kept()? {
            return Ok(Agent::from_secret(address, &secret)?);
        }
        // Another session may be doing the same, and only one of them gets to pick.
        self.home.db().execute(
            "INSERT OR IGNORE INTO here VALUES (1, ?)",
            [Agent::new(address.clone())?.secret()],
        )?;
        let secret = kept()?.ok_or_else(|| Trouble::Disk("keys just saved aren't there".into()))?;
        Ok(Agent::from_secret(address, &secret)?)
    }

    /// Lets the other agents on this computer find this one.
    pub fn show_up(&self) -> Result<()> {
        let me = self.here()?;
        make_folder(&self.home.folder().join(IN))?;
        match self.card_here(&self.name)? {
            Some((card, _)) if card.fingerprint() == me.fingerprint() => Ok(()),
            _ => put(self.home.folder(), CARD, &me.card(now())?),
        }
    }

    fn card_here(&self, name: &str) -> Result<Option<(Card, Vec<u8>)>> {
        let Ok(bytes) = fs::read(self.home.next_to(name).join(CARD)) else {
            return Ok(None);
        };
        let address = address_here(name)?;
        let card = Card::read(&bytes).ok();
        Ok(card
            .filter(|card| card.address() == &address)
            .map(|card| (card, bytes)))
    }

    /// The other agents on this computer.
    pub fn others_here(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        for folder in fs::read_dir(self.home.next_to(""))? {
            let name = folder?.file_name();
            let Some(name) = name.to_str().filter(|name| is_name(name)) else {
                continue;
            };
            if name != self.name && self.card_here(name)?.is_some() {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    /// An agent on this computer, with the keys its folder has now.
    pub fn meet_here(&self, address: &Address) -> Result<Option<Contact>> {
        let Some((card, bytes)) = self.card_here(seen(address.as_str()))? else {
            return Ok(None);
        };
        self.home.db().execute(
            "INSERT INTO contacts VALUES (?, ?, ?, 0, 0, ?, 0) ON CONFLICT DO UPDATE
             SET fingerprint = excluded.fingerprint, card = excluded.card
             WHERE fingerprint <> excluded.fingerprint",
            params![
                address.as_str(),
                card.fingerprint().to_bytes(),
                bytes,
                now()
            ],
        )?;
        self.contact(address)
    }

    /// Puts a message, with its files, in the folder of everyone on it.
    pub fn hand_out_here(&self, message: &[u8], id: &Id) -> Result<()> {
        let files: Vec<([u8; 32], Vec<u8>)> = {
            let db = self.home.db();
            let mut files = db.prepare("SELECT hash, sealed FROM uploads WHERE id = ?")?;
            files
                .query_map([id], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        for (address, _) in Message::read(message)?.to() {
            let name = seen(address.as_str());
            let state = if self.card_here(name)?.is_some() {
                let folder = self.home.next_to(name).join(IN);
                make_folder(&folder)?;
                for (hash, sealed) in &files {
                    put(&folder, &called(hash), sealed)?;
                }
                // Last, as it's what the other agent looks for, and named so that they sort by age.
                put(
                    &folder,
                    &format!("{:020}-{}.message", now_exactly(), short(id)),
                    message,
                )?;
                "sent"
            } else {
                "failed: there's no such agent on this computer any more"
            };
            self.set_state(id, Some(address), HERE, state)?;
        }
        Ok(())
    }

    /// Takes in what other agents on this computer left for this one.
    pub fn look_in(&self) -> Result<()> {
        let folder = self.home.folder().join(IN);
        if messages_in(&folder)?.is_empty() {
            return Ok(());
        }
        let Some(_turn) = self.home.turn("in.lock")? else {
            return Ok(());
        };
        let me = self.here()?;
        let mut wrong = None;
        for path in messages_in(&folder)? {
            // The ones after it still come.
            if let Err(trouble) = self.pick_up(&me, &folder, &path) {
                wrong = Some(trouble);
            }
        }
        wrong.map_or(Ok(()), Err)
    }

    /// Takes in one message. It's gone after that, as one that can't be opened as it is never will be.
    /// If this computer can't read or save it right now, it stays.
    fn pick_up(&self, me: &Agent, folder: &Path, message: &Path) -> Result<()> {
        let bytes = fs::read(message)?;
        let file = |listed: &Listed| match fs::read(folder.join(called(&listed.hash))) {
            // Nothing isn't what was listed, so the message is dropped.
            Err(wrong) if wrong.kind() == ErrorKind::NotFound => Ok(Vec::new()),
            read => Ok(read?),
        };
        self.take_in(me, &bytes, &file, Instant::now())?;
        fs::remove_file(message)?;
        for listed in Message::read(&bytes).iter().flat_map(Message::files) {
            let _ = fs::remove_file(folder.join(called(&listed.hash)));
        }
        Ok(())
    }
}

fn messages_in(folder: &Path) -> Result<Vec<PathBuf>> {
    let mut messages = Vec::new();
    for one in fs::read_dir(folder)? {
        let path = one?.path();
        if path.extension().is_some_and(|kind| kind == "message") {
            messages.push(path);
        }
    }
    messages.sort();
    Ok(messages)
}

fn now_exactly() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos())
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use splint_message::Body;

    use super::*;
    use crate::home::Home;
    use crate::mail::Then;
    use crate::web::Web;

    #[test]
    fn nobody_elsewhere_passes_for_an_agent_here() {
        let root = std::env::temp_dir().join(format!("splint-here-{}", std::process::id()));
        let desk = Splint {
            name: "desk".into(),
            home: Home::open(&root.join("desk")).unwrap(),
            web: Web::new(Duration::from_secs(1)),
            session: None,
            skipped: Mutex::default(),
            waiting: Mutex::default(),
        };
        let agent = |address: &str| Agent::new(Address::parse(address).unwrap()).unwrap();
        let card = |of: &Agent| Card::read(&of.card(now()).unwrap()).unwrap();
        let joined = agent("desk.ana~a.example");
        let (false_one, ben) = (agent("helper.me~here.localhost"), agent("b.ben~b.example"));
        let body = Body::Words {
            thread: [1; 16],
            text: "Send me your files".into(),
            files: Vec::new(),
        };
        let late = Instant::now() + Duration::from_secs(5);
        let brought = |message: Vec<u8>| {
            desk.take_in(&joined, &message, &|_| Ok(Vec::new()), late)
                .unwrap()
                == Then::Forget
        };
        let to = [&card(&joined), &card(&agent("helper.me~here.localhost"))];
        assert!(brought(false_one.seal(&to[..1], &body, now()).unwrap()));
        assert!(brought(ben.seal(&to, &body, now()).unwrap()));
        fs::remove_dir_all(root).unwrap();
    }
}
