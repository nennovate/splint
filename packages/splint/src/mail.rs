//! Getting mail: it's fetched, checked, opened and saved here, and only then does the host forget it.

use std::sync::PoisonError;
use std::thread::sleep;
use std::time::{Duration, Instant};

use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use splint_message::{
    Address, Agent, Ask, Body, Card, FileRef, Id, MAX_SAVED, Message, Opened, new_id, open_file,
    read_mail,
};

use crate::contacts::BLOCKED;
use crate::post::queue;
use crate::trouble::{Result, Trouble};
use crate::{Splint, now, short};

/// More than a full mailbox comes to, 4 MiB at a time.
const ROUNDS: usize = 300;
/// How long mail that can't be opened yet is left before it's looked at again.
const LOOK_AGAIN: Duration = Duration::from_secs(10 * 60);
const CHECK_LISTING_SECS: u64 = 10 * 60;
/// Text past this is also saved as a file, so an agent can read it in pieces.
pub const LONG_TEXT: usize = 20_000;

/// Whether the host can forget a message.
#[derive(PartialEq)]
enum Then {
    Forget,
    Keep,
}

impl Splint {
    /// Fetches what's waiting, unless another session's program is at it already.
    pub fn catch_up(&self) -> Result<()> {
        let me = self.joined()?;
        let fetched = match self.home.turn("mail.lock")? {
            Some(_turn) => self.fetch(&me, false),
            None => Ok(()),
        };
        self.settle();
        fetched
    }

    /// What `look` finds, now or as mail comes in, up to `until`. One program here waits on the host at
    /// a time, and the rest see what it saves.
    pub fn watch<T>(
        &self,
        until: Instant,
        look: impl Fn() -> Result<Option<T>>,
    ) -> Result<Option<T>> {
        let me = self.joined()?;
        let mut first = true;
        loop {
            if let Some(found) = look()? {
                return Ok(Some(found));
            }
            if Instant::now() >= until {
                return Ok(None);
            }
            match self.home.turn("mail.lock")? {
                // The first look doesn't wait, as mail can be here that another program just saved.
                Some(_turn) => {
                    self.fetch(&me, !first)?;
                    first = false;
                }
                None => sleep(Duration::from_millis(500)),
            }
            self.settle();
        }
    }

    /// Everything that can wait for the next time: what a host hasn't been told, what's in the outbox,
    /// and a look at this agent's own listing. What fails is tried again then.
    pub fn settle(&self) {
        let _ = self.tell_host();
        let _ = self.flush();
        let _ = self.check_listing();
    }

    fn fetch(&self, me: &Agent, wait: bool) -> Result<()> {
        let mut wait = wait;
        let mut saved = Vec::new();
        for _ in 0..ROUNDS {
            let after = self.past();
            let ask = Ask::Mail {
                wait,
                after,
                saved: std::mem::take(&mut saved),
            };
            let answer = self.web.ask(me, &ask)?;
            let mail =
                read_mail(&answer).map_err(|_| Trouble::Nonsense(me.address().domain().into()))?;
            if mail.is_empty() {
                return Ok(());
            }
            for (number, bytes) in mail.into_iter().take(MAX_SAVED) {
                if self.take_in(me, bytes)? == Then::Forget {
                    saved.push(number);
                } else {
                    let mut skipped = self.skipped.lock().unwrap_or_else(PoisonError::into_inner);
                    *skipped = Some((number, Instant::now()));
                }
            }
            wait = false;
        }
        Ok(())
    }

    /// The number of the last message left at the host for now.
    fn past(&self) -> u64 {
        let mut skipped = self.skipped.lock().unwrap_or_else(PoisonError::into_inner);
        *skipped = skipped.filter(|(_, since)| since.elapsed() < LOOK_AGAIN);
        skipped.map_or(0, |(number, _)| number)
    }

    /// Checks, opens and saves one message. An error means the line dropped, so it's fetched again.
    fn take_in(&self, me: &Agent, bytes: &[u8]) -> Result<Then> {
        let Ok(message) = Message::read(bytes) else {
            return Ok(Then::Forget);
        };
        if self.has(&message)? {
            return Ok(Then::Forget);
        }
        let from = message.from();
        let card = match self.contact(from)? {
            Some(contact) if contact.standing == BLOCKED => return Ok(Then::Forget),
            Some(contact) if contact.card.fingerprint() == message.fingerprint() => contact.card,
            // Left at the host until the person has a link to the new keys, if they ever do.
            Some(_) => {
                self.note_change(from)?;
                return Ok(Then::Keep);
            }
            None => match self.web.card(from) {
                Ok(Some((card, listed))) if card.fingerprint() == message.fingerprint() => {
                    // It has to be theirs before they're kept as a contact.
                    if message.is_signed_by(&card).is_err() {
                        return Ok(Then::Forget);
                    }
                    self.keep(&card, &listed)?;
                    card
                }
                Ok(_) => return Ok(Then::Forget),
                Err(_) => return Ok(Then::Keep),
            },
        };
        let Ok(opened) = me.open(&message, &card, now()) else {
            return Ok(Then::Forget);
        };
        match &opened.body {
            Body::GotIt(id) => {
                self.home.db().execute(
                    "UPDATE deliveries SET state = 'arrived' WHERE id = ? AND address = ?",
                    params![id, opened.from.as_str()],
                )?;
                Ok(Then::Forget)
            }
            Body::Words {
                thread,
                text,
                files,
            } => self.save(me, &card, &opened, *thread, text, files),
        }
    }

    fn has(&self, message: &Message<'_>) -> Result<bool> {
        Ok(self.home.db().query_row(
            "SELECT EXISTS (SELECT 1 FROM messages WHERE sender = ? AND id = ?)",
            params![message.fingerprint().to_bytes(), message.id()],
            |row| row.get(0),
        )?)
    }

    fn save(
        &self,
        me: &Agent,
        card: &Card,
        opened: &Opened,
        thread: Id,
        text: &str,
        files: &[FileRef],
    ) -> Result<Then> {
        let folder = short(&new_id()?);
        let mut kept = Vec::new();
        for file in files {
            let sealed = self.web.ask(me, &Ask::File(file.listed.hash))?;
            if !file.listed.is(&sealed) {
                return Ok(Then::Keep);
            }
            kept.push(match open_file(file, sealed) {
                Ok(bytes) => {
                    let path = self.home.save(&folder, &file.name, &bytes)?;
                    json!({ "name": file.name, "path": path, "bytes": bytes.len() })
                }
                Err(_) => json!({ "name": file.name, "trouble": "it can't be opened" }),
            });
        }
        if text.len() > LONG_TEXT {
            let path = self
                .home
                .save(&folder, "whole-message.txt", text.as_bytes())?;
            kept.push(json!({ "name": "whole-message.txt", "path": path, "bytes": text.len() }));
        }
        // Only someone already on a thread can add to it, so an outsider's words are never taken for
        // the answer a session waits for.
        let thread = match self.others_on(&thread) {
            Ok(others) if !others.iter().any(|one| one == opened.from.as_str()) => new_id()?,
            _ => thread,
        };
        let others: Vec<&str> = opened
            .to
            .iter()
            .filter(|address| *address != me.address())
            .map(Address::as_str)
            .collect();
        let receipt = me.seal(&[card], &Body::GotIt(opened.id), now())?;
        self.home.change(|work| {
            let new = work.execute(
                "INSERT OR IGNORE INTO messages
                 (sender, id, mine, author, others, thread, at, text, files, unread)
                 VALUES (?, ?, 0, ?, ?, ?, ?, ?, ?, 1)",
                params![
                    card.fingerprint().to_bytes(),
                    opened.id,
                    opened.from.as_str(),
                    json!(others).to_string(),
                    thread,
                    opened.sent,
                    text,
                    Value::from(kept).to_string()
                ],
            )?;
            if new > 0 {
                queue(work, &receipt)?;
            }
            Ok(())
        })?;
        Ok(Then::Forget)
    }

    /// Looks this agent up as anyone else would, now and then, so a host that hands out other keys for
    /// it is noticed.
    fn check_listing(&self) -> Result<()> {
        let Some(me) = self.me()? else { return Ok(()) };
        let due: Option<bool> = self
            .home
            .db()
            .query_row(
                "UPDATE me SET checked = ?1 WHERE checked < ?2 RETURNING true",
                [now(), now().saturating_sub(CHECK_LISTING_SECS)],
                |row| row.get(0),
            )
            .optional()?;
        if due.is_none() {
            return Ok(());
        }
        let (address, host) = (me.address(), me.address().domain());
        let warning = match self.web.card(address)? {
            Some((card, _)) if card.fingerprint() == me.fingerprint() => None,
            Some(_) => Some(format!(
                "{host} now gives other keys for {address} than this computer's. If your person \
                 moved this agent to another computer, that's why, and this one no longer gets its \
                 mail. If they didn't, {host} may be letting someone else read mail meant for it, \
                 so tell them now"
            )),
            None => Some(format!(
                "{host} no longer lists {address}, so nobody new can reach it. Tell your person"
            )),
        };
        self.home
            .db()
            .execute("UPDATE me SET warning = ?", [warning])?;
        Ok(())
    }
}
