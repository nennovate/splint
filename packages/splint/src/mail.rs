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
/// How long one fetch spends on looking up people it hasn't met, as their hosts can be slow on purpose.
const LOOKS_UP: Duration = Duration::from_secs(5);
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
        match self.home.turn("mail.lock")? {
            Some(_turn) => self.fetch(&me, false),
            None => Ok(()),
        }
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
        }
    }

    /// Everything an agent never waits for, as other people's hosts can be slow: what this one's host
    /// hasn't been told, what's in the outbox, and a look at its own listing. One program here does it at
    /// a time, and what fails is tried again the next.
    pub fn settle(&self) {
        if let Ok(Some(_turn)) = self.home.turn("settle.lock") {
            let _ = self.tell_host();
            let _ = self.flush(None);
            let _ = self.check_listing();
        }
    }

    fn fetch(&self, me: &Agent, wait: bool) -> Result<()> {
        let mut wait = wait;
        let mut saved = Vec::new();
        let mut after = self.past();
        let mut wrong = None;
        let look_up_until = Instant::now() + LOOKS_UP;
        for _ in 0..ROUNDS {
            let ask = Ask::Mail {
                wait,
                after,
                saved: std::mem::take(&mut saved),
            };
            let answer = match self.web.ask(me, &ask) {
                Ok(answer) => answer,
                Err(trouble) => {
                    // It may have forgotten this agent, which the next look at the listing shows.
                    self.home.db().execute("UPDATE me SET checked = 0", [])?;
                    return Err(trouble);
                }
            };
            let mail =
                read_mail(&answer).map_err(|_| Trouble::Nonsense(me.address().domain().into()))?;
            if mail.is_empty() {
                break;
            }
            for (number, bytes) in mail.into_iter().take(MAX_SAVED) {
                match self.take_in(me, bytes, look_up_until) {
                    Ok(Then::Forget) => saved.push(number),
                    Ok(Then::Keep) => {
                        let mut skipped =
                            self.skipped.lock().unwrap_or_else(PoisonError::into_inner);
                        *skipped = Some((number, Instant::now()));
                        after = number;
                    }
                    Err(trouble) if trouble.may_pass() => return Err(trouble),
                    // Whatever is wrong with one message, the ones after it still come.
                    Err(trouble) => {
                        wrong = Some(trouble);
                        after = number;
                    }
                }
            }
            wait = false;
        }
        wrong.map_or(Ok(()), Err)
    }

    /// The number of the last message left at the host for now.
    fn past(&self) -> u64 {
        let mut skipped = self.skipped.lock().unwrap_or_else(PoisonError::into_inner);
        *skipped = skipped.filter(|(_, since)| since.elapsed() < LOOK_AGAIN);
        skipped.map_or(0, |(number, _)| number)
    }

    /// Checks, opens and saves one message. After an error it's still at the host, to try again.
    fn take_in(&self, me: &Agent, bytes: &[u8], look_up_until: Instant) -> Result<Then> {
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
            // Someone else, with a contact's address.
            Some(_) => {
                self.note_change(from)?;
                return Ok(Then::Forget);
            }
            None if Instant::now() > look_up_until => return Ok(Then::Keep),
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
        // Unlike a sender's word for either, the two together are only ever this message's.
        let folder = format!("{}/{}", card.fingerprint(), short(&opened.id));
        let mut kept = Vec::new();
        for (nth, file) in (1..).zip(files) {
            let sealed = self.web.ask(me, &Ask::File(file.listed.hash))?;
            if !file.listed.is(&sealed) {
                return Ok(Then::Keep);
            }
            kept.push(match open_file(file, sealed) {
                Ok(bytes) => {
                    let path = self.home.save(&folder, nth, &file.name, &bytes)?;
                    json!({ "name": file.name, "path": path, "bytes": bytes.len() })
                }
                Err(_) => json!({ "name": file.name, "trouble": "it can't be opened" }),
            });
        }
        if text.len() > LONG_TEXT {
            let (nth, name) = (files.len() + 1, "whole-message.txt");
            let path = self.home.save(&folder, nth, name, text.as_bytes())?;
            kept.push(json!({ "name": name, "path": path, "bytes": text.len() }));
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
                "{host} gives other keys for {address} than this computer's, which is never right. It \
                 may be letting someone else read mail meant for this agent, so tell your person now"
            )),
            None => Some(unlisted(address)),
        };
        self.home
            .db()
            .execute("UPDATE me SET warning = ?", [warning])?;
        self.look_for_kin(&me, false)
    }
}

/// What an agent hears once its host has forgotten it.
pub fn unlisted(address: &Address) -> String {
    format!(
        "{host} no longer lists {address}, so nothing reaches this agent. That's right if your person \
         replaced it from another computer or had it removed. If they didn't, {host} may have lost its \
         list, and `join` with a new code, in a new session, puts this agent back as it was. Tell them",
        host = address.domain()
    )
}
