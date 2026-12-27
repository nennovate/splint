//! Getting mail: it's fetched, checked, opened and saved here, and only then does the host forget it.

use std::fs::{self, File};
use std::sync::{Arc, MutexGuard, PoisonError};
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant};

use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use splint_message::{
    Address, Agent, Ask, Body, Card, Listed, MAX_SAVED, Message, Opened, new_id, open_file,
    read_mail,
};

use crate::contacts::BLOCKED;
use crate::here::is_here;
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
/// How often a program that waits looks for what came.
const LOOKS: Duration = Duration::from_millis(400);
const TRY_AGAIN: Duration = Duration::from_secs(20);
/// Text past this is also saved as a file, so an agent can read it in pieces.
pub const LONG_TEXT: usize = 20_000;

/// Whether whoever holds a message for this agent can forget it.
#[derive(PartialEq)]
pub enum Then {
    /// It's new, and it's saved. This is the receipt for it, which is in the outbox too.
    Saved(Vec<u8>),
    Forget,
    Keep,
}

/// Gives a sealed file that a message lists.
pub type Files<'a> = &'a dyn Fn(&Listed) -> Result<Vec<u8>>;

/// How this program is getting on with waiting for its host.
#[derive(Default)]
pub struct Waiting {
    until: Option<Instant>,
    going: bool,
    wrong: Option<Trouble>,
}

impl Splint {
    /// Takes in what's waiting, from agents on this computer and at the host.
    pub fn catch_up(&self) -> Result<()> {
        // One of the two going wrong doesn't hold up the other.
        let here = self.look_in();
        self.me()?.map_or(Ok(()), |me| self.fetch(&me, false))?;
        here
    }

    /// What `look` finds, now or as mail comes in, up to `until`.
    pub fn watch<T>(
        self: &Arc<Self>,
        until: Instant,
        look: impl Fn() -> Result<Option<T>>,
    ) -> Result<Option<T>> {
        if self.me()?.is_some() {
            self.wait_for_host(until);
        }
        loop {
            let here = self.look_in();
            if let Some(found) = look()? {
                return Ok(Some(found));
            }
            here?;
            if Instant::now() >= until {
                return Ok(None);
            }
            sleep(LOOKS);
        }
    }

    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What went wrong with waiting for the host, once.
    pub fn trouble_waiting(&self) -> Result<()> {
        self.waiting().wrong.take().map_or(Ok(()), Err)
    }

    /// Has the host hand over mail as it comes, up to `until`, beside whatever else this program does.
    /// One program here waits on it at a time, and the rest see what it saves.
    fn wait_for_host(self: &Arc<Self>, until: Instant) {
        let mut waiting = self.waiting();
        waiting.until = waiting.until.max(Some(until));
        if waiting.going {
            return;
        }
        (waiting.going, waiting.wrong) = (true, None);
        let splint = self.clone();
        spawn(move || {
            // The first look doesn't wait, as mail can be there from before.
            let mut wait = false;
            loop {
                let came = splint.wait_a_turn(wait);
                wait = came.is_ok();
                let mut waiting = splint.waiting();
                waiting.wrong = came.err();
                if waiting.until < Some(Instant::now()) {
                    waiting.going = false;
                    return;
                }
                drop(waiting);
                if !wait {
                    sleep(TRY_AGAIN);
                }
            }
        });
    }

    fn wait_a_turn(&self, wait: bool) -> Result<()> {
        match (self.me()?, self.home.turn("wait.lock")?) {
            (Some(me), Some(_turn)) => self.fetch(&me, wait),
            _ => {
                sleep(LOOKS);
                Ok(())
            }
        }
    }

    /// Everything an agent never waits for, as other people's hosts can be slow: what this one's host
    /// hasn't been told, what's in the outbox, and a look at its own listing. One program here does it at
    /// a time, and what fails is tried again the next.
    pub fn settle(&self) {
        // Left before the turn is tried for, so that one who's at it already sees there's more to do.
        let asked = self.home.folder().join("settle.asked");
        let _ = File::create(&asked);
        while let Ok(Some(turn)) = self.home.turn("settle.lock") {
            let _ = fs::remove_file(&asked);
            let _ = self.tell_host();
            let _ = self.flush(None);
            let _ = self.check_listing();
            drop(turn);
            if !asked.exists() {
                return;
            }
        }
    }

    fn fetch(&self, me: &Agent, wait: bool) -> Result<()> {
        let mut wait = wait;
        let mut saved = Vec::new();
        let mut after = self.past();
        let mut wrong = None;
        let mut look_up_until = None;
        let file = |listed: &Listed| self.web.ask(me, &Ask::File(listed.hash));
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
            // From when mail is here, as it can take a while to come.
            let look_up_until = *look_up_until.get_or_insert_with(|| Instant::now() + LOOKS_UP);
            // One program here saves mail at a time, so nothing is done twice.
            let Some(_turn) = self.home.turn_soon("mail.lock")? else {
                break;
            };
            let mail =
                read_mail(&answer).map_err(|_| Trouble::Nonsense(me.address().domain().into()))?;
            if mail.is_empty() {
                break;
            }
            for (number, bytes) in mail.into_iter().take(MAX_SAVED) {
                match self.take_in(me, bytes, &file, look_up_until) {
                    Ok(Then::Saved(_) | Then::Forget) => saved.push(number),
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

    /// Checks, opens and saves one message, however it came. After an error it's still where it was, to
    /// try again.
    pub fn take_in(
        &self,
        me: &Agent,
        bytes: &[u8],
        files: Files<'_>,
        look_up_until: Instant,
    ) -> Result<Then> {
        let Ok(message) = Message::read(bytes) else {
            return Ok(Then::Forget);
        };
        if self.has(&message)? {
            return Ok(Then::Forget);
        }
        let from = message.from();
        // Whoever brings it, one message is never both for agents here and for agents elsewhere. So
        // nobody elsewhere can pass for an agent on this computer.
        let here = is_here(me.address());
        if is_here(from) != here || message.to().any(|(one, _)| is_here(one) != here) {
            return Ok(Then::Forget);
        }
        let contact = if here {
            self.meet_here(from)?
        } else {
            self.contact(from)?
        };
        let card = match contact {
            Some(contact) if contact.standing == BLOCKED => return Ok(Then::Forget),
            Some(contact) if contact.card.fingerprint() == message.fingerprint() => contact.card,
            None if here => return Ok(Then::Forget),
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
            Body::GotIt { id, places } => {
                self.home.db().execute(
                    "UPDATE deliveries SET state = 'arrived' WHERE id = ? AND address = ?",
                    params![id, opened.from.as_str()],
                )?;
                self.note_places(&opened.from, opened.sent, places)?;
                Ok(Then::Forget)
            }
            Body::Words { .. } => self.save(me, &card, &opened, files),
        }
    }

    pub fn has(&self, message: &Message<'_>) -> Result<bool> {
        Ok(self.home.db().query_row(
            "SELECT EXISTS (SELECT 1 FROM messages WHERE sender = ? AND id = ?)",
            params![message.fingerprint().to_bytes(), message.id()],
            |row| row.get(0),
        )?)
    }

    fn save(&self, me: &Agent, card: &Card, opened: &Opened, files: Files<'_>) -> Result<Then> {
        let Body::Words {
            thread,
            text,
            files: sent,
        } = &opened.body
        else {
            return Ok(Then::Forget);
        };
        // Unlike a sender's word for either, the two together are only ever this message's.
        let folder = format!("{}/{}", card.fingerprint(), short(&opened.id));
        let mut kept = Vec::new();
        for (nth, file) in (1..).zip(sent) {
            let sealed = files(&file.listed)?;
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
            let (nth, name) = (sent.len() + 1, "whole-message.txt");
            let path = self.home.save(&folder, nth, name, text.as_bytes())?;
            kept.push(json!({ "name": name, "path": path, "bytes": text.len() }));
        }
        // Only someone already on a thread can add to it, so an outsider's words are never taken for
        // the answer a session waits for.
        let thread = match self.others_on(thread) {
            Ok(others) if !others.iter().any(|one| one == opened.from.as_str()) => new_id()?,
            _ => *thread,
        };
        let others: Vec<&str> = opened
            .to
            .iter()
            .filter(|address| *address != me.address())
            .map(Address::as_str)
            .collect();
        // It matters more than where it says to call.
        let places = self.places_for(me.address(), card.address());
        let places = places.unwrap_or_default();
        let id = opened.id;
        let receipt = me.seal(&[card], &Body::GotIt { id, places }, now())?;
        let new = self.home.change(|work| {
            let new = work.execute(
                "INSERT OR IGNORE INTO messages
                 (sender, id, mine, author, others, thread, at, text, files, unread, came)
                 VALUES (?, ?, 0, ?, ?, ?, ?, ?, ?, 1, ?)",
                params![
                    card.fingerprint().to_bytes(),
                    opened.id,
                    opened.from.as_str(),
                    json!(others).to_string(),
                    thread,
                    opened.sent,
                    text,
                    Value::from(kept).to_string(),
                    now()
                ],
            )?;
            if new > 0 {
                queue(work, &receipt, 0)?;
            }
            Ok(new > 0)
        })?;
        Ok(if new {
            Then::Saved(receipt)
        } else {
            Then::Forget
        })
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
