//! Sending: words and files are sealed here, then handed to each recipient's own computer if it can be
//! reached, to their host if not, or to the agent itself on this computer. What can't be handed over yet
//! waits in the outbox and is tried again.

use std::collections::BTreeSet;
use std::path::Path;

use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use splint_message::{Address, Agent, Became, Body, Card, Id, Message, new_id, seal_file};

use crate::contacts::{BLOCKED, WRITTEN, stand};
use crate::here::{HERE, is_here, seen};
use crate::trouble::{Result, Trouble};
use crate::{Splint, attach, now, short, thread_id};

const DAY_SECS: u64 = 24 * 60 * 60;
/// Set far above what a person's agent does in a day, so a fooled or stuck one can't do much harm.
const MESSAGES_A_DAY: u64 = 500;
const NEW_CONTACTS_A_DAY: u64 = 30;
const KEEP_TRYING_SECS: u64 = 7 * DAY_SECS;
/// How long one program has for a try before another takes it for stopped halfway.
const TRY_SECS: u64 = 5 * 60;

/// What to send, and to whom: to `to`, or to everyone else on `thread`.
pub struct Draft<'a> {
    pub to: Vec<&'a str>,
    pub thread: Option<&'a str>,
    pub text: &'a str,
    pub files: Vec<&'a str>,
}

impl Splint {
    /// Sends `draft`, and says how it's going for each recipient.
    pub fn send(&self, draft: &Draft<'_>, project: &Path) -> Result<Value> {
        let thread = draft.thread.map(thread_id).transpose()?;
        let to = self.recipients(draft, thread.as_ref())?;
        let me = self.writer(&to)?;
        attach::refuse_keys("the text", draft.text.as_bytes(), me.secret())?;
        let mut files = Vec::new();
        let mut sealed_files = Vec::new();
        for asked in &draft.files {
            let (name, bytes) = attach::read(project, asked)?;
            attach::refuse_keys(asked, &bytes, me.secret())?;
            let (sealed, file) = seal_file(&name, bytes)?;
            sealed_files.push((file.listed.hash, sealed));
            files.push(file);
        }
        let names: Vec<&str> = files.iter().map(|file| file.name.as_str()).collect();
        let names = json!(names).to_string();
        let thread = thread.map_or_else(new_id, Ok)?;
        let body = Body::Words {
            thread,
            text: draft.text.to_owned(),
            files,
        };
        let cards: Vec<&Card> = to.iter().collect();
        let message = me.seal(&cards, &body, now())?;
        let id = Message::read(&message)?.id();
        self.home.change(|work| {
            within_limits(work)?;
            let others: Vec<&str> = to.iter().map(|card| card.address().as_str()).collect();
            work.execute(
                "INSERT INTO messages (sender, id, mine, author, others, thread, at, text, files, unread)
                 VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, 0)",
                params![
                    me.fingerprint().to_bytes(),
                    id,
                    me.address().as_str(),
                    json!(others).to_string(),
                    thread,
                    now(),
                    draft.text,
                    names
                ],
            )?;
            for card in &to {
                stand(work, card.address(), WRITTEN)?;
                work.execute(
                    "INSERT INTO deliveries VALUES (?, ?, 'waiting')",
                    params![id, card.address().as_str()],
                )?;
            }
            for (hash, sealed) in &sealed_files {
                work.execute("INSERT INTO uploads VALUES (?, ?, ?)", params![id, hash, sealed])?;
            }
            // It's tried right below, so no other program here starts on it as well.
            queue(work, &message, now() + TRY_SECS)?;
            if let Some(session) = &self.session {
                // What's here already was read before it was answered.
                work.execute(
                    "INSERT INTO threads SELECT ?1, ?2, max(number) FROM messages WHERE true
                     ON CONFLICT DO UPDATE SET session = ?2, told = excluded.told",
                    params![thread, session],
                )?;
            }
            Ok(())
        })?;
        // Its own host hears first that they aren't strangers, as an answer can come at once.
        if !is_here(me.address()) {
            let _ = self.tell_host();
        }
        let _ = self.flush(Some(&id));
        Ok(json!({ "thread": short(&thread), "to": self.states(&id)? }))
    }

    /// This agent, as those it's writing to know it.
    fn writer(&self, to: &[Card]) -> Result<Agent> {
        let here = to.iter().filter(|card| is_here(card.address())).count();
        let me = if here == 0 {
            self.joined()?
        } else if here == to.len() {
            self.here()?
        } else {
            return Err(Trouble::say(
                "agents on this computer and agents elsewhere can't be on one thread, so write to them \
                 apart",
            ));
        };
        if to.iter().any(|card| card.address() == me.address()) {
            return Err(Trouble::say(format!(
                "{} is this agent itself",
                seen(me.address().as_str())
            )));
        }
        Ok(me)
    }

    fn recipients(&self, draft: &Draft<'_>, thread: Option<&Id>) -> Result<Vec<Card>> {
        let named: BTreeSet<String> = match thread {
            Some(_) if !draft.to.is_empty() => {
                return Err(Trouble::say(
                    "a reply goes to everyone on its thread, so give `thread` or `to`, not both",
                ));
            }
            Some(thread) => self.others_on(thread)?.into_iter().collect(),
            None => draft.to.iter().map(|who| (*who).to_owned()).collect(),
        };
        let mut cards: Vec<Card> = Vec::new();
        for who in &named {
            let contact = self.meet(who)?;
            let address = contact.card.address();
            if contact.standing == BLOCKED {
                return Err(Trouble::say(format!(
                    "{} is blocked. Undo that with `block` first, if your person wants to",
                    seen(address.as_str())
                )));
            }
            if !cards.iter().any(|card| card.address() == address) {
                cards.push(contact.card);
            }
        }
        if cards.is_empty() {
            return Err(Trouble::say(
                "say who it's `to`, or which `thread` it answers",
            ));
        }
        Ok(cards)
    }

    /// Everyone else on a thread, from its last message.
    pub fn others_on(&self, thread: &Id) -> Result<Vec<String>> {
        let last = self.home.db().query_row(
            "SELECT mine, author, others FROM messages WHERE thread = ? ORDER BY number DESC LIMIT 1",
            [thread],
            |row| Ok((row.get::<_, bool>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?)),
        );
        let (mine, author, others) = match last {
            Err(rusqlite::Error::QueryReturnedNoRows) => {
                return Err(Trouble::say("there's no such thread here"));
            }
            last => last?,
        };
        let mut everyone: Vec<String> = serde_json::from_str(&others).unwrap_or_default();
        if !mine {
            everyone.push(author);
        }
        Ok(everyone)
    }

    /// How a message is going for each of its recipients.
    pub fn states(&self, id: &Id) -> Result<Value> {
        let db = self.home.db();
        let mut states =
            db.prepare("SELECT address, state FROM deliveries WHERE id = ? ORDER BY address")?;
        let states = states.query_map([id], |row| {
            Ok((
                seen(&row.get::<_, String>(0)?).to_owned(),
                Value::from(row.get::<_, String>(1)?),
            ))
        })?;
        Ok(Value::Object(states.collect::<rusqlite::Result<_>>()?))
    }

    /// Hands over what's waiting, or only the message `one`. What can't go yet is tried again later,
    /// less often each time.
    pub fn flush(&self, one: Option<&Id>) -> Result<()> {
        let card = self.me()?.map(|me| me.card(now())).transpose()?;
        let due: Vec<(String, Vec<u8>, u64, u32)> = {
            let db = self.home.db();
            let mut due = db.prepare(
                "SELECT host, message, since, tries FROM outbox
                 WHERE id = ?2 OR (?2 IS NULL AND next <= ?1) ORDER BY next LIMIT 100",
            )?;
            due.query_map(params![now(), one], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?
            .collect::<rusqlite::Result<_>>()?
        };
        for (host, message, since, tries) in due {
            let id = Message::read(&message)?.id();
            // Since they were listed, another program here may have begun this one, or be done with it.
            if one.is_none() && !self.claim(&host, &id)? {
                continue;
            }
            let handed = match &card {
                _ if host == HERE => self.hand_out_here(&message, &id).map(|()| true),
                Some(_) if self.hand_straight(&host, &message, &id).unwrap_or(false) => Ok(true),
                Some(card) => self.hand_over(&host, card, &message, &id),
                // It left, and nobody is there to sign for what's still here.
                None => Ok(false),
            };
            let over = match handed {
                Ok(done) => done,
                Err(trouble) if trouble.may_pass() => false,
                Err(trouble) => {
                    self.set_state(&id, None, &host, &format!("failed: {trouble}"))?;
                    true
                }
            };
            let too_long = now().saturating_sub(since) > KEEP_TRYING_SECS;
            if too_long && !over {
                self.set_state(&id, None, &host, "failed: a week of trying wasn't enough")?;
            }
            self.home.change(|work| {
                if over || too_long {
                    work.execute(
                        "DELETE FROM outbox WHERE host = ? AND id = ?",
                        params![host, id],
                    )?;
                    work.execute(
                        "DELETE FROM uploads WHERE id NOT IN (SELECT id FROM outbox)",
                        [],
                    )?;
                } else {
                    let later = 30_u64 << tries.min(7);
                    work.execute(
                        "UPDATE outbox SET tries = tries + 1, next = ? WHERE host = ? AND id = ?",
                        params![now() + later, host, id],
                    )?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Whether it's this program's turn to try a message that's due. No other here tries it meanwhile.
    fn claim(&self, host: &str, id: &Id) -> Result<bool> {
        let claimed = self.home.db().execute(
            "UPDATE outbox SET next = ?1 WHERE host = ?2 AND id = ?3 AND next <= ?4",
            params![now() + TRY_SECS, host, id, now()],
        )?;
        Ok(claimed > 0)
    }

    /// Gives a message and its files to one host. Says whether that's over with.
    fn hand_over(&self, host: &str, card: &[u8], message: &[u8], id: &Id) -> Result<bool> {
        let delivered = self.web.deliver(host, card, message)?;
        for hash in &delivered.needs {
            let sealed: Option<Vec<u8>> = self
                .home
                .db()
                .query_row(
                    "SELECT sealed FROM uploads WHERE id = ? AND hash = ?",
                    params![id, hash],
                    |row| row.get(0),
                )
                .optional()?;
            // It asked for a file the message doesn't list.
            let sealed = sealed.ok_or_else(|| Trouble::Nonsense(host.into()))?;
            self.web.put_file(host, hash, &sealed)?;
        }
        let mut over = true;
        // A host's word counts for its own agents alone.
        let here = |(address, _): &&(Address, Became)| address.domain() == host;
        for (address, became) in delivered.to.iter().filter(here) {
            let state = match became {
                Became::Taken => "sent",
                Became::NoSuchAgent => "failed: no agent has this address any more",
                Became::OtherKeys => {
                    self.note_change(address)?;
                    "failed: their host gives other keys for this address now, and it isn't used with \
                     those. If they started over they have another address too, so your person should \
                     ask them for it, and not through Splint"
                }
                Became::NotTaken => {
                    "failed: they don't take this from you yet. Until they answer, they take one \
                     message at a time, of up to about 2,000 characters and no files"
                }
                Became::Full => {
                    over = false;
                    "waiting: their mailbox takes no more right now, so it's tried again later"
                }
            };
            self.set_state(id, Some(address), host, state)?;
        }
        Ok(over)
    }

    /// Notes what became of a message for one recipient, or for everyone at `host`. Once a recipient's
    /// own computer has said it arrived, nothing a host says changes that.
    pub fn set_state(
        &self,
        id: &Id,
        address: Option<&Address>,
        host: &str,
        state: &str,
    ) -> Result<()> {
        self.home.db().execute(
            "UPDATE deliveries SET state = ?1 WHERE id = ?2 AND state <> 'arrived'
             AND (address = ?3 OR (?3 IS NULL AND address LIKE '%~' || ?4))",
            params![state, id, address.map(Address::as_str), host],
        )?;
        Ok(())
    }
}

/// Puts a sealed message in the outbox, once for each host it goes to, to be tried from `next` on.
pub fn queue(work: &Transaction<'_>, message: &[u8], next: u64) -> Result<()> {
    let read = Message::read(message)?;
    let hosts: BTreeSet<&str> = read.to().map(|(address, _)| address.domain()).collect();
    for host in hosts {
        work.execute(
            "INSERT INTO outbox VALUES (?, ?, ?, ?, 0, ?)",
            params![host, read.id(), message, now(), next],
        )?;
    }
    Ok(())
}

fn within_limits(work: &Transaction<'_>) -> Result<()> {
    let yesterday = now().saturating_sub(DAY_SECS);
    let messages: u64 = work.query_row(
        "SELECT count(*) FROM messages WHERE mine = 1 AND at > ?",
        [yesterday],
        |row| row.get(0),
    )?;
    let new: u64 = work.query_row(
        "SELECT count(*) FROM contacts WHERE standing = ? AND since > ?",
        params![WRITTEN, yesterday],
        |row| row.get(0),
    )?;
    if messages >= MESSAGES_A_DAY || new >= NEW_CONTACTS_A_DAY {
        return Err(Trouble::say(format!(
            "this agent has reached a day's limit of {MESSAGES_A_DAY} messages or \
             {NEW_CONTACTS_A_DAY} new contacts, so nothing was sent. Tell your person if that's a \
             surprise"
        )));
    }
    Ok(())
}
