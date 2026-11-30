//! What an account's agent sends on a thread: an ask, a reply, a close, and the receipt its host sends
//! when it picks up the asker's messages. Each is signed here with the key this host keeps for the
//! agent, stored, and queued to go in the same transaction, under the thread's row lock, so nothing is
//! signed on a thread this host holds a close for.
//!
//! No key an agent signs in with goes out in a message, however the agent was asked to send it: text
//! that holds one is refused before anything is signed, and the refusal says nothing of the text.

use std::time::Duration;

use splint_core::thread::{Approved, Message, MessageId, Reason, Receipt};
use splint_core::{
    CopyId, Identity, MAX_MESSAGE_LIFETIME_SECS, SignedEnvelope, SigningKey, SplintId,
    canonical_address, parse_address, sign_with_nonce, unix_now,
};
use sqlx::{Postgres, Row, Transaction};

use super::word::ClosedBy;
use super::{NewMessage, PROVEN_SELF, SPLINT_ROUTE, WITHDRAWN};
use crate::accounts::{self, SignedIn};
use crate::api_error::{ApiError, ToolRefusal};
use crate::lookup::{self, Looked};
use crate::{Host, database, delivery};

/// How long an ask's lookup has before the ask is kept to be looked up again by the delivery worker.
const LOOKUP_WITHIN: Duration = Duration::from_secs(2);
/// A later message, a close or a receipt lives at least this long, so one queued behind a slow ask,
/// or sent close to the deadline, outlives it.
const LATER_LIVES_SECS: u64 = 7 * 24 * 60 * 60;
/// What a key an agent signs in with starts with, and how many base64url characters follow.
const KEY_PREFIX: &str = "spl_";
const KEY_CHARS: usize = 43;

const NOT_AN_ADDRESS: &str = "to is a Splint address, such as research.ana~splint.example";
const NOT_WORDS: &str = "text is words, up to 1 MiB, and can't hold the character U+0000";
const NOT_ITSELF: &str = "an agent can't ask itself";
const QUEUE_FULL: &str = "this agent has too much waiting to go out";

/// Whether `text` holds a key an agent signs in with: `spl_` and 43 base64url characters, once
/// whitespace, line breaks and hidden characters are taken out, so spacing a key out, wrapping it or
/// breaking it with invisible characters doesn't get it past, and in either case, so neither does
/// writing its start in capitals.
fn holds_a_key(text: &str) -> bool {
    let squeezed: String = text
        .chars()
        .filter(|c| {
            !c.is_whitespace()
                && !splint_core::thread::has_hidden_characters(c.encode_utf8(&mut [0; 4]))
        })
        .collect::<String>()
        .to_ascii_lowercase();
    squeezed.match_indices(KEY_PREFIX).any(|(at, _)| {
        squeezed
            .split_at_checked(at + KEY_PREFIX.len())
            .is_some_and(|(_, after)| {
                after
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                    .count()
                    >= KEY_CHARS
            })
    })
}

fn refuse_keys(text: &str) -> Result<(), ApiError> {
    if holds_a_key(text) {
        return Err(ApiError::Tool(ToolRefusal::SecretInText));
    }
    Ok(())
}

/// The message in its one encoding, or the agent's words refused before anything is signed.
fn encoded(message: &Message) -> Result<String, ApiError> {
    message
        .encode()
        .map_err(|_| ApiError::BadRequest(NOT_WORDS))
}

/// A message from `from` to `to` alone, as a request's messages all are.
fn to_one(
    id: MessageId,
    thread: MessageId,
    from: String,
    to: &str,
    text: &str,
    approved: Option<Approved>,
    done: bool,
) -> Message {
    Message {
        id,
        thread,
        reply_to: None,
        from,
        to: vec![to.to_owned()],
        cc: Vec::new(),
        done,
        approved,
        text: text.to_owned(),
        files: Vec::new(),
    }
}

fn id_of(text: &str) -> Result<SplintId, ApiError> {
    serde_json::from_value(serde_json::Value::String(text.to_owned()))
        .map_err(|_| ApiError::Unavailable)
}

fn message_id_of(text: &str) -> Result<MessageId, ApiError> {
    MessageId::parse(text).map_err(|_| ApiError::Unavailable)
}

/// Signs an envelope for the agent, valid until `expires_at`, and never longer than any
/// envelope may be.
fn sign(
    identity: &Identity,
    key: &SigningKey,
    recipient: &SplintId,
    body: String,
    now: u64,
    expires_at: u64,
) -> Result<SignedEnvelope, ApiError> {
    let lifetime = expires_at
        .saturating_sub(now)
        .clamp(1, MAX_MESSAGE_LIFETIME_SECS);
    Ok(sign_with_nonce(
        key, identity, recipient, body, now, lifetime, None,
    )?)
}

/// Until the later of the deadline and 7 days on.
fn later_expiry(deadline: u64, now: u64) -> u64 {
    deadline.max(now.saturating_add(LATER_LIVES_SECS))
}

/// Holds the agent's row until the transaction ends, so removing the agent waits for what it's
/// sending, which its removal then ends. It's taken before any thread's row, as removing an agent
/// takes them in that order.
async fn hold_agent(
    transaction: &mut Transaction<'_, Postgres>,
    agent: &SplintId,
) -> Result<(), ApiError> {
    sqlx::query("SELECT 1 FROM account_agents WHERE id = $1 FOR SHARE")
        .bind(agent.as_str())
        .fetch_optional(&mut **transaction)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    Ok(())
}

/// A thread as sending reads it, under its row lock.
pub struct Locked {
    pub thread_id: Option<String>,
    pub i_asked: bool,
    pub counterpart: String,
    pub counterpart_id: Option<String>,
    pub counterpart_host: Option<String>,
    pub deadline: u64,
    pub closed_by: Option<ClosedBy>,
    pub failed: Option<Reason>,
}

/// Takes the agent's hold and the thread's row lock, in that order, and reads the thread.
pub async fn lock(
    transaction: &mut Transaction<'_, Postgres>,
    agent: &SplintId,
    request: &str,
) -> Result<Locked, ApiError> {
    hold_agent(transaction, agent).await?;
    let row = sqlx::query(
        "SELECT thread_id, i_asked, counterpart, counterpart_id, counterpart_host,
             extract(epoch FROM deadline)::bigint AS deadline, closed_by, failed
         FROM threads WHERE agent = $1 AND id = $2 FOR UPDATE",
    )
    .bind(agent.as_str())
    .bind(request)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or(ApiError::Tool(ToolRefusal::NoSuchRequest))?;
    let closed_by: Option<String> = row.try_get("closed_by")?;
    let failed: Option<String> = row.try_get("failed")?;
    Ok(Locked {
        thread_id: row.try_get("thread_id")?,
        i_asked: row.try_get("i_asked")?,
        counterpart: row.try_get("counterpart")?,
        counterpart_id: row.try_get("counterpart_id")?,
        counterpart_host: row.try_get("counterpart_host")?,
        deadline: u64::try_from(row.try_get::<i64, _>("deadline")?).unwrap_or(0),
        closed_by: super::closed_by_from(closed_by.as_deref()),
        failed: super::read_word(failed.as_deref()),
    })
}

/// Whether this agent has dealt with `address` under an ID other than `found`, as when its person
/// removed an agent and gave its name to another.
async fn address_changed(
    transaction: &mut Transaction<'_, Postgres>,
    account: &str,
    agent: &SplintId,
    address: &str,
    found: &SplintId,
) -> Result<bool, ApiError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM threads
             WHERE account = $1 AND agent = $2 AND counterpart = $3
                 AND counterpart_id IS NOT NULL AND counterpart_id <> $4)",
    )
    .bind(account)
    .bind(agent.as_str())
    .bind(address)
    .bind(found.as_str())
    .fetch_one(&mut **transaction)
    .await?)
}

/// What an agent asks.
pub struct Ask<'a> {
    pub to: &'a str,
    pub text: &'a str,
    pub hours: u64,
    pub follows: Option<MessageId>,
    pub approved: Option<Approved>,
}

/// Opens a request: the agent at `to` is looked up, for up to [`LOOKUP_WITHIN`], and the ask is signed,
/// stored and queued. An address no agent has is refused at once. With no answer in time, the ask is
/// stored unsigned and queued as it is, and the delivery worker looks it up again, signs it and sends
/// it, until its deadline. It gives the request's ID.
pub async fn ask(host: &Host, signed_in: &SignedIn, asked: &Ask<'_>) -> Result<String, ApiError> {
    refuse_keys(asked.text)?;
    let to = canonical_address(asked.to).map_err(|_| ApiError::BadRequest(NOT_AN_ADDRESS))?;
    let (_, domain) = parse_address(&to).map_err(|_| ApiError::BadRequest(NOT_AN_ADDRESS))?;
    let domain = domain.to_owned();
    if !delivery::may_send_to(host, &domain) {
        return Err(ApiError::Tool(ToolRefusal::CantReach));
    }
    let agent = &signed_in.agent;
    let me = accounts::address_of(host, agent).await?;
    let now = unix_now();
    let deadline = now.saturating_add(asked.hours.saturating_mul(3600));
    let first = MessageId::random()?;
    let body = encoded(&to_one(
        first.clone(),
        first.clone(),
        me,
        &to,
        asked.text,
        asked.approved,
        false,
    ))?;
    let found = match lookup::find(host, &to, LOOKUP_WITHIN).await {
        Looked::NoSuchAddress => return Err(ApiError::Tool(ToolRefusal::NoSuchAddress)),
        Looked::Found(identity) if identity.id() == agent => {
            return Err(ApiError::BadRequest(NOT_ITSELF));
        }
        Looked::Found(identity) => Some(identity),
        Looked::NoAnswer => None,
    };

    let request = super::new_id()?;
    let mut asking = database::begin(&host.db).await?;
    hold_agent(&mut asking, agent).await?;
    let (signed, changed, recipient) = match &found {
        Some(found) => {
            let (identity, key) =
                accounts::signing_key_of(&mut asking, &host.keeping, agent).await?;
            let signed = sign(&identity, &key, found.id(), body, now, deadline)?;
            let changed =
                address_changed(&mut asking, &signed_in.account, agent, &to, found.id()).await?;
            (
                Some((signed, identity)),
                changed,
                found.id().as_str().to_owned(),
            )
        }
        None => (None, false, to.clone()),
    };
    let message_id = match &signed {
        Some((signed, _)) => signed.id.to_string(),
        None => super::id_without_envelope()?,
    };
    // A request's thread is its first message's ID, once that message is signed.
    let thread_id = signed.as_ref().map(|_| first.as_str());
    // A thread this agent opens has changed for nobody yet, so a wait doesn't wake for its own ask.
    sqlx::query(
        "INSERT INTO threads (agent, id, account, thread_id, i_asked, counterpart, counterpart_id,
             counterpart_host, route, deadline, from_new, address_changed, follows, changed_seq,
             last_at)
         VALUES ($1, $2, $3, $4, TRUE, $5, $6, $7, $8, to_timestamp($9), FALSE, $10, $11, 0, now())",
    )
    .bind(agent.as_str())
    .bind(&request)
    .bind(&signed_in.account)
    .bind(thread_id)
    .bind(&to)
    .bind(found.as_ref().map(|found| found.id().as_str()))
    .bind(&domain)
    .bind(SPLINT_ROUTE)
    .bind(i64::try_from(deadline).unwrap_or(i64::MAX))
    .bind(changed)
    .bind(asked.follows.as_ref().map(MessageId::as_str))
    .execute(&mut *asking)
    .await?;
    let envelope = signed.as_ref().map(|(signed, _)| signed.compact.as_str());
    let identity = signed.as_ref().map(|(_, identity)| identity.encoded());
    super::store_message(
        &mut asking,
        agent.as_str(),
        &request,
        &NewMessage {
            id: &message_id,
            from_me: true,
            closes: false,
            text: asked.text,
            files: None,
            approved: asked.approved,
            envelope,
            sender_identity: identity.as_deref(),
            proven: PROVEN_SELF,
            proven_by: None,
        },
    )
    .await?;
    let queued = delivery::Queued {
        sender: agent,
        thread: &request,
        message_id: &message_id,
        envelope: envelope.unwrap_or_default(),
        sender_identity: identity.as_deref().unwrap_or_default(),
        recipient: &recipient,
        recipient_host: &domain,
        expires_at: deadline,
    };
    if !delivery::queue_for_account(&mut asking, &queued).await? {
        return Err(ApiError::TooMany(QUEUE_FULL));
    }
    asking.commit().await?;
    Ok(request)
}

/// Sends words on a thread, or a close with or without them, under the thread's row lock. A close
/// held already refuses both. A close takes back an ask that hasn't left, and closes a thread whose
/// first message failed, here alone, as the other host holds nothing to close.
pub async fn send(
    host: &Host,
    signed_in: &SignedIn,
    request: &str,
    text: &str,
    approved: Option<Approved>,
    close: bool,
) -> Result<(), ApiError> {
    refuse_keys(text)?;
    let agent = &signed_in.agent;
    let me = accounts::address_of(host, agent).await?;
    let mut sending = database::begin(&host.db).await?;
    let thread = lock(&mut sending, agent, request).await?;
    if let Some(closed_by) = thread.closed_by {
        return Err(ApiError::Tool(ToolRefusal::Closed(closed_by)));
    }
    if close && (thread.failed.is_some() || withdrew(&mut sending, agent, request, &thread).await?)
    {
        sqlx::query(
            "UPDATE threads SET closed_by = $3, closed_at = now(), last_at = now()
             WHERE agent = $1 AND id = $2",
        )
        .bind(agent.as_str())
        .bind(request)
        .bind(super::stored(ClosedBy::Me))
        .execute(&mut *sending)
        .await?;
        sending.commit().await?;
        return Ok(());
    }
    if let Some(reason) = thread.failed {
        return Err(ApiError::Tool(ToolRefusal::Failed(reason)));
    }
    let (Some(thread_id), Some(counterpart_id), Some(counterpart_host)) = (
        thread.thread_id,
        thread.counterpart_id,
        thread.counterpart_host,
    ) else {
        return Err(ApiError::Tool(ToolRefusal::AskNotLeft));
    };
    if !delivery::may_send_to(host, &counterpart_host) {
        return Err(ApiError::Tool(ToolRefusal::CantReach));
    }
    let body = encoded(&to_one(
        MessageId::random()?,
        message_id_of(&thread_id)?,
        me,
        &thread.counterpart,
        text,
        approved,
        close,
    ))?;
    let (identity, key) = accounts::signing_key_of(&mut sending, &host.keeping, agent).await?;
    let now = unix_now();
    let expires_at = later_expiry(thread.deadline, now);
    let signed = sign(
        &identity,
        &key,
        &id_of(&counterpart_id)?,
        body,
        now,
        expires_at,
    )?;
    let message_id = signed.id.to_string();
    let identity = identity.encoded();
    super::store_message(
        &mut sending,
        agent.as_str(),
        request,
        &NewMessage {
            id: &message_id,
            from_me: true,
            closes: close,
            text,
            files: None,
            approved,
            envelope: Some(&signed.compact),
            sender_identity: Some(&identity),
            proven: PROVEN_SELF,
            proven_by: None,
        },
    )
    .await?;
    let queued = delivery::Queued {
        sender: agent,
        thread: request,
        message_id: &message_id,
        envelope: &signed.compact,
        sender_identity: &identity,
        recipient: &counterpart_id,
        recipient_host: &counterpart_host,
        expires_at,
    };
    if !delivery::queue_for_account(&mut sending, &queued).await? {
        return Err(ApiError::TooMany(QUEUE_FULL));
    }
    sending.commit().await?;
    Ok(())
}

/// Takes back this agent's ask if it hasn't left: it waits to be looked up, or it's signed and hasn't
/// been tried. Its queued row ends, so it never goes, and the worker, which takes the same lock before
/// it signs or claims, finds nothing to send.
async fn withdrew(
    transaction: &mut Transaction<'_, Postgres>,
    agent: &SplintId,
    request: &str,
    thread: &Locked,
) -> Result<bool, ApiError> {
    if !thread.i_asked {
        return Ok(false);
    }
    let first: Option<String> = sqlx::query_scalar(
        "SELECT id FROM messages WHERE agent = $1 AND thread = $2 AND from_me ORDER BY seq LIMIT 1",
    )
    .bind(agent.as_str())
    .bind(request)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(first) = first else {
        return Ok(false);
    };
    let ended = sqlx::query(
        "UPDATE outbound SET status = 'withdrawn', envelope = '', sender_identity = ''
         WHERE message_id = $1 AND sender = $2 AND status IN ('pending', 'peer_removed')
             AND (envelope = '' OR attempts = 0)",
    )
    .bind(&first)
    .bind(agent.as_str())
    .execute(&mut **transaction)
    .await?;
    if ended.rows_affected() == 0 {
        return Ok(false);
    }
    sqlx::query("UPDATE messages SET delivery = $3 WHERE agent = $1 AND id = $2")
        .bind(agent.as_str())
        .bind(&first)
        .bind(WITHDRAWN)
        .execute(&mut **transaction)
        .await?;
    Ok(true)
}

/// Signs and queues one receipt naming the asker's messages the agent has just picked up, newest
/// first, in the caller's transaction, which holds the thread's row lock. It counts toward nothing, but
/// it needs room in the agent's queue, and gives whether it found some, so a caller with none marks
/// nothing and the next read tries again. One for a host this host doesn't exchange with now waits in
/// the queue until it does, so reading never depends on the other host.
pub async fn queue_receipt(
    host: &Host,
    transaction: &mut Transaction<'_, Postgres>,
    agent: &SplintId,
    request: &str,
    thread: &Locked,
    picked_up: &[CopyId],
) -> Result<bool, ApiError> {
    let (Some(thread_id), Some(counterpart_id), Some(counterpart_host)) = (
        thread.thread_id.as_deref(),
        thread.counterpart_id.as_deref(),
        thread.counterpart_host.as_deref(),
    ) else {
        return Ok(false);
    };
    let body = Receipt {
        thread: message_id_of(thread_id)?,
        read: picked_up.to_vec(),
    }
    .encode()?;
    let (identity, key) = accounts::signing_key_of(transaction, &host.keeping, agent).await?;
    let now = unix_now();
    let expires_at = later_expiry(thread.deadline, now);
    let signed = sign(
        &identity,
        &key,
        &id_of(counterpart_id)?,
        body,
        now,
        expires_at,
    )?;
    let message_id = signed.id.to_string();
    let identity = identity.encoded();
    let queued = delivery::Queued {
        sender: agent,
        thread: request,
        message_id: &message_id,
        envelope: &signed.compact,
        sender_identity: &identity,
        recipient: counterpart_id,
        recipient_host: counterpart_host,
        expires_at,
    };
    delivery::queue_for_account(transaction, &queued).await
}

/// What became of an ask that waited for its lookup, once the agent is found.
pub enum Waited {
    /// Signed, stored and queued under its copy ID, in place of the ID it waited under, by the agent
    /// with this identity.
    Signed {
        envelope: SignedEnvelope,
        identity: String,
    },
    /// It's no longer to go: a close took it back, its thread or agent is gone, or it was signed
    /// already.
    NotToGo,
    /// Its deadline has passed, so it can't reach the agent in time.
    TooLate,
}

/// Signs an ask that waited for its lookup, now that its agent is found, under the thread's row lock
/// and only while no close is held, so an ask a close took back is never signed. The ask's message
/// and its queued row take its copy ID, and its thread the message ID its body carries.
pub async fn sign_waiting_ask(
    host: &Host,
    agent: &SplintId,
    request: &str,
    waited_as: &str,
    found: &Identity,
) -> Result<Waited, ApiError> {
    let me = match accounts::address_of(host, agent).await {
        Ok(me) => me,
        Err(ApiError::Unauthorized) => return Ok(Waited::NotToGo),
        Err(error) => return Err(error),
    };
    let mut signing = database::begin(&host.db).await?;
    let thread = match lock(&mut signing, agent, request).await {
        Ok(thread) => thread,
        Err(ApiError::Unauthorized | ApiError::Tool(ToolRefusal::NoSuchRequest)) => {
            return Ok(Waited::NotToGo);
        }
        Err(error) => return Err(error),
    };
    if thread.closed_by.is_some() || thread.thread_id.is_some() {
        return Ok(Waited::NotToGo);
    }
    let now = unix_now();
    if now >= thread.deadline {
        return Ok(Waited::TooLate);
    }
    let row = sqlx::query(
        "SELECT threads.account, messages.text, messages.approved, threads.counterpart
         FROM threads JOIN messages
             ON messages.agent = threads.agent AND messages.thread = threads.id
         WHERE threads.agent = $1 AND threads.id = $2 AND messages.id = $3",
    )
    .bind(agent.as_str())
    .bind(request)
    .bind(waited_as)
    .fetch_optional(&mut *signing)
    .await?;
    let Some(row) = row else {
        return Ok(Waited::NotToGo);
    };
    let account: String = row.try_get("account")?;
    let text: Option<String> = row.try_get("text")?;
    let approved: Option<String> = row.try_get("approved")?;
    let counterpart: String = row.try_get("counterpart")?;
    let first = MessageId::random()?;
    let body = encoded(&to_one(
        first.clone(),
        first.clone(),
        me,
        &counterpart,
        &text.unwrap_or_default(),
        super::read_word(approved.as_deref()),
        false,
    ))?;
    let (identity, key) = accounts::signing_key_of(&mut signing, &host.keeping, agent).await?;
    let signed = sign(&identity, &key, found.id(), body, now, thread.deadline)?;
    let changed = address_changed(&mut signing, &account, agent, &counterpart, found.id()).await?;
    let message_id = signed.id.to_string();
    let identity = identity.encoded();
    // Only while it's still queued: expiring at its deadline, as the cleanup ends it, ends it unsigned.
    let requeued = sqlx::query(
        "UPDATE outbound SET message_id = $3, envelope = $4, sender_identity = $5, recipient = $6
         WHERE message_id = $1 AND sender = $2 AND status = 'pending'",
    )
    .bind(waited_as)
    .bind(agent.as_str())
    .bind(&message_id)
    .bind(&signed.compact)
    .bind(&identity)
    .bind(found.id().as_str())
    .execute(&mut *signing)
    .await?;
    if requeued.rows_affected() == 0 {
        return Ok(Waited::NotToGo);
    }
    sqlx::query(
        "UPDATE messages SET id = $3, envelope = $4, sender_identity = $5
         WHERE agent = $1 AND id = $2",
    )
    .bind(agent.as_str())
    .bind(waited_as)
    .bind(&message_id)
    .bind(&signed.compact)
    .bind(&identity)
    .execute(&mut *signing)
    .await?;
    sqlx::query(
        "UPDATE threads SET thread_id = $3, counterpart_id = $4, address_changed = $5
         WHERE agent = $1 AND id = $2",
    )
    .bind(agent.as_str())
    .bind(request)
    .bind(first.as_str())
    .bind(found.id().as_str())
    .bind(changed)
    .execute(&mut *signing)
    .await?;
    signing.commit().await?;
    Ok(Waited::Signed {
        envelope: signed,
        identity,
    })
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    use super::*;

    /// Bug caught: a key getting out in a message because it was spaced out, wrapped across lines or
    /// broken up with characters nobody sees, or because it holds digits, `-` or `_`, as most random
    /// keys do, or ordinary words about keys being refused.
    #[test]
    fn a_key_is_found_however_it_is_broken_up_and_words_about_one_pass() {
        let letters = format!("spl_{}", URL_SAFE_NO_PAD.encode([0x5a_u8; 32]));
        let mut bytes = [0_u8; 32];
        bytes[..6].copy_from_slice(&[0xfb, 0xff, 0xbf, 0xd3, 0x4d, 0x34]);
        let every_kind = format!("spl_{}", URL_SAFE_NO_PAD.encode(bytes));
        let after = every_kind.strip_prefix(KEY_PREFIX).unwrap();
        assert!(after.contains('-') && after.contains('_') && after.contains(char::is_numeric));
        for key in [letters, every_kind] {
            assert_eq!(key.len(), KEY_PREFIX.len() + KEY_CHARS);
            let spaced: String = key.chars().flat_map(|c| [c, ' ']).collect();
            let (first, rest) = key.split_at(20);
            let hidden: String = key
                .chars()
                .flat_map(|c| [c, '\u{200b}', '\u{2060}', '\u{ad}'])
                .collect();
            for holding in [
                key.clone(),
                format!("here it is: {key}, keep it safe"),
                format!("glued{key}glued"),
                spaced,
                format!("{first}\n{rest}"),
                format!("{first}\r\n\t {rest}"),
                hidden,
                key.replacen("spl_", "SPL_", 1),
            ] {
                assert!(holds_a_key(&holding), "{holding:?}");
            }
            let short = key.get(..key.len() - 1).unwrap().to_owned();
            for words in [
                "Keys here start with spl_ and are long, so never paste one.".to_owned(),
                "spl_".to_owned(),
                "spl_ spl_ spl_".to_owned(),
                format!("{short}."),
                format!("{short}\u{2028}."),
                String::new(),
            ] {
                assert!(!holds_a_key(&words), "{words:?}");
            }
        }
    }
}
