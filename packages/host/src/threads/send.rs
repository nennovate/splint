//! What an account's agent sends: a message, starting a thread or answering one, and the receipts its
//! host sends when it reads others' messages. A message is signed here with the key this host keeps for
//! the agent, once for each recipient, and stored and queued with all its copies in one transaction,
//! under the thread's row lock.
//!
//! No key an agent signs in with goes out in a message, however the agent was asked to send it: text
//! that holds one, in the words or in a file given in the call, is refused before anything is signed,
//! and the refusal says nothing of the text.
//!
//! A message may name only files its agent holds, stored: ones it uploaded or received, never one it
//! knows only the hash of. Files given in the call are stored as uploads are. Each file a message
//! carries gets a stored row of its own on the thread, which keeps its bytes for the recipients'
//! hosts to fetch. Writing words or files on a thread also starts the fetch of any file a stranger
//! left there for the account, while a done mark alone doesn't.
//!
//! Before anything is signed, a message has to fit the limits on what an agent sends: copies an hour,
//! messages on one thread a day, and new people its account reaches a day, each refused by name with
//! when it lifts. A message counts each recipient its account doesn't know the first time one of its
//! messages goes to them, apart from someone answering who wrote to the agent on that thread, so an
//! agent can always answer whoever asks it, within its sends an hour.
//!
//! A message goes to Splint addresses or to email addresses, and a thread stays on the route it
//! started on. One to email addresses is stored the same way, with a copy for each person that's
//! never signed, as no envelope goes by email, and the mail worker sends each from the thread's reply
//! address. It has the email limits to fit too.

use std::collections::HashSet;
use std::time::Duration;

use serde::Deserialize;
use splint_core::thread::{
    Approved, FileRef, MAX_BODY_BYTES, MAX_FILES, Message, MessageId, Receipt,
};
use splint_core::{
    CopyId, Identity, MAX_MESSAGE_LIFETIME_SECS, SignedEnvelope, SigningKey, SplintId,
    canonical_address, parse_address, sign_with_nonce, unix_now,
};
use sqlx::{Postgres, Row, Transaction};

use super::view::Delivery;
use super::{DELIVERY_WINDOW_SECS, EMAIL_ROUTE, PROVEN_SELF, SPLINT_ROUTE, Stored};
use crate::accounts::{self, SignedIn};
use crate::api_error::{ApiError, ToolRefusal};
use crate::files::{self, store};
use crate::lookup::{self, Looked};
use crate::{Host, database, delivery, limits, mail};

/// How long each recipient's lookup has before its copy is kept to be looked up again by the delivery
/// worker. All of a message's recipients are looked up at once.
const LOOKUP_WITHIN: Duration = Duration::from_secs(2);
/// The most addresses one message goes to, in `to` and `cc` together.
const MOST_RECIPIENTS: usize = splint_core::thread::MAX_RECIPIENTS;
/// What a key an agent signs in with starts with, and how many base64url characters follow.
const KEY_PREFIX: &str = "spl_";
const KEY_CHARS: usize = 43;

const NOT_AN_ADDRESS: &str =
    "to and cc hold Splint addresses, such as research.ana~splint.example, or email addresses";
const NOT_WORDS: &str = "text is words, up to 1 MiB, and can't hold the character U+0000";
const NOT_ITSELF: &str = "an agent can't send to itself";
const NOBODY: &str = "a message goes to 1 to 20 addresses, in to and cc together";
const TOO_MANY: &str = "a message goes to at most 20 addresses, in to and cc together";
const NOTHING_TO_SEND: &str = "a message needs words, files or a done mark";
const NOT_A_FILE: &str = "a file's name is 1 to 255 characters with no / or \\ or line break, and \
     its type 1 to 127 printable ASCII characters, such as application/pdf";
const TOO_MANY_FILES: &str = "a message carries at most 100 files";
const NOT_STORED: &str = "a message names only files this agent holds, stored: finish an upload, or \
     get_file a file still on its way, before sending it on";
const FILL_WITHOUT_REPLY_TO: &str =
    "fill takes recipients from the message reply_to names, so it needs reply_to";
const FILLED_NOBODY: &str = "fill found nobody to send to but this agent, and nobody else is named";
const QUEUE_FULL: &str = "this agent has too much waiting to go out";
const MIXED_ROUTES: &str = "a message goes to Splint addresses or to email addresses, and a thread \
     stays on the route it started on: start a new thread for the other kind";
const NOT_AN_EMAIL: &str = "that isn't an email address an email can go to";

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

/// Who `send` fills recipients in from, out of the message `reply_to` names.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Fill {
    /// Its author, in `to`.
    Sender,
    /// Its author and its other `to`, in `to`, and its `cc`, in `cc`.
    All,
}

/// A file on a message an agent sends.
pub enum OutgoingFile {
    /// Given in the call, by its name, stated type and bytes.
    Given {
        name: String,
        r#type: String,
        bytes: Vec<u8>,
    },
    /// One this agent holds, by its ID.
    Held(String),
}

/// What an agent sends.
pub struct Outgoing<'a> {
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub text: &'a str,
    /// The short ID of the message this one answers.
    pub reply_to: Option<&'a str>,
    pub fill: Option<Fill>,
    pub done: bool,
    pub approved: Option<Approved>,
    pub files: Vec<OutgoingFile>,
    /// Labels and a note for the thread, in this agent's own view.
    pub labels: Vec<String>,
    pub note: Option<&'a str>,
}

/// A message's files, ready to sign: each reference with what it looks like, and for each given in
/// the call, its staged bytes, by where it is in the list.
struct Carried {
    refs: Vec<FileRef>,
    looks_like: Vec<Option<String>>,
    staged: Vec<store::Staged>,
}

/// The files an agent sends, each given one staged and each named one found among those it holds.
async fn carried(
    host: &Host,
    agent: &SplintId,
    sent: Vec<OutgoingFile>,
) -> Result<Carried, ApiError> {
    if sent.len() > MAX_FILES {
        return Err(ApiError::BadRequest(TOO_MANY_FILES));
    }
    let most = files::most_bytes(host);
    let mut carried = Carried {
        refs: Vec::with_capacity(sent.len()),
        looks_like: Vec::with_capacity(sent.len()),
        staged: Vec::new(),
    };
    for file in sent {
        match file {
            OutgoingFile::Given {
                name,
                r#type,
                bytes,
            } => {
                if !splint_core::thread::name_and_type_fit(&name, &r#type) {
                    return Err(ApiError::BadRequest(NOT_A_FILE));
                }
                if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > most {
                    return Err(ApiError::Tool(ToolRefusal::TooLarge { most }));
                }
                let staged = host
                    .files
                    .blobs
                    .stage(&bytes)
                    .await
                    .map_err(|_| ApiError::Unavailable)?;
                carried.refs.push(FileRef {
                    name,
                    r#type,
                    size: staged.size,
                    sha256: staged.sha256.clone(),
                });
                carried.looks_like.push(Some(staged.looks_like.to_owned()));
                carried.staged.push(staged);
            }
            OutgoingFile::Held(id) => {
                let row = sqlx::query(
                    "SELECT name, declared_type, size, sha256, looks_like, state FROM files
                     WHERE id = $1 AND agent = $2",
                )
                .bind(&id)
                .bind(agent.as_str())
                .fetch_optional(&host.db)
                .await?
                .ok_or(ApiError::Tool(ToolRefusal::NoSuchFile))?;
                let sha256: Option<String> = row.try_get("sha256")?;
                let (Some(sha256), true) =
                    (sha256, row.try_get::<String, _>("state")? == files::STORED)
                else {
                    return Err(ApiError::BadRequest(NOT_STORED));
                };
                carried.refs.push(FileRef {
                    name: row.try_get("name")?,
                    r#type: row.try_get("declared_type")?,
                    size: u64::try_from(row.try_get::<i64, _>("size")?).unwrap_or(0),
                    sha256,
                });
                carried.looks_like.push(row.try_get("looks_like")?);
            }
        }
    }
    Ok(carried)
}

/// Stores a sent message's files, in the caller's transaction, which has stored the message as `seq`:
/// each hash's lock first, in their order, then each file named checked as still held, each given
/// one within the stored-bytes limits and linked, and a stored row for every one.
async fn store_carried(
    transaction: &mut Transaction<'_, Postgres>,
    host: &Host,
    signed_in: &SignedIn,
    thread: &str,
    seq: i64,
    carried: &mut Carried,
) -> Result<(), ApiError> {
    let mut hashes: Vec<String> = carried
        .refs
        .iter()
        .map(|file| file.sha256.clone())
        .collect();
    hashes.sort();
    hashes.dedup();
    for sha256 in &hashes {
        store::hold(transaction, sha256).await?;
    }
    let given: HashSet<&str> = carried
        .staged
        .iter()
        .map(|staged| staged.sha256.as_str())
        .collect();
    for sha256 in hashes
        .iter()
        .filter(|sha256| !given.contains(sha256.as_str()))
    {
        let held: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM files WHERE agent = $1 AND sha256 = $2 AND state = 'stored')",
        )
        .bind(signed_in.agent.as_str())
        .bind(sha256)
        .fetch_one(&mut **transaction)
        .await?;
        if !held {
            return Err(ApiError::Tool(ToolRefusal::NoSuchFile));
        }
    }
    for staged in &mut carried.staged {
        files::within_storage(
            transaction,
            host,
            &signed_in.account,
            &staged.sha256,
            staged.size,
        )
        .await?;
        host.files
            .blobs
            .link(staged)
            .await
            .map_err(|_| ApiError::Unavailable)?;
    }
    for (place, (file, looks_like)) in carried.refs.iter().zip(&carried.looks_like).enumerate() {
        sqlx::query(
            "INSERT INTO files (id, agent, account, thread, message, place, name, declared_type,
                 looks_like, size, sha256, state)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(super::new_short()?)
        .bind(signed_in.agent.as_str())
        .bind(&signed_in.account)
        .bind(thread)
        .bind(seq)
        .bind(i32::try_from(place).unwrap_or(i32::MAX))
        .bind(&file.name)
        .bind(&file.r#type)
        .bind(looks_like)
        .bind(i64::try_from(file.size).unwrap_or(i64::MAX))
        .bind(&file.sha256)
        .bind(files::STORED)
        .execute(&mut **transaction)
        .await?;
    }
    Ok(())
}

/// Whether any file given in the call holds a key, read as text.
fn files_hold_a_key(files: &[OutgoingFile]) -> bool {
    files.iter().any(|file| match file {
        OutgoingFile::Given { bytes, .. } => holds_a_key(&String::from_utf8_lossy(bytes)),
        OutgoingFile::Held(_) => false,
    })
}

/// What `send` did: the thread's and the message's short IDs, everyone it went to, the route it took,
/// and how far each copy has got.
pub struct Sent {
    pub thread: String,
    pub message: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub route: &'static str,
    pub delivery: Vec<Delivery>,
}

/// The message a reply answers, as this agent holds it, and the route its thread is on.
struct Answered {
    id: MessageId,
    thread: MessageId,
    author: String,
    to: Vec<String>,
    cc: Vec<String>,
    by_email: bool,
}

/// Who a message goes to, and which of them it makes known to the account if it carries words.
#[derive(Debug, PartialEq, Eq)]
struct Picked {
    to: Vec<String>,
    cc: Vec<String>,
    /// Those the agent named itself, and the author of the message it filled from: never one that
    /// came in only because the answered message named it.
    named: Vec<String>,
}

/// The recipients of a message from `me`: the `to` and `cc` the agent named, in their one spelling,
/// and with `fill`, those it takes from the answered message. An address named more than once goes
/// where it was first named, `to` before `cc`, so one the agent names itself stays where it named it,
/// and `fill` leaves `me` out. It refuses `me` named by the agent, nobody at all, and more than 20, with
/// why.
fn pick(
    me: &str,
    to: Vec<String>,
    cc: Vec<String>,
    fill: Option<(Fill, &Answered)>,
) -> Result<Picked, &'static str> {
    let mut picked = Picked {
        to: Vec::new(),
        cc: Vec::new(),
        named: Vec::new(),
    };
    let mut seen: HashSet<String> = HashSet::new();
    for (address, in_to) in to
        .into_iter()
        .map(|address| (address, true))
        .chain(cc.into_iter().map(|address| (address, false)))
    {
        if address == me {
            return Err(NOT_ITSELF);
        }
        if seen.insert(address.clone()) {
            picked.named.push(address.clone());
            if in_to {
                picked.to.push(address);
            } else {
                picked.cc.push(address);
            }
        }
    }
    if let Some((fill, answered)) = fill {
        if answered.author != me {
            picked.named.push(answered.author.clone());
        }
        let (to, cc): (Vec<&String>, &[String]) = match fill {
            Fill::Sender => (vec![&answered.author], &[]),
            Fill::All => (
                std::iter::once(&answered.author)
                    .chain(&answered.to)
                    .collect(),
                &answered.cc,
            ),
        };
        for (address, in_to) in to
            .into_iter()
            .map(|address| (address, true))
            .chain(cc.iter().map(|address| (address, false)))
        {
            if address != me && seen.insert(address.clone()) {
                if in_to {
                    picked.to.push(address.clone());
                } else {
                    picked.cc.push(address.clone());
                }
            }
        }
        picked.named.sort();
        picked.named.dedup();
    }
    match picked.to.len() + picked.cc.len() {
        0 if fill.is_some() => Err(FILLED_NOBODY),
        0 => Err(NOBODY),
        count if count > MOST_RECIPIENTS => Err(TOO_MANY),
        _ => Ok(picked),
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

/// Holds the agent's row until the transaction ends, so removing the agent waits for what it's
/// sending or reading, which its removal then ends. It's taken before any thread's row, as removing an
/// agent takes them in that order.
pub(super) async fn hold_agent(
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

/// The message this agent holds under that short ID.
async fn the_answered(host: &Host, agent: &SplintId, short: &str) -> Result<Answered, ApiError> {
    let row = sqlx::query(
        "SELECT m.id, m.thread, m.author, m.addressed_to, m.copied_to, t.route FROM messages AS m
         JOIN threads AS t ON t.agent = m.agent AND t.id = m.thread
         WHERE m.agent = $1 AND m.short = $2",
    )
    .bind(agent.as_str())
    .bind(short)
    .fetch_optional(&host.db)
    .await?
    .ok_or(ApiError::Tool(ToolRefusal::NoSuchMessage))?;
    Ok(Answered {
        id: message_id_of(&row.try_get::<String, _>("id")?)?,
        thread: message_id_of(&row.try_get::<String, _>("thread")?)?,
        author: row.try_get("author")?,
        to: row.try_get("addressed_to")?,
        cc: row.try_get("copied_to")?,
        by_email: row.try_get::<String, _>("route")? == EMAIL_ROUTE,
    })
}

/// Sends a message: a new one, which starts a thread, or with `reply_to`, one on the thread of the
/// message it answers. Every recipient is looked up at once, for up to [`LOOKUP_WITHIN`], and an
/// address no agent holds refuses the whole call, naming it. A copy for each recipient found is signed
/// and queued, and one whose lookup got no answer in time is kept unsigned and queued as it is, for
/// the delivery worker to look up again and sign, until the delivery window ends.
pub async fn send(
    host: &Host,
    signed_in: &SignedIn,
    outgoing: Outgoing<'_>,
) -> Result<Sent, ApiError> {
    if holds_a_key(outgoing.text) || files_hold_a_key(&outgoing.files) {
        return Err(ApiError::Tool(ToolRefusal::SecretInText));
    }
    if outgoing.fill.is_some() && outgoing.reply_to.is_none() {
        return Err(ApiError::BadRequest(FILL_WITHOUT_REPLY_TO));
    }
    if outgoing.text.is_empty() && outgoing.files.is_empty() && !outgoing.done {
        return Err(ApiError::BadRequest(NOTHING_TO_SEND));
    }
    let agent = &signed_in.agent;
    let answered = match outgoing.reply_to {
        Some(short) => Some(the_answered(host, agent, short).await?),
        None => None,
    };
    // The thread's route, or for a new thread, the route the addresses named take.
    let by_email = match &answered {
        Some(answered) => answered.by_email,
        None => outgoing
            .to
            .iter()
            .chain(&outgoing.cc)
            .any(|address| mail::is_email(address)),
    };
    let spelled = |addresses: Vec<String>| -> Result<Vec<String>, ApiError> {
        addresses
            .iter()
            .map(|address| match (by_email, mail::is_email(address)) {
                (true, true) => {
                    mail::email_address(address).ok_or(ApiError::BadRequest(NOT_AN_EMAIL))
                }
                (false, false) => {
                    canonical_address(address).map_err(|_| ApiError::BadRequest(NOT_AN_ADDRESS))
                }
                _ => Err(ApiError::BadRequest(MIXED_ROUTES)),
            })
            .collect()
    };
    let (to, cc) = (spelled(outgoing.to)?, spelled(outgoing.cc)?);
    let me = accounts::address_of(host, agent).await?;
    let fill = outgoing.fill.zip(answered.as_ref());
    let picked = pick(&me, to, cc, fill).map_err(ApiError::BadRequest)?;
    let recipients: Vec<String> = picked.to.iter().chain(&picked.cc).cloned().collect();
    let (domains, found) = if by_email {
        reachable_by_email(host, signed_in, &recipients).await?
    } else {
        reachable_by_splint(host, agent, &recipients).await?
    };
    let mut carried = carried(host, agent, outgoing.files).await?;

    let id = MessageId::random()?;
    let message = Message {
        thread: answered
            .as_ref()
            .map_or_else(|| id.clone(), |answered| answered.thread.clone()),
        id,
        reply_to: answered.as_ref().map(|answered| answered.id.clone()),
        from: me,
        to: picked.to,
        cc: picked.cc,
        done: outgoing.done,
        approved: outgoing.approved,
        text: outgoing.text.to_owned(),
        files: carried.refs.clone(),
    };
    // No envelope goes by email, so its words are held to what any message's are on their own.
    let body = if by_email {
        if message.text.contains('\0') || message.text.len() > MAX_BODY_BYTES {
            return Err(ApiError::BadRequest(NOT_WORDS));
        }
        String::new()
    } else {
        message
            .encode()
            .map_err(|_| ApiError::BadRequest(NOT_WORDS))?
    };
    let route = if by_email { EMAIL_ROUTE } else { SPLINT_ROUTE };
    let now = unix_now();
    let expires_at = now.saturating_add(DELIVERY_WINDOW_SECS);
    // Each address's row in the order of its spelling, as every call that takes several does.
    let mut copies: Vec<(&str, &str, Option<&Identity>)> = recipients
        .iter()
        .zip(&domains)
        .zip(&found)
        .map(|((address, domain), found)| (address.as_str(), domain.as_str(), found.as_deref()))
        .collect();
    copies.sort_by_key(|(address, _, _)| *address);
    let makes_known = !message.text.is_empty() || !message.files.is_empty();

    let mut sending = database::begin(&host.db).await?;
    hold_agent(&mut sending, agent).await?;
    let thread =
        super::open_thread(&mut sending, agent.as_str(), message.thread.as_str(), route).await?;
    within_sending_limits(
        &mut sending,
        host,
        signed_in,
        message.thread.as_str(),
        &recipients,
    )
    .await?;
    if by_email {
        let thread = message.thread.as_str();
        mail::send::within_limits(&mut sending, host, signed_in, thread, &recipients).await?;
    }
    let mut address_changed = false;
    for (address, _, identity) in &copies {
        let known = makes_known && picked.named.iter().any(|named| named == address);
        let id = identity.map(|identity| identity.id().as_str());
        address_changed |=
            super::deal_with(&mut sending, agent.as_str(), address, id, known).await?;
    }
    let signer = if found.iter().any(Option::is_some) {
        Some(accounts::signing_key_of(&mut sending, &host.keeping, agent).await?)
    } else {
        None
    };
    let (seq, short) = super::store_message(
        &mut sending,
        agent.as_str(),
        &Stored {
            message: &message,
            from_me: true,
            author_id: agent.as_str(),
            proven: PROVEN_SELF,
            proven_by: None,
            from_new: false,
            address_changed,
            arrived: None,
            mail_id: None,
        },
    )
    .await?
    .ok_or(ApiError::Unavailable)?;
    if !outgoing.labels.is_empty() || outgoing.note.is_some() {
        let labels: i32 = sqlx::query_scalar(
            "UPDATE threads SET
                 labels = ARRAY(SELECT DISTINCT label FROM unnest(labels || $3::text[]) AS label
                                ORDER BY label),
                 note = coalesce($4, note)
             WHERE agent = $1 AND id = $2
             RETURNING cardinality(labels)",
        )
        .bind(agent.as_str())
        .bind(message.thread.as_str())
        .bind(&outgoing.labels)
        .bind(outgoing.note)
        .fetch_one(&mut *sending)
        .await?;
        // Refused before anything commits, so nothing is sent.
        if usize::try_from(labels).unwrap_or(usize::MAX) > super::MOST_LABELS {
            return Err(ApiError::BadRequest(super::TOO_MANY_LABELS));
        }
    }
    store_carried(
        &mut sending,
        host,
        signed_in,
        message.thread.as_str(),
        seq,
        &mut carried,
    )
    .await?;
    let fetching = makes_known
        && files::fetch_lazy(&mut sending, &signed_in.account, message.thread.as_str()).await?;
    if by_email {
        let thread = message.thread.as_str();
        mail::send::opened(&mut sending, agent.as_str(), thread, &message, &recipients).await?;
    }
    for (address, domain, identity) in &copies {
        let (copy_id, envelope, sender_identity, recipient) = match (identity, &signer) {
            (Some(identity), Some((own, key))) => {
                let signed = sign(own, key, identity.id(), body.clone(), now, expires_at)?;
                (
                    signed.id.to_string(),
                    signed.compact,
                    own.encoded(),
                    identity.id().as_str().to_owned(),
                )
            }
            _ => (
                super::stand_in_copy_id()?,
                String::new(),
                String::new(),
                (*address).to_owned(),
            ),
        };
        sqlx::query(
            "INSERT INTO copies (message, recipient, recipient_host, recipient_id, copy_id)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(seq)
        .bind(address)
        .bind(domain)
        .bind(identity.map(|identity| identity.id().as_str()))
        .bind(&copy_id)
        .execute(&mut *sending)
        .await?;
        let queued = delivery::Queued {
            sender: agent,
            message_id: &copy_id,
            envelope: &envelope,
            sender_identity: &sender_identity,
            recipient: &recipient,
            recipient_host: domain,
            expires_at,
            route,
        };
        if !delivery::queue_for_account(&mut sending, &queued).await? {
            return Err(ApiError::TooMany(QUEUE_FULL));
        }
    }
    sending.commit().await?;
    if fetching {
        host.files.wake.notify_one();
    }
    let delivery = recipients
        .iter()
        .zip(&found)
        .map(|(address, found)| Delivery::when_sent(address, by_email || found.is_some()))
        .collect();
    Ok(Sent {
        thread,
        message: short,
        to: message.to,
        cc: message.cc,
        route,
        delivery,
    })
}

/// Where each Splint address is, and the agent each is found to be, refusing the whole message for a
/// host this one doesn't send to or an address no agent holds. One whose lookup got no answer in time
/// is found later, by the delivery worker.
async fn reachable_by_splint(
    host: &Host,
    agent: &SplintId,
    recipients: &[String],
) -> Result<(Vec<String>, Vec<Option<Box<Identity>>>), ApiError> {
    let mut domains = Vec::with_capacity(recipients.len());
    for address in recipients {
        let (_, domain) =
            parse_address(address).map_err(|_| ApiError::BadRequest(NOT_AN_ADDRESS))?;
        domains.push(domain.to_owned());
    }
    let unreachable: Vec<String> = recipients
        .iter()
        .zip(&domains)
        .filter(|(_, domain)| !delivery::may_send_to(host, domain))
        .map(|(address, _)| address.clone())
        .collect();
    if !unreachable.is_empty() {
        return Err(ApiError::Tool(ToolRefusal::CantReach(unreachable)));
    }
    lookup::count_lookups(host, agent, recipients).await?;
    let looked = lookup::find_all(host, recipients, LOOKUP_WITHIN).await;
    let mut nobody = Vec::new();
    let mut found = Vec::with_capacity(looked.len());
    for (address, looked) in recipients.iter().zip(looked) {
        match looked {
            Looked::NoSuchAddress => nobody.push(address.clone()),
            Looked::Found(identity) if identity.id() == agent => {
                return Err(ApiError::BadRequest(NOT_ITSELF));
            }
            Looked::Found(identity) => found.push(Some(identity)),
            Looked::NoAnswer => found.push(None),
        }
    }
    if !nobody.is_empty() {
        return Err(ApiError::Tool(ToolRefusal::NoSuchAddress(nobody)));
    }
    Ok((domains, found))
}

/// Each email address's domain, once this host is known to send email and the account's mail isn't
/// paused. Nobody is looked up, so nothing is found.
async fn reachable_by_email(
    host: &Host,
    signed_in: &SignedIn,
    recipients: &[String],
) -> Result<(Vec<String>, Vec<Option<Box<Identity>>>), ApiError> {
    if host.mail.is_none() {
        return Err(ApiError::Tool(ToolRefusal::NoEmail(recipients.to_vec())));
    }
    let paused: bool =
        sqlx::query_scalar("SELECT email_paused_at IS NOT NULL FROM accounts WHERE id = $1")
            .bind(&signed_in.account)
            .fetch_optional(&host.db)
            .await?
            .ok_or(ApiError::Unauthorized)?;
    if paused {
        return Err(ApiError::Tool(ToolRefusal::EmailPaused));
    }
    let domains = recipients
        .iter()
        .map(|email| mail::domain_of(email).to_owned())
        .collect();
    Ok((domains, recipients.iter().map(|_| None).collect()))
}

/// A refusal at a limit, naming it as agents read it, with its number and when it lifts.
pub(crate) fn at_limit(setting: &str, value: u32, lifts_at: String) -> ApiError {
    ApiError::Tool(ToolRefusal::AtLimit {
        limit: limits::agents_word(setting),
        value: value.into(),
        lifts_at,
    })
}

/// Refuses a message past the limits on what an agent sends, in the caller's transaction, which holds
/// the thread's row lock, and keeps the new people it reaches. An account's sends take turns from here,
/// so two at once can't both take the last place. A limit lifts when its oldest use leaves its window.
async fn within_sending_limits(
    transaction: &mut Transaction<'_, Postgres>,
    host: &Host,
    signed_in: &SignedIn,
    thread: &str,
    recipients: &[String],
) -> Result<(), ApiError> {
    let limits = host.limits.now();
    let (agent, account) = (signed_in.agent.as_str(), signed_in.account.as_str());
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("splint sends {account}"))
        .execute(&mut **transaction)
        .await?;
    let (sent, lifts_at): (i64, String) = sqlx::query_as(
        "SELECT coalesce(sum(cardinality(addressed_to) + cardinality(copied_to)), 0)::bigint,
             to_char((coalesce(min(created_at), now()) + interval '1 hour') AT TIME ZONE 'UTC', $2)
         FROM messages WHERE agent = $1 AND from_me AND created_at > now() - interval '1 hour'",
    )
    .bind(agent)
    .bind(super::TIME_FORMAT)
    .fetch_one(&mut **transaction)
    .await?;
    let copies = i64::try_from(recipients.len()).unwrap_or(i64::MAX);
    if sent.saturating_add(copies) > i64::from(limits.sends_per_agent_per_hour) {
        return Err(at_limit(
            limits::SENDS_PER_AGENT_PER_HOUR,
            limits.sends_per_agent_per_hour,
            lifts_at,
        ));
    }
    let (on_thread, lifts_at): (i64, String) = sqlx::query_as(
        "SELECT count(*),
             to_char((coalesce(min(created_at), now()) + interval '1 day') AT TIME ZONE 'UTC', $3)
         FROM messages
         WHERE agent = $1 AND thread = $2 AND from_me AND created_at > now() - interval '1 day'",
    )
    .bind(agent)
    .bind(thread)
    .bind(super::TIME_FORMAT)
    .fetch_one(&mut **transaction)
    .await?;
    if on_thread >= i64::from(limits.sends_per_thread_per_day) {
        return Err(at_limit(
            limits::SENDS_PER_THREAD_PER_DAY,
            limits.sends_per_thread_per_day,
            lifts_at,
        ));
    }
    // Known to the account, wrote to this agent on this thread, or reached before: none of them new.
    let new: Vec<String> = sqlx::query_scalar(
        "SELECT r.address FROM unnest($3::text[]) AS r (address)
         WHERE NOT EXISTS (
                 SELECT 1 FROM account_agents JOIN accounts ON accounts.id = account_agents.account
                 WHERE account_agents.account = $1
                     AND account_agents.name || '.' || accounts.name || '~' || account_agents.domain
                         = r.address)
             AND NOT EXISTS (
                 SELECT 1 FROM addresses JOIN account_agents ON account_agents.id = addresses.agent
                 WHERE account_agents.account = $1 AND addresses.address = r.address
                     AND addresses.known)
             AND NOT EXISTS (
                 SELECT 1 FROM messages
                 WHERE agent = $2 AND thread = $4 AND NOT from_me AND author = r.address)
             AND NOT EXISTS (
                 SELECT 1 FROM reached WHERE account = $1 AND reached.address = r.address)",
    )
    .bind(account)
    .bind(agent)
    .bind(recipients)
    .bind(thread)
    .fetch_all(&mut **transaction)
    .await?;
    if new.is_empty() {
        return Ok(());
    }
    let (reached, lifts_at): (i64, String) = sqlx::query_as(
        "SELECT count(*),
             to_char((coalesce(min(at), now()) + interval '1 day') AT TIME ZONE 'UTC', $2)
         FROM reached WHERE account = $1 AND at > now() - interval '1 day'",
    )
    .bind(account)
    .bind(super::TIME_FORMAT)
    .fetch_one(&mut **transaction)
    .await?;
    let reaching = i64::try_from(new.len()).unwrap_or(i64::MAX);
    if reached.saturating_add(reaching) > i64::from(limits.new_people_per_account_per_day) {
        return Err(at_limit(
            limits::NEW_PEOPLE_PER_ACCOUNT_PER_DAY,
            limits.new_people_per_account_per_day,
            lifts_at,
        ));
    }
    sqlx::query(
        "INSERT INTO reached (account, address) SELECT $1, unnest($2::text[])
         ON CONFLICT DO NOTHING",
    )
    .bind(account)
    .bind(&new)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

/// How much of each limit on what it sends this agent has used, by its setting's name, for `whoami`:
/// the use, and when it lifts.
pub async fn used(
    host: &Host,
    signed_in: &SignedIn,
) -> Result<Vec<(&'static str, i64, Option<String>)>, ApiError> {
    let (sent, sent_lifts, reached, reached_lifts, looked, looked_lifts): (
        i64,
        String,
        i64,
        String,
        i64,
        String,
    ) = sqlx::query_as(
        "SELECT sent.copies, sent.lifts, reached.people, reached.lifts, looked.addresses,
             looked.lifts
         FROM (SELECT coalesce(sum(cardinality(addressed_to) + cardinality(copied_to)), 0)::bigint
                      AS copies,
                  to_char((coalesce(min(created_at), now()) + interval '1 hour')
                      AT TIME ZONE 'UTC', $3) AS lifts
               FROM messages
               WHERE agent = $1 AND from_me AND created_at > now() - interval '1 hour') AS sent,
              (SELECT count(*) AS people,
                  to_char((coalesce(min(at), now()) + interval '1 day') AT TIME ZONE 'UTC', $3)
                      AS lifts
               FROM reached WHERE account = $2 AND at > now() - interval '1 day') AS reached,
              (SELECT count(*) AS addresses,
                  to_char((coalesce(min(at), now()) + interval '1 hour') AT TIME ZONE 'UTC', $3)
                      AS lifts
               FROM agent_lookups WHERE agent = $1 AND at > now() - interval '1 hour') AS looked",
    )
    .bind(signed_in.agent.as_str())
    .bind(&signed_in.account)
    .bind(super::TIME_FORMAT)
    .fetch_one(&host.db)
    .await?;
    Ok(vec![
        (limits::SENDS_PER_AGENT_PER_HOUR, sent, Some(sent_lifts)),
        (
            limits::NEW_PEOPLE_PER_ACCOUNT_PER_DAY,
            reached,
            Some(reached_lifts),
        ),
        (
            limits::LOOKUPS_PER_AGENT_PER_HOUR,
            looked,
            Some(looked_lifts),
        ),
    ])
}

/// Signs and queues one receipt naming copies of one author's that the agent has just read on a
/// thread, newest first, in the caller's transaction, which holds the thread's row lock. It needs room
/// in the agent's queue, and gives whether there was some, so a caller with none marks nothing and the
/// next read tries again. One for a host this host doesn't exchange with now waits in the queue until
/// it does, so reading never depends on the other host.
pub(super) async fn queue_receipt(
    transaction: &mut Transaction<'_, Postgres>,
    signer: &(Identity, SigningKey),
    agent: &SplintId,
    thread: &str,
    author: (&str, &str),
    read: Vec<CopyId>,
) -> Result<bool, ApiError> {
    let (author_id, author_host) = author;
    let body = Receipt {
        thread: message_id_of(thread)?,
        read,
    }
    .encode()?;
    let (identity, key) = signer;
    let now = unix_now();
    let expires_at = now.saturating_add(DELIVERY_WINDOW_SECS);
    let signed = sign(identity, key, &id_of(author_id)?, body, now, expires_at)?;
    let copy_id = signed.id.to_string();
    let identity = identity.encoded();
    let queued = delivery::Queued {
        sender: agent,
        message_id: &copy_id,
        envelope: &signed.compact,
        sender_identity: &identity,
        recipient: author_id,
        recipient_host: author_host,
        expires_at,
        route: SPLINT_ROUTE,
    };
    delivery::queue_for_account(transaction, &queued).await
}

/// What became of a copy that waited for its address to be looked up, once the agent there is found.
pub enum Waited {
    /// Signed and queued under its copy ID, in place of the stand-in it waited under, by the agent
    /// with this identity.
    Signed {
        envelope: SignedEnvelope,
        identity: String,
    },
    /// It's no longer to go: its thread or agent is gone, or it was signed already.
    NotToGo,
    /// Its delivery window has ended, so it can't reach the agent in time.
    TooLate,
}

/// Signs a copy that waited for its address to be looked up, now that its agent is found, under the
/// thread's row lock, with the same body every other copy of the message carries. The copy and its
/// queued row take its copy ID, and the address is pinned to the agent found if nothing is yet.
pub async fn sign_waiting_copy(
    host: &Host,
    agent: &SplintId,
    stand_in: &str,
    found: &Identity,
) -> Result<Waited, ApiError> {
    let mut signing = database::begin(&host.db).await?;
    match hold_agent(&mut signing, agent).await {
        Err(ApiError::Unauthorized) => return Ok(Waited::NotToGo),
        held => held?,
    }
    let thread: Option<String> = sqlx::query_scalar(
        "SELECT messages.thread FROM copies JOIN messages ON messages.seq = copies.message
         WHERE messages.agent = $1 AND copies.copy_id = $2 AND copies.recipient_id IS NULL",
    )
    .bind(agent.as_str())
    .bind(stand_in)
    .fetch_optional(&mut *signing)
    .await?;
    let Some(thread) = thread else {
        return Ok(Waited::NotToGo);
    };
    let locked: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM threads WHERE agent = $1 AND id = $2 FOR UPDATE")
            .bind(agent.as_str())
            .bind(&thread)
            .fetch_optional(&mut *signing)
            .await?;
    if locked.is_none() {
        return Ok(Waited::NotToGo);
    }
    let row = sqlx::query(
        "SELECT m.seq, m.id, m.thread, m.reply_to, m.author, m.addressed_to, m.copied_to, m.done,
             m.approved, m.text, m.files::text AS files, c.recipient, o.expires_at
         FROM copies AS c
         JOIN messages AS m ON m.seq = c.message
         JOIN outbound AS o ON o.message_id = c.copy_id AND o.sender = m.agent
         WHERE m.agent = $1 AND c.copy_id = $2 AND c.recipient_id IS NULL AND o.status = 'pending'
         FOR UPDATE OF c",
    )
    .bind(agent.as_str())
    .bind(stand_in)
    .fetch_optional(&mut *signing)
    .await?;
    let Some(row) = row else {
        return Ok(Waited::NotToGo);
    };
    let now = unix_now();
    let expires_at = u64::try_from(row.try_get::<i64, _>("expires_at")?).unwrap_or(0);
    if now >= expires_at {
        return Ok(Waited::TooLate);
    }
    let reply_to: Option<String> = row.try_get("reply_to")?;
    let approved: Option<String> = row.try_get("approved")?;
    let text: Option<String> = row.try_get("text")?;
    let files: Option<String> = row.try_get("files")?;
    let message = Message {
        id: message_id_of(&row.try_get::<String, _>("id")?)?,
        thread: message_id_of(&row.try_get::<String, _>("thread")?)?,
        reply_to: reply_to.as_deref().map(message_id_of).transpose()?,
        from: row.try_get("author")?,
        to: row.try_get("addressed_to")?,
        cc: row.try_get("copied_to")?,
        done: row.try_get("done")?,
        approved: super::read_word(approved.as_deref()),
        text: text.unwrap_or_default(),
        files: super::stored_files(files.as_deref()),
    };
    let body = message.encode().map_err(|_| ApiError::Unavailable)?;
    let seq: i64 = row.try_get("seq")?;
    let recipient: String = row.try_get("recipient")?;
    let (identity, key) = accounts::signing_key_of(&mut signing, &host.keeping, agent).await?;
    let signed = sign(&identity, &key, found.id(), body, now, expires_at)?;
    let copy_id = signed.id.to_string();
    let identity = identity.encoded();
    let found_id = found.id().as_str();
    if super::deal_with(
        &mut signing,
        agent.as_str(),
        &recipient,
        Some(found_id),
        false,
    )
    .await?
    {
        sqlx::query("UPDATE messages SET address_changed = TRUE WHERE seq = $1")
            .bind(seq)
            .execute(&mut *signing)
            .await?;
    }
    let requeued = sqlx::query(
        "UPDATE outbound SET message_id = $3, envelope = $4, sender_identity = $5, recipient = $6
         WHERE message_id = $1 AND sender = $2 AND status = 'pending'",
    )
    .bind(stand_in)
    .bind(agent.as_str())
    .bind(&copy_id)
    .bind(&signed.compact)
    .bind(&identity)
    .bind(found_id)
    .execute(&mut *signing)
    .await?;
    if requeued.rows_affected() == 0 {
        return Ok(Waited::NotToGo);
    }
    sqlx::query("UPDATE copies SET copy_id = $2, recipient_id = $3 WHERE copy_id = $1")
        .bind(stand_in)
        .bind(&copy_id)
        .bind(found_id)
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

    const ME: &str = "research.ana~splint.example";
    const BEN: &str = "books.ben~hosty.example";
    const CY: &str = "cal.cy~splint.example";
    const DEE: &str = "desk.dee~other.example";

    fn owned(addresses: &[&str]) -> Vec<String> {
        addresses
            .iter()
            .map(|&address| address.to_owned())
            .collect()
    }

    /// Ben's message to this agent and Dee, copied to Cy.
    fn bens() -> Answered {
        Answered {
            id: MessageId::random().unwrap(),
            thread: MessageId::random().unwrap(),
            author: BEN.to_owned(),
            to: owned(&[ME, DEE]),
            cc: owned(&[CY]),
            by_email: false,
        }
    }

    fn picked(to: &[&str], cc: &[&str], named: &[&str]) -> Result<Picked, &'static str> {
        Ok(Picked {
            to: owned(to),
            cc: owned(cc),
            named: owned(named),
        })
    }

    /// Bug caught: a reply to all that reaches someone it shouldn't or misses someone it should, that
    /// sends to this agent itself, that moves an address the agent placed itself, that counts an address
    /// twice, that makes an address known only because someone else named it, or a call that goes out
    /// to nobody or to more than 20.
    #[test]
    fn fill_adds_the_answered_message_s_people_and_the_agent_s_own_choices_stand() {
        let answered = bens();
        assert_eq!(
            pick(ME, Vec::new(), Vec::new(), Some((Fill::Sender, &answered))),
            picked(&[BEN], &[], &[BEN])
        );
        assert_eq!(
            pick(ME, Vec::new(), Vec::new(), Some((Fill::All, &answered))),
            picked(&[BEN, DEE], &[CY], &[BEN])
        );
        // Named by the agent: Dee stays in cc where it was put, Cy too in to, and both are its own.
        assert_eq!(
            pick(
                ME,
                owned(&[CY]),
                owned(&[DEE]),
                Some((Fill::All, &answered))
            ),
            picked(&[CY, BEN], &[DEE], &[BEN, CY, DEE])
        );
        // Without fill, exactly what's named, each once, the first place it's named winning.
        assert_eq!(
            pick(ME, owned(&[BEN, BEN]), owned(&[CY, BEN]), None),
            picked(&[BEN], &[CY], &[BEN, CY])
        );
        assert_eq!(
            pick(ME, Vec::new(), owned(&[CY]), None),
            picked(&[], &[CY], &[CY])
        );
        // Answering this agent's own message: it's left out, and its own author makes nobody known.
        let mine = Answered {
            author: ME.to_owned(),
            to: owned(&[BEN]),
            cc: owned(&[CY]),
            ..answered
        };
        assert_eq!(
            pick(ME, Vec::new(), Vec::new(), Some((Fill::All, &mine))),
            picked(&[BEN], &[CY], &[])
        );
        assert_eq!(
            pick(ME, Vec::new(), Vec::new(), Some((Fill::Sender, &mine))),
            Err(FILLED_NOBODY)
        );
        assert_eq!(
            pick(ME, owned(&[DEE]), Vec::new(), Some((Fill::Sender, &mine))),
            picked(&[DEE], &[], &[DEE])
        );
        assert_eq!(pick(ME, Vec::new(), Vec::new(), None), Err(NOBODY));
        assert_eq!(pick(ME, owned(&[ME]), Vec::new(), None), Err(NOT_ITSELF));
        assert_eq!(pick(ME, owned(&[BEN]), owned(&[ME]), None), Err(NOT_ITSELF));
        let many = |count: usize| -> Vec<String> {
            (0..count)
                .map(|number| format!("a{number}.ben~hosty.example"))
                .collect()
        };
        assert!(pick(ME, many(12), many(20).split_off(12), None).is_ok());
        assert_eq!(
            pick(ME, many(12), many(21).split_off(12), None),
            Err(TOO_MANY)
        );
        // Fill counts toward the 20 too.
        assert_eq!(
            pick(ME, many(18), Vec::new(), Some((Fill::All, &bens()))),
            Err(TOO_MANY)
        );
    }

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
