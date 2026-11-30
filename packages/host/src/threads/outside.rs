//! Messages to and from people outside Splint, by email, which carry no envelope. The agent's own are
//! stored as any of its messages, and queued by route for the mail worker. What comes back is stored
//! here, once `mail::inbound` has matched it to a thread and judged how its sender was proven: only a
//! block on its From and the cap on the thread can stop it, and its files are stored at once, as the
//! email carried their bytes.

use splint_core::thread::{FileRef, Message, MessageId};

use super::reach::{self, Arriving};
use super::{EMAIL_ROUTE, Stored};
use crate::api_error::ApiError;
use crate::files::{self, store};
use crate::{Host, database};

/// A file that came in an email, with the name and type it gave.
pub struct Given {
    pub name: String,
    pub r#type: String,
    pub bytes: Vec<u8>,
}

/// Mail to a thread's reply address, as it's stored for the thread's agent.
pub struct FromOutside<'a> {
    pub account: &'a str,
    pub agent: &'a str,
    pub thread: &'a MessageId,
    /// Made from the email's Message-ID, so the same email posted twice is stored once.
    pub id: MessageId,
    pub reply_to: Option<MessageId>,
    /// The email's From.
    pub from: &'a str,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub text: String,
    pub proven: &'static str,
    pub mail_id: Option<&'a str>,
    pub files: Vec<Given>,
}

/// Stores mail to a thread's reply address, under the thread's row lock, with each file it carried
/// that fits the account's storage. It gives whether it was stored: not for a repeat, nor for mail the
/// account blocks or past the thread's cap, which leaves nothing behind.
pub async fn arrived(host: &Host, outside: FromOutside<'_>) -> Result<bool, ApiError> {
    let from_new = !super::known(&host.db, outside.account, outside.from).await?;
    let mut staged = Vec::with_capacity(outside.files.len());
    for file in outside.files {
        let bytes = host
            .files
            .blobs
            .stage(&file.bytes)
            .await
            .map_err(|_| ApiError::Unavailable)?;
        staged.push((file.name, file.r#type, bytes));
    }
    let (agent, thread) = (outside.agent, outside.thread.as_str());
    let mut taking = database::begin(&host.db).await?;
    super::open_thread(&mut taking, agent, thread, EMAIL_ROUTE).await?;
    let held: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM messages WHERE agent = $1 AND author_id = $2 AND id = $3)",
    )
    .bind(agent)
    .bind(outside.from)
    .bind(outside.id.as_str())
    .fetch_one(&mut *taking)
    .await?;
    if held {
        return Ok(false);
    }
    let arriving = Arriving {
        account: outside.account,
        agent,
        thread,
        from: outside.from,
        from_host: "",
        from_new,
    };
    match reach::check_email(&mut taking, host, &arriving).await {
        Err(ApiError::NotAccepted | ApiError::TooManyWaiting) => return Ok(false),
        checked => checked?,
    }
    super::deal_with(&mut taking, agent, outside.from, None, false).await?;

    let mut hashes: Vec<String> = staged
        .iter()
        .map(|(_, _, bytes)| bytes.sha256.clone())
        .collect();
    hashes.sort();
    hashes.dedup();
    for sha256 in &hashes {
        store::hold(&mut taking, sha256).await?;
    }
    let mut kept = Vec::with_capacity(staged.len());
    for (name, r#type, mut bytes) in staged {
        match files::within_storage(
            &mut taking,
            host,
            outside.account,
            &bytes.sha256,
            bytes.size,
        )
        .await
        {
            Ok(()) => {}
            // The words still land, and the whole email is one of the files that didn't fit.
            Err(ApiError::Tool(_)) => {
                tracing::warn!(
                    "a file in an email didn't fit the account's storage, so it's left out"
                );
                continue;
            }
            Err(error) => return Err(error),
        }
        host.files
            .blobs
            .link(&mut bytes)
            .await
            .map_err(|_| ApiError::Unavailable)?;
        kept.push((name, r#type, bytes));
    }
    let message = Message {
        id: outside.id,
        thread: outside.thread.clone(),
        reply_to: outside.reply_to,
        from: outside.from.to_owned(),
        to: outside.to,
        cc: outside.cc,
        done: false,
        approved: None,
        text: outside.text,
        files: kept
            .iter()
            .map(|(name, r#type, bytes)| FileRef {
                name: name.clone(),
                r#type: r#type.clone(),
                size: bytes.size,
                sha256: bytes.sha256.clone(),
            })
            .collect(),
    };
    let stored = super::store_message(
        &mut taking,
        agent,
        &Stored {
            message: &message,
            from_me: false,
            author_id: outside.from,
            proven: outside.proven,
            proven_by: None,
            from_new,
            address_changed: false,
            arrived: None,
            mail_id: outside.mail_id,
        },
    )
    .await?;
    let Some((seq, _)) = stored else {
        return Ok(false);
    };
    for (place, (name, r#type, bytes)) in kept.iter().enumerate() {
        sqlx::query(
            "INSERT INTO files (id, agent, account, thread, message, place, name, declared_type,
                 looks_like, size, sha256, state)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(super::new_short()?)
        .bind(agent)
        .bind(outside.account)
        .bind(thread)
        .bind(seq)
        .bind(i32::try_from(place).unwrap_or(i32::MAX))
        .bind(name)
        .bind(r#type)
        .bind(bytes.looks_like)
        .bind(i64::try_from(bytes.size).unwrap_or(i64::MAX))
        .bind(&bytes.sha256)
        .bind(files::STORED)
        .execute(&mut *taking)
        .await?;
    }
    taking.commit().await?;
    Ok(true)
}

/// The email addresses the agent's messages on a thread went to.
pub async fn emailed(host: &Host, agent: &str, thread: &str) -> Result<Vec<String>, ApiError> {
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT c.recipient FROM copies AS c JOIN messages AS m ON m.seq = c.message
         WHERE m.agent = $1 AND m.thread = $2 AND m.from_me",
    )
    .bind(agent)
    .bind(thread)
    .fetch_all(&host.db)
    .await?)
}

/// A bounce for these people on a thread: the agent's latest copy to each that hasn't failed fails
/// `bounced`, delivered or not, and the agent hears.
pub async fn bounced(
    host: &Host,
    agent: &str,
    thread: &str,
    people: &[String],
) -> Result<(), ApiError> {
    let copies: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT ON (c.recipient) c.copy_id
         FROM copies AS c JOIN messages AS m ON m.seq = c.message
         WHERE m.agent = $1 AND m.thread = $2 AND m.from_me AND c.recipient = ANY($3)
             AND c.failed IS NULL
         ORDER BY c.recipient, m.seq DESC",
    )
    .bind(agent)
    .bind(thread)
    .bind(people)
    .fetch_all(&host.db)
    .await?;
    for copy_id in copies {
        super::bounced(&host.db, agent, &copy_id).await?;
    }
    Ok(())
}
