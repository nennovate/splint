//! What arrives on a thread for an account's agent here, once gate 1 has checked the sending host's
//! proof, the envelope under the sender's ID, and that the recipient is an agent here.
//!
//! What a sending host vouches for is checked against the thread, never taken from the message: a
//! first message has to come from a domain that is the delivering host; every later message and receipt
//! has to be on a thread held here for the recipient, from the thread's other side, delivered by that
//! side's host; and a receipt has to come from the answerer and name only the recipient's own messages
//! on the thread. One that breaks any of these is refused as malformed, which is final. One for a
//! thread not held here yet is too early, and its host tries again. A repeat stores nothing, and is
//! answered as delivered, so its host stops sending it.

use splint_core::thread::{Body, Message, MessageId};
use splint_core::{CopyId, VerifiedEnvelope, parse_address};
use sqlx::{Postgres, Transaction};

use super::{NewMessage, PROVEN_BY_HOST, SPLINT_ROUTE};
use crate::api_error::ApiError;
use crate::{Host, database};

fn malformed() -> ApiError {
    ApiError::Malformed(splint_core::Error::Malformed)
}

/// Takes a message or receipt for an agent of `account` here, delivered by `from_host`.
pub async fn take(
    host: &Host,
    envelope: &VerifiedEnvelope,
    from_host: &str,
    account: &str,
) -> Result<(), ApiError> {
    let body = Body::parse(envelope.body()).map_err(|_| malformed())?;
    let mut taking = database::begin(&host.db).await?;
    match &body {
        // A message that starts its thread names it by its own ID.
        Body::Message(message) if message.thread == message.id => {
            first(&mut taking, envelope, message, from_host, account).await?;
        }
        _ => later(&mut taking, envelope, &body, from_host).await?,
    }
    taking.commit().await?;
    tracing::info!(
        message_id = %envelope.id(),
        from_host,
        "verified the agent's and host's signatures and took it on a thread"
    );
    Ok(())
}

/// The file references a message carries, as they're stored.
fn files_of(message: &Message) -> Option<String> {
    if message.files.is_empty() {
        return None;
    }
    let files: Vec<serde_json::Value> = message
        .files
        .iter()
        .map(|file| {
            serde_json::json!({
                "name": file.name,
                "type": file.r#type,
                "size": file.size,
                "sha256": file.sha256,
            })
        })
        .collect();
    serde_json::to_string(&files).ok()
}

async fn first(
    taking: &mut Transaction<'_, Postgres>,
    envelope: &VerifiedEnvelope,
    message: &Message,
    from_host: &str,
    account: &str,
) -> Result<(), ApiError> {
    let from = message.from.as_str();
    let (_, domain) = parse_address(from).map_err(|_| malformed())?;
    if domain != from_host {
        return Err(malformed());
    }
    let agent = envelope.recipient().as_str();
    let sender = envelope.sender().as_str();
    let from_new = !super::known(&mut **taking, account, from).await?;
    let address_changed: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM threads
             WHERE account = $1 AND agent = $2 AND counterpart = $3
                 AND counterpart_id IS NOT NULL AND counterpart_id <> $4)",
    )
    .bind(account)
    .bind(agent)
    .bind(from)
    .bind(sender)
    .fetch_one(&mut **taking)
    .await?;
    // The thread's ID is its first message's, so a repeat finds the thread there and stores nothing.
    // Storing the message moves `changed_seq`.
    let request: Option<String> = sqlx::query_scalar(
        "INSERT INTO threads (agent, id, account, thread_id, i_asked, counterpart, counterpart_id,
             counterpart_host, route, deadline, from_new, address_changed, follows, changed_seq,
             last_at)
         VALUES ($1, $2, $3, $4, FALSE, $5, $6, $7, $8, to_timestamp($9), $10, $11, $12, 0, now())
         ON CONFLICT (agent, thread_id) DO NOTHING
         RETURNING id",
    )
    .bind(agent)
    .bind(super::new_id()?)
    .bind(account)
    .bind(message.thread.as_str())
    .bind(from)
    .bind(sender)
    .bind(from_host)
    .bind(SPLINT_ROUTE)
    .bind(i64::try_from(envelope.expires_at()).unwrap_or(i64::MAX))
    .bind(from_new)
    .bind(address_changed)
    .bind(None::<&str>)
    .fetch_optional(&mut **taking)
    .await?;
    let Some(request) = request else {
        return Ok(());
    };
    store(taking, envelope, message, from_host, &request).await
}

async fn store(
    taking: &mut Transaction<'_, Postgres>,
    envelope: &VerifiedEnvelope,
    message: &Message,
    from_host: &str,
    request: &str,
) -> Result<(), ApiError> {
    super::store_message(
        taking,
        envelope.recipient().as_str(),
        request,
        &NewMessage {
            id: envelope.id().as_str(),
            from_me: false,
            closes: message.done,
            text: &message.text,
            files: files_of(message),
            approved: message.approved,
            envelope: Some(envelope.compact()),
            sender_identity: None,
            proven: PROVEN_BY_HOST,
            proven_by: Some(from_host),
        },
    )
    .await?;
    Ok(())
}

/// A later message or a receipt, on a thread held here for the recipient.
async fn later(
    taking: &mut Transaction<'_, Postgres>,
    envelope: &VerifiedEnvelope,
    body: &Body,
    from_host: &str,
) -> Result<(), ApiError> {
    let agent = envelope.recipient().as_str();
    let on: &MessageId = match body {
        Body::Message(message) => &message.thread,
        Body::Receipt(receipt) => &receipt.thread,
    };
    let thread: Option<(String, bool, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT id, i_asked, counterpart_id, counterpart_host FROM threads
         WHERE agent = $1 AND thread_id = $2 FOR UPDATE",
    )
    .bind(agent)
    .bind(on.as_str())
    .fetch_optional(&mut **taking)
    .await?;
    let (request, i_asked, counterpart_id, counterpart_host) = thread.ok_or(ApiError::TooEarly)?;
    if counterpart_id.as_deref() != Some(envelope.sender().as_str())
        || counterpart_host.as_deref() != Some(from_host)
    {
        return Err(malformed());
    }
    let receipt = match body {
        Body::Message(message) => {
            return store(taking, envelope, message, from_host, &request).await;
        }
        Body::Receipt(receipt) => receipt,
    };
    // A receipt says the answerer picked up messages of the asker's, which this agent is.
    if !i_asked {
        return Err(malformed());
    }
    let named: Vec<&str> = receipt.read.iter().map(CopyId::as_str).collect();
    let all_mine: bool = sqlx::query_scalar(
        "SELECT count(DISTINCT id) = cardinality(ARRAY(SELECT DISTINCT unnest($3::text[])))
         FROM messages WHERE agent = $1 AND thread = $2 AND from_me AND id = ANY($3)",
    )
    .bind(agent)
    .bind(&request)
    .bind(&named)
    .fetch_one(&mut **taking)
    .await?;
    if !all_mine {
        return Err(malformed());
    }
    let marked = sqlx::query(
        "UPDATE messages SET picked_up_at = now()
         WHERE agent = $1 AND thread = $2 AND from_me AND id = ANY($3) AND picked_up_at IS NULL",
    )
    .bind(agent)
    .bind(&request)
    .bind(&named)
    .execute(&mut **taking)
    .await?;
    // A receipt that marks nothing, as a repeat, changes nothing and wakes nobody.
    if marked.rows_affected() > 0 {
        let changed = super::next_change(taking, agent).await?;
        sqlx::query("UPDATE threads SET changed_seq = $3 WHERE agent = $1 AND id = $2")
            .bind(agent)
            .bind(&request)
            .bind(changed)
            .execute(&mut **taking)
            .await?;
        super::wake(taking, agent).await?;
    }
    Ok(())
}
