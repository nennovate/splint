//! Who may reach an account's agent, checked as a message arrives and before anything of it is stored,
//! so no model ever reads a refused one. It runs once the delivery's proof and signature have checked
//! out and the message is one its host could send, under the thread's row lock.
//!
//! A block on the sender's address or domain refuses it, and so does contacts only for a sender the
//! account doesn't know, both as `not_accepted`, so a stranger can't tell them apart. Past that, the
//! caps on what can wait for one agent refuse it as `too_many_waiting`:
//!
//! - messages on one thread since the agent last wrote there: from each address the account knows,
//!   and from all the others together, so nobody can pile up mail on a thread nobody answers;
//! - unread threads from one sender the account doesn't know;
//! - unread threads from all the senders it doesn't know that one host delivers, as a host signs for
//!   its own agents and could make up a new one for every message.
//!
//! Each is this host's own number, whatever the sender's host allows. A known sender, the account's
//! own agents among them, skips contacts only and the caps on strangers. A receipt never comes here,
//! as it carries no words and can only name copies the agent sent, so a block doesn't stop one.
//!
//! Mail to a thread's reply address answers an email the agent sent, so only a block on its From,
//! the address or its domain, and the cap on one thread stop it, in [`check_email`]. What they stop
//! isn't stored, and nothing goes back to the sender.

use splint_core::parse_address;
use sqlx::{Postgres, Transaction};

use crate::Host;
use crate::api_error::ApiError;

/// What a block names, as it's stored.
pub const BLOCKS_ADDRESS: &str = "address";
pub const BLOCKS_EMAIL: &str = "email";
pub const BLOCKS_DOMAIN: &str = "domain";

/// A message arriving for one of an account's agents, as these checks need it.
pub(super) struct Arriving<'a> {
    pub account: &'a str,
    pub agent: &'a str,
    /// The thread's own ID.
    pub thread: &'a str,
    /// The author's address.
    pub from: &'a str,
    /// The host that delivered it, and vouched for its author.
    pub from_host: &'a str,
    /// Its author isn't known to the account.
    pub from_new: bool,
}

/// Refuses a message the account doesn't take, or one past a cap, in the caller's transaction, which
/// holds the thread's row lock and stores the message only if this passes.
pub(super) async fn check(
    transaction: &mut Transaction<'_, Postgres>,
    host: &Host,
    arriving: &Arriving<'_>,
) -> Result<(), ApiError> {
    let domain = parse_address(arriving.from).map_or("", |(_, domain)| domain);
    let (blocked, contacts_only) = blocks(
        transaction,
        arriving.account,
        (BLOCKS_ADDRESS, arriving.from),
        domain,
    )
    .await?;
    if blocked || (arriving.from_new && contacts_only) {
        return Err(ApiError::NotAccepted);
    }
    within_thread_cap(transaction, host, arriving).await?;
    if !arriving.from_new {
        return Ok(());
    }
    within_stranger_caps(transaction, host, arriving).await
}

/// Refuses mail to a thread's reply address from a From the account blocks, by the address or its
/// domain, or past the cap on the thread, in the caller's transaction, which holds the thread's row
/// lock and stores the mail only if this passes.
pub(super) async fn check_email(
    transaction: &mut Transaction<'_, Postgres>,
    host: &Host,
    arriving: &Arriving<'_>,
) -> Result<(), ApiError> {
    let domain = arriving
        .from
        .rsplit_once('@')
        .map_or("", |(_, domain)| domain);
    let (blocked, _) = blocks(
        transaction,
        arriving.account,
        (BLOCKS_EMAIL, arriving.from),
        domain,
    )
    .await?;
    if blocked {
        return Err(ApiError::NotAccepted);
    }
    within_thread_cap(transaction, host, arriving).await
}

/// Whether the account blocks this sender, by the block of its kind or its domain, and whether it
/// takes only its contacts.
async fn blocks(
    transaction: &mut Transaction<'_, Postgres>,
    account: &str,
    (kind, from): (&str, &str),
    domain: &str,
) -> Result<(bool, bool), ApiError> {
    sqlx::query_as(
        "SELECT EXISTS (
                 SELECT 1 FROM blocks WHERE account = $1
                     AND ((kind = $4 AND value = $2) OR (kind = $5 AND value = $3))
             ),
             contacts_only
         FROM accounts WHERE id = $1",
    )
    .bind(account)
    .bind(from)
    .bind(domain)
    .bind(kind)
    .bind(BLOCKS_DOMAIN)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or(ApiError::NoSuchAddress)
}

/// Refuses a message past the cap on messages on one thread since the agent last wrote there.
async fn within_thread_cap(
    transaction: &mut Transaction<'_, Postgres>,
    host: &Host,
    arriving: &Arriving<'_>,
) -> Result<(), ApiError> {
    let limits = host.limits.now();
    // From this address if the account knows it, and from everyone it doesn't if not.
    let unanswered: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM messages
         WHERE agent = $1 AND thread = $2 AND NOT from_me
             AND seq > coalesce(
                 (SELECT max(seq) FROM messages WHERE agent = $1 AND thread = $2 AND from_me), 0)
             AND CASE WHEN $4 THEN from_new ELSE author = $3 END",
    )
    .bind(arriving.agent)
    .bind(arriving.thread)
    .bind(arriving.from)
    .bind(arriving.from_new)
    .fetch_one(&mut **transaction)
    .await?;
    if unanswered >= i64::from(limits.unanswered_on_a_thread) {
        return Err(ApiError::TooManyWaiting);
    }
    Ok(())
}

/// Refuses a message from a sender the account doesn't know past the caps on what waits from such
/// senders.
async fn within_stranger_caps(
    transaction: &mut Transaction<'_, Postgres>,
    host: &Host,
    arriving: &Arriving<'_>,
) -> Result<(), ApiError> {
    let limits = host.limits.now();
    // Strangers' messages for one agent take turns from here, so two arriving at once on different
    // threads can't both take the last place.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("splint unread {}", arriving.agent))
        .execute(&mut **transaction)
        .await?;
    // A thread already unread from them counts once, however many more come on it.
    let (from_sender, sender_here, from_host, host_here): (i64, bool, i64, bool) = sqlx::query_as(
        "WITH unread AS (
             SELECT m.thread, m.author = $2 AS by_sender, m.from_new AND m.proven_by = $3 AS by_host
             FROM messages AS m JOIN threads AS t ON t.agent = m.agent AND t.id = m.thread
             WHERE m.agent = $1 AND NOT m.from_me AND m.seq > t.read_through
                 AND (m.author = $2 OR (m.from_new AND m.proven_by = $3))
         )
         SELECT count(DISTINCT thread) FILTER (WHERE by_sender),
             coalesce(bool_or(by_sender AND thread = $4), FALSE),
             count(DISTINCT thread) FILTER (WHERE by_host),
             coalesce(bool_or(by_host AND thread = $4), FALSE)
         FROM unread",
    )
    .bind(arriving.agent)
    .bind(arriving.from)
    .bind(arriving.from_host)
    .bind(arriving.thread)
    .fetch_one(&mut **transaction)
    .await?;
    let sender_full = !sender_here && from_sender >= i64::from(limits.unread_from_a_new_sender);
    let host_full = !host_here && from_host >= i64::from(limits.unread_from_new_senders_per_host);
    if sender_full || host_full {
        return Err(ApiError::TooManyWaiting);
    }
    Ok(())
}
