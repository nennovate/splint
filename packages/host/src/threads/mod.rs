//! Requests between accounts' agents. Each is a thread of signed messages that both sides' hosts keep,
//! each its own copy: a host stores what its agent sends and what arrives for it, in the order it
//! stored them, and works out the request's word from that alone, with splint-core's `thread::word`.
//!
//! Nothing on a thread is numbered, as no message refers to another, so storing one only needs the
//! thread's row lock: whoever stores a message, sends one or signs an ask that waited takes it first.
//! What the two hosts must agree on, who closed the thread, each gets from the closes it holds.
//!
//! A message from the other side wakes the agent, through a trigger that tells `waits` once the row is
//! committed. So do a receipt that marks one of the agent's messages picked up, and one of its
//! messages failing for good, each of which also moves the thread's `changed_seq`, the mark `wait`
//! counts from.

pub mod arrive;
pub mod send;
pub mod state;

use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use serde::de::DeserializeOwned;
use splint_core::thread::{Approved, ClosedBy, Reason};
use sqlx::{PgPool, Postgres, Transaction};

use crate::api_error::{ApiError, ToolRefusal};
use crate::{Host, database};

/// A thread and its messages hang from the agent, so removing the agent, or closing its account,
/// takes them with it.
pub const SCHEMA: &str = "
    CREATE SEQUENCE IF NOT EXISTS threads_changed;
    CREATE TABLE IF NOT EXISTS threads (
        agent TEXT NOT NULL REFERENCES account_agents (id) ON DELETE CASCADE,
        id TEXT NOT NULL,
        account TEXT NOT NULL,
        thread_id TEXT,
        i_asked BOOLEAN NOT NULL,
        counterpart TEXT NOT NULL,
        counterpart_id TEXT,
        counterpart_host TEXT,
        route TEXT NOT NULL,
        deadline TIMESTAMPTZ NOT NULL,
        from_new BOOLEAN NOT NULL,
        address_changed BOOLEAN NOT NULL DEFAULT FALSE,
        follows TEXT,
        closed_by TEXT,
        closed_at TIMESTAMPTZ,
        mine_last BIGINT,
        theirs_last BIGINT,
        failed TEXT,
        read_through BIGINT NOT NULL DEFAULT 0,
        changed_seq BIGINT NOT NULL,
        last_at TIMESTAMPTZ NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        PRIMARY KEY (agent, id),
        UNIQUE (agent, thread_id)
    );
    CREATE INDEX IF NOT EXISTS threads_by_last ON threads (agent, last_at DESC, id);
    CREATE INDEX IF NOT EXISTS threads_by_change ON threads (agent, changed_seq);
    CREATE INDEX IF NOT EXISTS threads_by_counterpart ON threads (account, counterpart);
    CREATE INDEX IF NOT EXISTS threads_by_counterpart_id ON threads (agent, counterpart_id);
    CREATE TABLE IF NOT EXISTS messages (
        seq BIGSERIAL PRIMARY KEY,
        agent TEXT NOT NULL,
        thread TEXT NOT NULL,
        id TEXT NOT NULL,
        from_me BOOLEAN NOT NULL,
        closes BOOLEAN NOT NULL DEFAULT FALSE,
        text TEXT,
        files JSONB,
        approved TEXT,
        envelope TEXT,
        sender_identity TEXT,
        proven TEXT NOT NULL,
        proven_by TEXT,
        delivered_at TIMESTAMPTZ,
        delivery TEXT,
        picked_up_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        UNIQUE (agent, id),
        FOREIGN KEY (agent, thread) REFERENCES threads (agent, id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS messages_by_thread ON messages (agent, thread, seq);
    CREATE OR REPLACE FUNCTION splint_wake_message() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
        IF NOT NEW.from_me THEN
            PERFORM pg_notify('splint_wake', NEW.agent);
        END IF;
        RETURN NULL;
    END $$;
    DROP TRIGGER IF EXISTS splint_wake ON messages;
    CREATE TRIGGER splint_wake AFTER INSERT ON messages
        FOR EACH ROW EXECUTE FUNCTION splint_wake_message();
";

/// The only route so far: another Splint host, or this one.
pub const SPLINT_ROUTE: &str = "splint";
/// How a message's sender was proven: this agent's own, or signed by a key its host keeps for the
/// sender and delivered with that host's proof, both checked here.
pub const PROVEN_SELF: &str = "self";
pub const PROVEN_BY_HOST: &str = "host";
/// What an ask a close took back before it left is marked, beside the reasons a message fails.
pub const WITHDRAWN: &str = "withdrawn";

const ID_CHARS: usize = 12;
const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const NO_ENVELOPE_ID_BYTES: usize = 32;

/// A thread's ID here, 12 base32 characters: 60 random bits, which tools show and agents name it by.
pub fn new_id() -> Result<String, ApiError> {
    let mut bytes = [0_u8; 8];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ApiError::Rejected(splint_core::Error::Crypto))?;
    let mut bits = u64::from_le_bytes(bytes);
    let mut id = String::with_capacity(ID_CHARS);
    for _ in 0..ID_CHARS {
        let at = usize::try_from(bits & 0x1f).unwrap_or(0);
        id.push(char::from(*BASE32.get(at).unwrap_or(&b'a')));
        bits >>= 5;
    }
    Ok(id)
}

/// An ID for a message that has no envelope yet, as an ask waiting to be looked up: 64 hex, so it
/// stands where its `MessageId` will, and random, so it names nothing else.
pub fn id_without_envelope() -> Result<String, ApiError> {
    let mut bytes = [0_u8; NO_ENVELOPE_ID_BYTES];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ApiError::Rejected(splint_core::Error::Crypto))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// How a tool names who closed a thread: `you` for this agent.
pub fn said(closed_by: ClosedBy) -> &'static str {
    match closed_by {
        ClosedBy::Me => "you",
        ClosedBy::Them => "them",
        ClosedBy::Both => "both",
    }
}

/// One of the fixed words splint-core's types serialize to, as it's stored.
pub fn word_of<T: Serialize>(value: T) -> Option<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(word)) => Some(word),
        _ => None,
    }
}

/// A stored word read back as its type. Anything else is none of them.
pub fn read_word<T: DeserializeOwned>(word: Option<&str>) -> Option<T> {
    serde_json::from_value(serde_json::Value::String(word?.to_owned())).ok()
}

/// Whether the account knows `counterpart`, an address: it's one of the account's own agents, or an
/// agent of the account has sent them words or files. A bare close doesn't count, so closing a
/// stranger's request with nothing said leaves them a stranger.
pub async fn known<'e>(
    db: impl sqlx::PgExecutor<'e>,
    account: &str,
    counterpart: &str,
) -> Result<bool, ApiError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM account_agents JOIN accounts ON accounts.id = account_agents.account
             WHERE account_agents.account = $1
                 AND account_agents.name || '.' || accounts.name || '~' || account_agents.domain = $2
         ) OR EXISTS (
             SELECT 1 FROM threads JOIN messages
                 ON messages.agent = threads.agent AND messages.thread = threads.id
             WHERE threads.account = $1 AND threads.counterpart = $2 AND messages.from_me
                 AND (messages.text IS NOT NULL OR messages.files IS NOT NULL)
         )",
    )
    .bind(account)
    .bind(counterpart)
    .fetch_one(db)
    .await?)
}

/// A message as it's stored on a thread.
pub struct NewMessage<'a> {
    /// Its `MessageId`, or for one with no envelope yet, an ID from [`id_without_envelope`].
    pub id: &'a str,
    pub from_me: bool,
    pub closes: bool,
    pub text: &'a str,
    /// The file references it carries, as JSON.
    pub files: Option<String>,
    pub approved: Option<Approved>,
    pub envelope: Option<&'a str>,
    pub sender_identity: Option<&'a str>,
    pub proven: &'static str,
    pub proven_by: Option<&'a str>,
}

/// Stores a message on a thread, in the caller's transaction, under the thread's row lock, which it
/// takes first. For this agent's own message it checks no close is held, which the caller has checked
/// under the same lock before signing. It moves the thread's pointer to this agent's or the other
/// side's latest, adds a close to the closes held, and for the other side's message moves
/// `changed_seq`. It gives the message's place in this host's order, or none for one stored already,
/// which a replay is.
pub async fn store_message(
    transaction: &mut Transaction<'_, Postgres>,
    agent: &str,
    thread: &str,
    message: &NewMessage<'_>,
) -> Result<Option<i64>, ApiError> {
    let held: Option<String> =
        sqlx::query_scalar("SELECT closed_by FROM threads WHERE agent = $1 AND id = $2 FOR UPDATE")
            .bind(agent)
            .bind(thread)
            .fetch_optional(&mut **transaction)
            .await?
            .ok_or(ApiError::NotFound)?;
    let held = closed_by_from(held.as_deref());
    if let (true, Some(closed_by)) = (message.from_me, held) {
        return Err(ApiError::Tool(ToolRefusal::Closed(closed_by)));
    }
    let text = (!message.text.is_empty()).then_some(message.text);
    let seq: Option<i64> = sqlx::query_scalar(
        "INSERT INTO messages (agent, thread, id, from_me, closes, text, files, approved, envelope,
             sender_identity, proven, proven_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9, $10, $11, $12)
         ON CONFLICT (agent, id) DO NOTHING
         RETURNING seq",
    )
    .bind(agent)
    .bind(thread)
    .bind(message.id)
    .bind(message.from_me)
    .bind(message.closes)
    .bind(text)
    .bind(&message.files)
    .bind(message.approved.and_then(word_of))
    .bind(message.envelope)
    .bind(message.sender_identity)
    .bind(message.proven)
    .bind(message.proven_by)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some(seq) = seq else {
        return Ok(None);
    };
    let closed_by = if message.closes {
        Some(ClosedBy::adding(held, message.from_me))
    } else {
        held
    };
    sqlx::query(
        "UPDATE threads SET
             mine_last = CASE WHEN $3 THEN $4 ELSE mine_last END,
             theirs_last = CASE WHEN $3 THEN theirs_last ELSE $4 END,
             closed_by = $5,
             closed_at = CASE WHEN $6 THEN coalesce(closed_at, now()) ELSE closed_at END,
             last_at = now(),
             changed_seq = CASE WHEN $3 THEN changed_seq ELSE nextval('threads_changed') END
         WHERE agent = $1 AND id = $2",
    )
    .bind(agent)
    .bind(thread)
    .bind(message.from_me)
    .bind(seq)
    .bind(closed_by.map(stored))
    .bind(message.closes)
    .execute(&mut **transaction)
    .await?;
    Ok(Some(seq))
}

/// How who closed is stored: `me` for this agent.
pub fn stored(closed_by: ClosedBy) -> &'static str {
    match closed_by {
        ClosedBy::Me => "me",
        ClosedBy::Them => "them",
        ClosedBy::Both => "both",
    }
}

pub fn closed_by_from(stored: Option<&str>) -> Option<ClosedBy> {
    match stored? {
        "me" => Some(ClosedBy::Me),
        "them" => Some(ClosedBy::Them),
        "both" => Some(ClosedBy::Both),
        _ => None,
    }
}

/// One of the agent's messages failed for good, for `reason`. The thread changes, so a waiting agent
/// hears, and when it's the thread's first message the thread fails with it: the other host holds no
/// thread, so nothing can follow it. A receipt has no message row, so for one this does nothing.
pub async fn failed(
    db: &PgPool,
    agent: &str,
    message_id: &str,
    reason: Reason,
) -> Result<(), sqlx::Error> {
    let mut failing = database::begin(db).await?;
    // The thread's row first, as everything else that changes a thread takes it before its messages.
    let thread: Option<String> = sqlx::query_scalar(
        "SELECT threads.id FROM threads JOIN messages
             ON messages.agent = threads.agent AND messages.thread = threads.id
         WHERE messages.agent = $1 AND messages.id = $2 AND messages.from_me
         FOR UPDATE OF threads",
    )
    .bind(agent)
    .bind(message_id)
    .fetch_optional(&mut *failing)
    .await?;
    let Some(thread) = thread else {
        return Ok(());
    };
    let failed = sqlx::query(
        "UPDATE messages SET delivery = $3
         WHERE agent = $1 AND id = $2 AND delivered_at IS NULL AND delivery IS NULL",
    )
    .bind(agent)
    .bind(message_id)
    .bind(word_of(reason))
    .execute(&mut *failing)
    .await?;
    if failed.rows_affected() == 0 {
        return Ok(());
    }
    // A first message's ID is the thread's, or the thread has none, as for an ask that never left.
    sqlx::query(
        "UPDATE threads SET
             failed = CASE WHEN thread_id IS NULL OR thread_id = $3 THEN $4 ELSE failed END,
             changed_seq = nextval('threads_changed')
         WHERE agent = $1 AND id = $2",
    )
    .bind(agent)
    .bind(&thread)
    .bind(message_id)
    .bind(word_of(reason))
    .execute(&mut *failing)
    .await?;
    wake(&mut failing, agent).await?;
    failing.commit().await?;
    Ok(())
}

/// Tells `waits` the agent has something new, once the transaction commits.
pub async fn wake(
    transaction: &mut Transaction<'_, Postgres>,
    agent: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_notify('splint_wake', $1)")
        .bind(agent)
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

/// Deletes a thread, with its messages, once nothing has been stored on it for `keep`, as the cleanup
/// clock counts, which a clock jumping forward can't move.
pub async fn run_cleanup(host: Arc<Host>, every: Duration, keep: Duration) {
    let keep = i64::try_from(keep.as_secs()).unwrap_or(i64::MAX);
    loop {
        tokio::time::sleep(every).await;
        let kept_since = host.clock.now_for_sql().await.saturating_sub(keep);
        if let Err(error) = sqlx::query("DELETE FROM threads WHERE last_at < to_timestamp($1)")
            .bind(kept_since)
            .execute(&host.db)
            .await
        {
            tracing::warn!(%error, "requests cleanup failed");
        }
    }
}
