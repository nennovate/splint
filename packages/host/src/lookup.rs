//! Finds the agent at an address, for a message from one of this host's agents, and answers another
//! host asking the same of an agent here.
//!
//! An agent is looked up by its whole address, `agent.person~host`, and the answer names its ID and that
//! ID's identity, which has to hash to it. A host that holds no agent at an address says so with the
//! fixed word `no_such_address`, so a message to it is refused at once, while any other answer, or
//! none, leaves that recipient's copy to be looked up again. Another host is called only where this host may call it (see
//! `destinations`), so a caller can't aim this at its network, and a host the operator blocked, or
//! didn't name on a private host, isn't called at all.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use splint_core::{DeliveryFailure, Identity, SplintId, canonical_address, parse_address};

use crate::api_error::{ApiError, REFUSAL_HEADER, ToolRefusal};
use crate::{Host, accounts, database, limits, threads};

/// Where an agent at another host is looked up by its address.
const AGENTS_PATH: &str = "/.well-known/splint/agents";

/// Far more than an ID's identity and an address need.
const MAX_ANSWER_BYTES: usize = 256 * 1024;

pub fn routes() -> Router<Arc<Host>> {
    Router::new().route(&format!("{AGENTS_PATH}/{{address}}"), get(agent))
}

/// An agent here by its whole address, as another host asks for it.
async fn agent(
    State(host): State<Arc<Host>>,
    Path(address): Path<String>,
) -> Result<Json<AccountAgent>, ApiError> {
    account_agent_here(&host, &address).await
}

/// A peer's whole answer, or none past the limit, as the peer decides how much it sends.
async fn read_answer(mut response: reqwest::Response) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if body.len() + chunk.len() > MAX_ANSWER_BYTES {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    Some(body)
}

/// An agent here, as the well-known lookup gives it.
#[derive(Serialize, Deserialize)]
pub struct AccountAgent {
    agent_id: SplintId,
    identity: String,
    address: String,
}

/// What looking an account's agent up by its address came to.
pub enum Looked {
    /// The agent's ID, with an identity that hashes to it, under the address asked for.
    Found(Box<Identity>),
    /// The host the address names says no agent there has it.
    NoSuchAddress,
    /// No answer in time, or one that says neither, as a proxy or a host restarting can give. It's
    /// asked again later.
    NoAnswer,
}

/// The agent at `address`, which is in its one spelling: here, from this host's own accounts, or at
/// the host the address names, which has `within` to answer.
pub async fn find(host: &Host, address: &str, within: Duration) -> Looked {
    let Ok((_, domain)) = parse_address(address) else {
        return Looked::NoSuchAddress;
    };
    if domain == host.domain {
        return match account_agent_here(host, address).await {
            Ok(Json(found)) => Identity::from_encoded(&found.identity)
                .map_or(Looked::NoAnswer, |found| Looked::Found(Box::new(found))),
            Err(ApiError::NoSuchAddress) => Looked::NoSuchAddress,
            Err(_) => Looked::NoAnswer,
        };
    }
    let Ok(call) = host.call(domain, &format!("{AGENTS_PATH}/{address}")) else {
        return Looked::NoAnswer;
    };
    let Ok(response) = call.get().timeout(within).send().await else {
        return Looked::NoAnswer;
    };
    let said_no_such_address = response
        .headers()
        .get(REFUSAL_HEADER)
        .and_then(|word| word.to_str().ok())
        .and_then(DeliveryFailure::from_word)
        == Some(DeliveryFailure::NoSuchAddress);
    if response.status() == StatusCode::NOT_FOUND && said_no_such_address {
        return Looked::NoSuchAddress;
    }
    if !response.status().is_success() {
        return Looked::NoAnswer;
    }
    let found = read_answer(response)
        .await
        .and_then(|body| serde_json::from_slice::<AccountAgent>(&body).ok());
    match found {
        Some(found) if found.address == address => Identity::from_encoded(&found.identity)
            .ok()
            .filter(|identity| identity.id() == &found.agent_id)
            .map_or(Looked::NoAnswer, |found| Looked::Found(Box::new(found))),
        _ => Looked::NoAnswer,
    }
}

/// Counts the addresses on other hosts an agent is about to look up, each once in an hour, and refuses
/// all of them past its limit, naming it, before any is looked up. Every one costs a call to a host
/// anyone can name, so this keeps one agent from aiming this host at many.
pub async fn count_lookups(
    host: &Host,
    agent: &SplintId,
    addresses: &[String],
) -> Result<(), ApiError> {
    let elsewhere: Vec<&str> = addresses
        .iter()
        .filter(|address| parse_address(address).is_ok_and(|(_, domain)| domain != host.domain))
        .map(String::as_str)
        .collect();
    if elsewhere.is_empty() {
        return Ok(());
    }
    let limit = host.limits.now().lookups_per_agent_per_hour;
    let mut counting = database::begin(&host.db).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("splint lookups {agent}"))
        .execute(&mut *counting)
        .await?;
    sqlx::query("DELETE FROM agent_lookups WHERE agent = $1 AND at <= now() - interval '1 hour'")
        .bind(agent.as_str())
        .execute(&mut *counting)
        .await?;
    let (looked, new, lifts_at): (i64, i64, String) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM agent_lookups WHERE agent = $1),
             (SELECT count(*) FROM unnest($2::text[]) AS r (address)
              WHERE NOT EXISTS (
                  SELECT 1 FROM agent_lookups WHERE agent = $1 AND address = r.address)),
             (SELECT to_char((coalesce(min(at), now()) + interval '1 hour') AT TIME ZONE 'UTC', $3)
              FROM agent_lookups WHERE agent = $1)",
    )
    .bind(agent.as_str())
    .bind(&elsewhere)
    .bind(threads::TIME_FORMAT)
    .fetch_one(&mut *counting)
    .await?;
    if looked.saturating_add(new) > i64::from(limit) {
        return Err(ApiError::Tool(ToolRefusal::AtLimit {
            limit: limits::agents_word(limits::LOOKUPS_PER_AGENT_PER_HOUR),
            value: limit.into(),
            lifts_at,
        }));
    }
    sqlx::query(
        "INSERT INTO agent_lookups (agent, address) SELECT $1, unnest($2::text[])
         ON CONFLICT DO NOTHING",
    )
    .bind(agent.as_str())
    .bind(&elsewhere)
    .execute(&mut *counting)
    .await?;
    counting.commit().await?;
    Ok(())
}

/// Each address looked up at once, as [`find`] looks one up, so a message to several hosts waits as
/// long as the slowest of them and no longer. The answers are in the order the addresses were given.
pub async fn find_all(host: &Host, addresses: &[String], within: Duration) -> Vec<Looked> {
    let mut looking: Vec<Pin<Box<dyn Future<Output = Looked> + Send + '_>>> = addresses
        .iter()
        .map(
            |address| -> Pin<Box<dyn Future<Output = Looked> + Send + '_>> {
                Box::pin(find(host, address, within))
            },
        )
        .collect();
    let mut found: Vec<Option<Looked>> = addresses.iter().map(|_| None).collect();
    std::future::poll_fn(|context| {
        let mut all = true;
        for (lookup, answer) in looking.iter_mut().zip(found.iter_mut()) {
            if answer.is_none() {
                match lookup.as_mut().poll(context) {
                    Poll::Ready(looked) => *answer = Some(looked),
                    Poll::Pending => all = false,
                }
            }
        }
        if all { Poll::Ready(()) } else { Poll::Pending }
    })
    .await;
    found.into_iter().flatten().collect()
}

/// The well-known lookup's answer for an agent here, by its whole address in its one
/// spelling. Anything else, an agent elsewhere included, is no agent here. A database this host can't
/// reach says nothing about who is here, so that's its own answer, which leaves a copy to be looked up
/// again rather than ended.
pub async fn account_agent_here(
    host: &Host,
    address: &str,
) -> Result<Json<AccountAgent>, ApiError> {
    if canonical_address(address).ok().as_deref() != Some(address) {
        return Err(ApiError::NoSuchAddress);
    }
    let agent = accounts::agent_at(host, address)
        .await
        .map_err(|error| match error {
            // An address that names no agent of an account here, or one nobody holds.
            ApiError::NotFound | ApiError::BadRequest(_) => ApiError::NoSuchAddress,
            other => other,
        })?;
    let here = accounts::agent_here(&host.db, &agent)
        .await?
        .ok_or(ApiError::NoSuchAddress)?;
    Ok(Json(AccountAgent {
        agent_id: agent,
        identity: here.identity.encoded(),
        address: address.to_owned(),
    }))
}
