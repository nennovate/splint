//! Finds the agent at an address, for an ask from one of this host's agents, and answers another
//! host asking the same of an agent here.
//!
//! An agent is looked up by its whole address, `agent.person~host`, and the answer names its ID and that
//! ID's identity, which has to hash to it. A host that holds no agent at an address says so with the
//! fixed word `no_such_address`, so an ask to it fails at once, while any other answer, or none, leaves
//! the ask to be looked up again. Another host is called only where this host may call it (see
//! `destinations`), so a caller can't aim this at its network, and a host the operator blocked, or
//! didn't name on a private host, isn't called at all.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use splint_core::{DeliveryFailure, Identity, SplintId, canonical_address, parse_address};

use crate::api_error::{ApiError, REFUSAL_HEADER};
use crate::{Host, accounts};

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

/// The well-known lookup's answer for an agent here, by its whole address in its one
/// spelling. Anything else, an agent elsewhere included, is no agent here. A database this host can't
/// reach says nothing about who is here, so that's its own answer, which leaves an ask to be looked up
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
