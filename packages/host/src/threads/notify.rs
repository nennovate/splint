//! Nudges the webhook an agent set when something changes for it: a POST of `{address, new, at}` with
//! nothing of what changed, so the webhook needs no secret and one that leaks shows nobody's words. It
//! goes on every change that wakes `wait`, as `waits` hears of them on its one connection to Postgres's
//! notices. One nudge is in flight for each agent, and changes meanwhile make one more after it. A
//! nudge has 5 seconds to be answered, and three more tries. When those run out nothing is lost, as
//! `list` and `wait` still find the change.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::json;
use splint_core::SplintId;
use tokio::sync::broadcast::error::RecvError;

use super::TIME_FORMAT;
use crate::Host;
use crate::api_error::ApiError;

/// The longest webhook an agent can set.
const MAX_WEBHOOK_CHARS: usize = 2_000;
const ANSWER_WITHIN: Duration = Duration::from_secs(5);
/// The first try and three more.
const TRIES: u32 = 4;
/// Before the second try, doubling before each after it.
const FIRST_PAUSE: Duration = Duration::from_secs(1);

const NOT_A_WEBHOOK: &str = "webhook is an https address at a public name or address, on port \
     443, or null for none";

/// Each agent with a nudge in flight, and whether something changed for it since that one started.
type InFlight = Arc<Mutex<HashMap<SplintId, bool>>>;

/// Refuses a webhook this host may not call.
pub fn check(host: &Host, webhook: &str) -> Result<(), ApiError> {
    if webhook.chars().count() > MAX_WEBHOOK_CHARS || host.webhook(webhook).is_err() {
        return Err(ApiError::BadRequest(NOT_A_WEBHOOK));
    }
    Ok(())
}

/// Nudges each agent's webhook as its changes are heard, for as long as the host runs.
pub async fn run(host: Arc<Host>) {
    let mut heard = host.waits.changes();
    let in_flight = InFlight::default();
    loop {
        let agent = match heard.recv().await {
            Ok(agent) => agent,
            // A nudge says only that something is new, so the next one says the same.
            Err(RecvError::Lagged(_)) => continue,
            Err(RecvError::Closed) => return,
        };
        let starts = {
            let mut flying = in_flight.lock().unwrap_or_else(PoisonError::into_inner);
            match flying.get_mut(&agent) {
                Some(again) => {
                    *again = true;
                    false
                }
                None => {
                    flying.insert(agent.clone(), false);
                    true
                }
            }
        };
        if starts {
            tokio::spawn(nudge_while_changing(host.clone(), agent, in_flight.clone()));
        }
    }
}

/// One nudge, and one more after it for as long as something changed while the last was in flight.
async fn nudge_while_changing(host: Arc<Host>, agent: SplintId, in_flight: InFlight) {
    loop {
        nudge(&host, &agent).await;
        let again = {
            let mut flying = in_flight.lock().unwrap_or_else(PoisonError::into_inner);
            match flying.get_mut(&agent) {
                Some(again) if *again => {
                    *again = false;
                    true
                }
                _ => {
                    flying.remove(&agent);
                    false
                }
            }
        };
        if !again {
            return;
        }
    }
}

/// Posts the agent's webhook its nudge, if it set one, until it's taken or the tries run out.
async fn nudge(host: &Host, agent: &SplintId) {
    let found: Result<Option<(String, String, String)>, sqlx::Error> = sqlx::query_as(
        "SELECT account_agents.webhook_url,
             account_agents.name || '.' || accounts.name || '~' || account_agents.domain,
             to_char(now() AT TIME ZONE 'UTC', $2)
         FROM account_agents JOIN accounts ON accounts.id = account_agents.account
         WHERE account_agents.id = $1 AND account_agents.webhook_url IS NOT NULL",
    )
    .bind(agent.as_str())
    .bind(TIME_FORMAT)
    .fetch_optional(&host.db)
    .await;
    let (webhook, address, at) = match found {
        Ok(Some(found)) => found,
        Ok(None) => return,
        Err(error) => {
            tracing::warn!(%error, "couldn't look up an agent's webhook");
            return;
        }
    };
    let nudge = json!({ "address": address, "new": true, "at": at });
    let mut pause = FIRST_PAUSE;
    for tried in 1..=TRIES {
        let Ok(call) = host.webhook(&webhook) else {
            return;
        };
        let taken = call
            .post()
            .timeout(ANSWER_WITHIN)
            .json(&nudge)
            .send()
            .await
            .is_ok_and(|answer| answer.status().is_success());
        if taken {
            return;
        }
        if tried < TRIES {
            tokio::time::sleep(pause).await;
            pause = pause.saturating_mul(2);
        }
    }
    tracing::info!("an agent's webhook didn't take its nudge, after every try");
}
