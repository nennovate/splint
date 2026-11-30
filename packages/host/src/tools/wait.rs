//! `wait`: answers as soon as one of the agent's threads changes, or after `seconds`, 25 at most. A
//! change is a message from someone else, a receipt marking one of the agent's copies read, or one of
//! its copies failing for good, each of which moves the thread's `changed_seq`, and nothing on a
//! thread the agent muted is one. `since` is the cursor
//! from the last answer: with none, it answers at once with where the agent's threads stand. Each sign-in holds
//! two waits at most, within the host's total, and one past that is refused with `retry_after`.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::time::Instant;

use super::{Answer, Caller, Kind, Tool, ToolResult};
use crate::api_error::{ApiError, ToolRefusal};
use crate::threads::view;
use crate::{Host, accounts};

pub const TOOL: Tool = Tool {
    name: "wait",
    description: "Holds until one of this agent's threads changes after since, the cursor from the \
     last answer, or for seconds, 25 at most. With no since it answers at once with the cursor for \
     now. It answers with the threads that changed, as list shows them, and a new cursor, so going \
     from cursor to cursor misses nothing. busy with retry_after means this sign-in already holds \
     two waits.",
    schema,
    kind: Kind::Reads,
    handler,
};

fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "seconds": {"type": "integer", "minimum": 0, "maximum": 25},
            "since": {"type": "integer", "description": "The cursor from the last answer."},
        },
        "additionalProperties": false,
    })
}

/// Under every deadline between the host and a caller, so a wait always ends with an answer. Nenye
/// approved 25 seconds on 2026-11-28.
const MOST_SECS: u64 = 25;
/// Long enough for a wait held now to end or another sign-in's to come back, short enough to stay
/// quick.
const RETRY_AFTER_SECS: u64 = 5;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    seconds: Option<u64>,
    since: Option<i64>,
}

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(wait(host, caller, arguments))
}

async fn wait(host: &Host, caller: &Caller, arguments: Value) -> Result<ToolResult, ApiError> {
    let Arguments { seconds, since } = super::arguments(arguments)?;
    let holding = Duration::from_secs(seconds.unwrap_or(MOST_SECS).min(MOST_SECS));
    let signed_in = &caller.signed_in;
    // Its place is taken before it looks, so whatever changes after the look wakes it.
    let held = host
        .waits
        .hold(&signed_in.agent, &signed_in.sign_in, &caller.source)
        .map_err(|_| {
            ApiError::Tool(ToolRefusal::Busy {
                retry_after: RETRY_AFTER_SECS,
            })
        })?;
    let ends = Instant::now() + holding;
    let (changed, cursor) = match since {
        None => (Vec::new(), view::cursor_now(host, &signed_in.agent).await?),
        Some(since) => {
            let (mut changed, mut cursor) =
                view::changed_since(host, &signed_in.agent, since).await?;
            if changed.is_empty() {
                caller.only_waits();
            }
            while changed.is_empty() {
                let left = ends.saturating_duration_since(Instant::now());
                if tokio::time::timeout(left, held.woken()).await.is_err() {
                    break;
                }
                (changed, cursor) = view::changed_since(host, &signed_in.agent, since).await?;
            }
            (changed, cursor)
        }
    };
    drop(held);
    // A sign-in removed while this was held sees nothing more.
    accounts::still_signed_in(host, &signed_in.sign_in).await?;
    let untrusted = changed.iter().any(view::Listed::has_untrusted);
    let waited = Waited {
        threads: changed,
        cursor,
        reminder: untrusted.then_some(view::REMINDER),
    };
    Ok(ToolResult {
        json: serde_json::to_value(waited).map_err(|_| ApiError::Unavailable)?,
        file: None,
    })
}

#[derive(Serialize)]
struct Waited {
    threads: Vec<view::Listed>,
    cursor: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    reminder: Option<&'static str>,
}
