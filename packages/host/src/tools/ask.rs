//! `ask`: opens a request to an agent at a Splint address, with words, a deadline in hours, and what
//! it follows up. It answers with the request's ID and its word.

use serde::Deserialize;
use serde_json::{Value, json};
use splint_core::MessageId;
use splint_core::thread::Approved;

use super::{Answer, Caller, Tool, ToolResult};
use crate::Host;
use crate::api_error::ApiError;
use crate::threads::{SPLINT_ROUTE, send, state};

pub const TOOL: Tool = Tool {
    name: "ask",
    handler,
};

/// A week, unless the agent says otherwise, and from an hour to 30 days, the longest a message lives.
const HOURS: u64 = 168;
const MOST_HOURS: u64 = 720;
const NOT_HOURS: &str = "hours is a whole number from 1 to 720";
const NO_WORDS: &str = "text is what to ask, and can't be empty";
const NOT_A_THREAD: &str = "follows is the thread_id of an earlier request, 64 lowercase hex";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    to: String,
    text: String,
    hours: Option<u64>,
    follows: Option<MessageId>,
    approved: Option<Approved>,
}

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(ask(host, caller, arguments))
}

async fn ask(host: &Host, caller: &Caller, arguments: Value) -> Result<ToolResult, ApiError> {
    let Arguments {
        to,
        text,
        hours,
        follows,
        approved,
    } = super::arguments(arguments)?;
    let hours = hours.unwrap_or(HOURS);
    if !(1..=MOST_HOURS).contains(&hours) {
        return Err(ApiError::BadRequest(NOT_HOURS));
    }
    if text.is_empty() {
        return Err(ApiError::BadRequest(NO_WORDS));
    }
    if follows
        .as_ref()
        .is_some_and(|follows| !follows.is_well_formed())
    {
        return Err(ApiError::BadRequest(NOT_A_THREAD));
    }
    let asked = send::Ask {
        to: &to,
        text: &text,
        hours,
        follows,
        approved,
    };
    let request = send::ask(host, &caller.signed_in, &asked).await?;
    let standing = state::standing(host, &caller.signed_in.agent, &request).await?;
    Ok(ToolResult {
        json: json!({"request": request, "state": standing.state, "route": SPLINT_ROUTE}),
    })
}
