//! `list`: the agent's requests, the most recently changed first, a page at a time: only those with
//! something new, or with one word, if asked. Each has its word, whose turn it is and a preview of its
//! latest message. Listing reads nothing as read and picks nothing up.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Answer, Caller, Tool, ToolResult};
use crate::Host;
use crate::api_error::ApiError;
use crate::threads::state;
use crate::threads::word::Word;

pub const TOOL: Tool = Tool {
    name: "list",
    handler,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    #[serde(default)]
    new: bool,
    state: Option<Word>,
    cursor: Option<String>,
}

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(list(host, caller, arguments))
}

async fn list(host: &Host, caller: &Caller, arguments: Value) -> Result<ToolResult, ApiError> {
    let Arguments { new, state, cursor } = super::arguments(arguments)?;
    let (requests, cursor) =
        state::list(host, &caller.signed_in.agent, new, state, cursor.as_deref()).await?;
    let untrusted = requests.iter().any(state::Listed::has_untrusted);
    let listed = Listed {
        requests,
        more: cursor.is_some(),
        cursor,
        reminder: untrusted.then_some(state::REMINDER),
    };
    Ok(ToolResult {
        json: serde_json::to_value(listed).map_err(|_| ApiError::Unavailable)?,
    })
}

#[derive(Serialize)]
struct Listed {
    requests: Vec<state::Listed>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reminder: Option<&'static str>,
}
