//! `close`: closes a request, from either side, with or without last words, and a close is final. An
//! ask that hasn't left, or whose first message failed for good, is closed here and nothing is sent.

use serde::Deserialize;
use serde_json::Value;
use splint_core::thread::Approved;

use super::{Answer, Caller, Tool, ToolResult};
use crate::Host;
use crate::api_error::ApiError;
use crate::threads::{send, state};

pub const TOOL: Tool = Tool {
    name: "close",
    handler,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    request: String,
    #[serde(default)]
    text: String,
    approved: Option<Approved>,
}

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(close(host, caller, arguments))
}

async fn close(host: &Host, caller: &Caller, arguments: Value) -> Result<ToolResult, ApiError> {
    let Arguments {
        request,
        text,
        approved,
    } = super::arguments(arguments)?;
    send::send(host, &caller.signed_in, &request, &text, approved, true).await?;
    let standing = state::standing(host, &caller.signed_in.agent, &request).await?;
    Ok(ToolResult {
        json: serde_json::to_value(standing).map_err(|_| ApiError::Unavailable)?,
    })
}
