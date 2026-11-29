//! `reply`: words on a request, from either side. A closed request refuses it with `closed`, one whose
//! first message failed for good with `failed`, and one whose ask hasn't left yet with `ask_not_left`.

use serde::Deserialize;
use serde_json::Value;
use splint_core::thread::Approved;

use super::{Answer, Caller, Tool, ToolResult};
use crate::Host;
use crate::api_error::ApiError;
use crate::threads::{send, state};

pub const TOOL: Tool = Tool {
    name: "reply",
    handler,
};

const NO_WORDS: &str = "text is the reply, and can't be empty";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    request: String,
    text: String,
    approved: Option<Approved>,
}

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(reply(host, caller, arguments))
}

async fn reply(host: &Host, caller: &Caller, arguments: Value) -> Result<ToolResult, ApiError> {
    let Arguments {
        request,
        text,
        approved,
    } = super::arguments(arguments)?;
    if text.is_empty() {
        return Err(ApiError::BadRequest(NO_WORDS));
    }
    send::send(host, &caller.signed_in, &request, &text, approved, false).await?;
    let standing = state::standing(host, &caller.signed_in.agent, &request).await?;
    Ok(ToolResult {
        json: serde_json::to_value(standing).map_err(|_| ApiError::Unavailable)?,
    })
}
