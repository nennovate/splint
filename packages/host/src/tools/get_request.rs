//! `get_request`: one request with its messages, in the order this host stored them. `after` skips that
//! many messages, and `from_char` reads the first one's words from that character, for words past what
//! one answer gives. Reading marks the request read up to the last message given whole, and at the
//! answerer's host picks up the asker's messages given whole, which its host tells the asker's host.

use serde::Deserialize;
use serde_json::Value;

use super::{Answer, Caller, Tool, ToolResult};
use crate::Host;
use crate::api_error::ApiError;
use crate::threads::state;

pub const TOOL: Tool = Tool {
    name: "get_request",
    handler,
};

const NOT_A_COUNT: &str = "after and from_char are counts, from 0";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    request: String,
    #[serde(default)]
    after: i64,
    #[serde(default)]
    from_char: i64,
}

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(get_request(host, caller, arguments))
}

async fn get_request(
    host: &Host,
    caller: &Caller,
    arguments: Value,
) -> Result<ToolResult, ApiError> {
    let Arguments {
        request,
        after,
        from_char,
    } = super::arguments(arguments)?;
    // The read starts `substr` at the character after `from_char`, which has to fit an i32, and no
    // message has that many characters.
    if after < 0 || from_char < 0 || i32::try_from(from_char.saturating_add(1)).is_err() {
        return Err(ApiError::BadRequest(NOT_A_COUNT));
    }
    let read = state::read(host, &caller.signed_in.agent, &request, after, from_char).await?;
    Ok(ToolResult {
        json: serde_json::to_value(read).map_err(|_| ApiError::Unavailable)?,
    })
}
