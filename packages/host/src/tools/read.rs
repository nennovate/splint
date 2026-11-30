//! `read`: one thread with its facts and its messages, in the order this host stored them. `after` skips
//! that many messages, and `from_char` reads the first one's words from that character, for words past
//! what one answer gives. Reading marks the thread read up to the last message given whole, and sends
//! each author of the messages from others given whole a receipt naming its copies.

use serde::Deserialize;
use serde_json::{Value, json};

use super::{Answer, Caller, Kind, Tool, ToolResult};
use crate::Host;
use crate::api_error::ApiError;
use crate::threads::view;

pub const TOOL: Tool = Tool {
    name: "read",
    description: "Shows one thread and its messages, in the order this host stored them. after \
     skips that many messages, and from_char reads one message's words on from that character, for \
     a thread longer than one answer. Reading marks the thread read up to the last message it \
     gives whole, and tells each author their message was read.",
    schema,
    kind: Kind::Reads,
    handler,
};

fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "thread": {"type": "string", "description": "The thread's ID, from list or send."},
            "after": {"type": "integer", "minimum": 0},
            "from_char": {"type": "integer", "minimum": 0},
        },
        "required": ["thread"],
        "additionalProperties": false,
    })
}

const NOT_A_COUNT: &str = "after and from_char are counts, from 0";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    thread: String,
    #[serde(default)]
    after: i64,
    #[serde(default)]
    from_char: i64,
}

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(read(host, caller, arguments))
}

async fn read(host: &Host, caller: &Caller, arguments: Value) -> Result<ToolResult, ApiError> {
    let Arguments {
        thread,
        after,
        from_char,
    } = super::arguments(arguments)?;
    // The read starts `substr` at the character after `from_char`, which has to fit an i32, and no
    // message has that many characters.
    if after < 0 || from_char < 0 || i32::try_from(from_char.saturating_add(1)).is_err() {
        return Err(ApiError::BadRequest(NOT_A_COUNT));
    }
    let read = view::read(host, &caller.signed_in.agent, &thread, after, from_char).await?;
    Ok(ToolResult {
        json: serde_json::to_value(read).map_err(|_| ApiError::Unavailable)?,
        file: None,
    })
}
