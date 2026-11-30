//! `note`: keeps one note on one of the agent's threads, up to 10,000 characters, in place of any it
//! had, and answers with it. Empty words or `null` take it off. `list` searches notes with `words`,
//! and nobody else sees one.

use serde::Deserialize;
use serde_json::{Value, json};

use super::{Answer, Caller, Kind, Tool, ToolResult};
use crate::Host;
use crate::api_error::{ApiError, ToolRefusal};
use crate::threads::MOST_NOTE_CHARS;

pub const TOOL: Tool = Tool {
    name: "note",
    description: "Keeps one note of this agent's own on one of its threads, in place of any it had, and \
     answers with it. Empty words take it off. list finds a thread by the words in its note, and \
     nobody else sees it.",
    schema,
    kind: Kind::Organizes,
    handler,
};

fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "thread": {"type": "string"},
            "text": {"type": ["string", "null"], "maxLength": MOST_NOTE_CHARS},
        },
        "required": ["thread"],
        "additionalProperties": false,
    })
}

const TOO_LONG: &str = "a note is up to 10,000 characters";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    thread: String,
    text: Option<String>,
}

/// A note as a thread keeps it: nothing for none.
pub fn note_of(text: Option<String>) -> Result<Option<String>, ApiError> {
    match text {
        Some(text) if text.chars().count() > MOST_NOTE_CHARS => Err(ApiError::BadRequest(TOO_LONG)),
        Some(text) if text.is_empty() => Ok(None),
        text => Ok(text),
    }
}

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(note(host, caller, arguments))
}

async fn note(host: &Host, caller: &Caller, arguments: Value) -> Result<ToolResult, ApiError> {
    let Arguments { thread, text } = super::arguments(arguments)?;
    let text = note_of(text)?;
    let note: Option<Option<String>> = sqlx::query_scalar(
        "UPDATE threads SET note = $3 WHERE agent = $1 AND short = $2 RETURNING note",
    )
    .bind(caller.signed_in.agent.as_str())
    .bind(&thread)
    .bind(text)
    .fetch_optional(&host.db)
    .await?;
    let note = note.ok_or(ApiError::Tool(ToolRefusal::NoSuchThread))?;
    Ok(ToolResult {
        json: json!({ "thread": thread, "note": note }),
        file: None,
    })
}
