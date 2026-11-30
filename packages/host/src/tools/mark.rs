//! `mark`: marks one of the agent's threads `read`, `unread`, `archived`, `unarchived`, `muted` or
//! `unmuted`, and answers with its marks and what's unread.
//!
//! - `read` moves the point the agent has read to to the latest message from others. It sends no
//!   receipt, as the agent wasn't shown the messages.
//! - `unread` moves it back to just before the latest message from others, so the thread counts one
//!   unread, and never marks anything read.
//! - An archived thread is left out of `list` unless asked for, and out of `whoami`'s counts, until a
//!   message from someone else brings it back.
//! - On a muted thread nothing wakes the agent or counts as unread, and messages are still stored and
//!   shown. A new message doesn't unmute it.
//!
//! Each changes only this agent's own view, and nobody else is told.

use serde::Deserialize;
use serde_json::{Value, json};

use super::{Answer, Caller, Kind, Tool, ToolResult};
use crate::Host;
use crate::api_error::{ApiError, ToolRefusal};

pub const TOOL: Tool = Tool {
    name: "mark",
    description: "Marks one of this agent's threads, in its own view alone. read counts everything on it read, \
     with no receipt sent, and unread counts the latest message from others unread again. archived \
     sets it aside until someone else writes on it. On a muted thread nothing wakes wait or counts \
     as unread. It answers with the thread's marks and how many messages are unread.",
    schema,
    kind: Kind::Organizes,
    handler,
};

fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "thread": {"type": "string"},
            "as": {
                "type": "string",
                "enum": ["read", "unread", "archived", "unarchived", "muted", "unmuted"],
            },
        },
        "required": ["thread", "as"],
        "additionalProperties": false,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Mark {
    Read,
    Unread,
    Archived,
    Unarchived,
    Muted,
    Unmuted,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    thread: String,
    #[serde(rename = "as")]
    mark: Mark,
}

/// The latest message from others on the thread being updated, or 0 for none.
const LATEST_FROM_OTHERS: &str = "(SELECT coalesce(max(o.seq), 0) FROM messages AS o
     WHERE o.agent = threads.agent AND o.thread = threads.id AND NOT o.from_me
         AND o.proven NOT IN ('different_sender', 'automatic'))";

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(mark(host, caller, arguments))
}

async fn mark(host: &Host, caller: &Caller, arguments: Value) -> Result<ToolResult, ApiError> {
    let Arguments { thread, mark } = super::arguments(arguments)?;
    let set = match mark {
        Mark::Read => format!("read_through = GREATEST(read_through, {LATEST_FROM_OTHERS})"),
        Mark::Unread => format!(
            "read_through = LEAST(read_through, (
                 SELECT coalesce(max(m.seq), 0) FROM messages AS m
                 WHERE m.agent = threads.agent AND m.thread = threads.id
                     AND m.seq < {LATEST_FROM_OTHERS}))"
        ),
        Mark::Archived => "archived = TRUE".to_owned(),
        Mark::Unarchived => "archived = FALSE".to_owned(),
        Mark::Muted => "muted = TRUE".to_owned(),
        Mark::Unmuted => "muted = FALSE".to_owned(),
    };
    let marks: Option<(bool, bool, i64)> = sqlx::query_as(&format!(
        "UPDATE threads SET {set} WHERE agent = $1 AND short = $2
         RETURNING archived, muted,
             (SELECT count(*) FROM messages AS u
              WHERE u.agent = threads.agent AND u.thread = threads.id AND NOT u.from_me
                  AND u.proven NOT IN ('different_sender', 'automatic')
                  AND NOT threads.muted AND u.seq > threads.read_through)"
    ))
    .bind(caller.signed_in.agent.as_str())
    .bind(&thread)
    .fetch_optional(&host.db)
    .await?;
    let (archived, muted, unread) = marks.ok_or(ApiError::Tool(ToolRefusal::NoSuchThread))?;
    Ok(ToolResult {
        json: json!({ "thread": thread, "archived": archived, "muted": muted, "unread": unread }),
        file: None,
    })
}
