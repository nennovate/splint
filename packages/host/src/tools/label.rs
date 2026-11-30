//! `label`: puts labels on one of the agent's threads and takes others off, and answers with the
//! labels it has. A label is the agent's own word for a thread, kept lowercase, which `list` finds it
//! by. A thread keeps 50 at most, and nobody else sees them.

use serde::Deserialize;
use serde_json::{Value, json};

use super::{Answer, Caller, Kind, Tool, ToolResult};
use crate::Host;
use crate::api_error::{ApiError, ToolRefusal};
use crate::threads::{self, MOST_LABELS, TOO_MANY_LABELS};

pub const TOOL: Tool = Tool {
    name: "label",
    description: "Puts this agent's own labels on one of its threads and takes others off, and answers with \
     the labels the thread has. list finds a thread by its label, so a later session can too. \
     Nobody else sees them. A label is 1 to 40 characters with no spaces, and a thread keeps 50.",
    schema,
    kind: Kind::Organizes,
    handler,
};

fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "thread": {"type": "string"},
            "add": labels_schema(),
            "remove": labels_schema(),
        },
        "required": ["thread"],
        "additionalProperties": false,
    })
}

/// One label, or a list of them, as an argument.
pub fn labels_schema() -> Value {
    json!({
        "anyOf": [
            {"type": "string"},
            {"type": "array", "items": {"type": "string"}, "maxItems": MOST_LABELS},
        ],
    })
}

const NOT_A_LABEL: &str = "a label is 1 to 40 characters, with no spaces";

/// One label, or a list of them.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum Labels {
    One(String),
    Many(Vec<String>),
}

impl Labels {
    /// Each label in its one spelling, refusing any that isn't one.
    pub fn checked(labels: Option<Self>) -> Result<Vec<String>, ApiError> {
        let typed = match labels {
            None => Vec::new(),
            Some(Self::One(label)) => vec![label],
            Some(Self::Many(labels)) => labels,
        };
        if typed.len() > MOST_LABELS {
            return Err(ApiError::BadRequest(TOO_MANY_LABELS));
        }
        typed
            .iter()
            .map(|label| threads::label_of(label).ok_or(ApiError::BadRequest(NOT_A_LABEL)))
            .collect()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    thread: String,
    add: Option<Labels>,
    remove: Option<Labels>,
}

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(label(host, caller, arguments))
}

async fn label(host: &Host, caller: &Caller, arguments: Value) -> Result<ToolResult, ApiError> {
    let Arguments {
        thread,
        add,
        remove,
    } = super::arguments(arguments)?;
    let (add, remove) = (Labels::checked(add)?, Labels::checked(remove)?);
    let agent = caller.signed_in.agent.as_str();
    // Worked out from the row as this update finds it, so two calls at once each keep the other's.
    let labels: Option<Vec<String>> = sqlx::query_scalar(
        "UPDATE threads SET labels = ARRAY(
             SELECT DISTINCT label FROM unnest(labels || $3::text[]) AS label
             WHERE label <> ALL($4::text[]) ORDER BY label)
         WHERE agent = $1 AND short = $2
             AND cardinality(ARRAY(
                 SELECT DISTINCT label FROM unnest(labels || $3::text[]) AS label
                 WHERE label <> ALL($4::text[]))) <= $5
         RETURNING labels",
    )
    .bind(agent)
    .bind(&thread)
    .bind(&add)
    .bind(&remove)
    .bind(i32::try_from(MOST_LABELS).unwrap_or(i32::MAX))
    .fetch_optional(&host.db)
    .await?;
    let Some(labels) = labels else {
        let held: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM threads WHERE agent = $1 AND short = $2)",
        )
        .bind(agent)
        .bind(&thread)
        .fetch_one(&host.db)
        .await?;
        return Err(if held {
            ApiError::BadRequest(TOO_MANY_LABELS)
        } else {
            ApiError::Tool(ToolRefusal::NoSuchThread)
        });
    };
    Ok(ToolResult {
        json: json!({ "thread": thread, "labels": labels }),
        file: None,
    })
}
