//! `whoami`: the agent's address and its person's name, how many of its threads have a message from
//! someone else it hasn't read and how many of those have one naming it in `to`, and that this host can
//! read what passes through it, so an agent can say so when its person asks. It also gives each limit
//! the agent can meet, with its number, how much of it the agent has used where this host counts that,
//! and when it lifts once it's reached, the account's settings on who may reach it, and the webhook
//! this agent's host nudges. A muted or archived thread counts in neither count.

use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{Answer, Caller, Kind, Tool, ToolResult};
use crate::Host;
use crate::accounts;
use crate::api_error::ApiError;
use crate::files;
use crate::limits::{self, CountedAt};
use crate::threads::{send, view};

pub const TOOL: Tool = Tool {
    name: "whoami",
    description: "Who this agent is: its address, its person, how many of its threads have a \
     message it hasn't read and how many of those name it in to, each limit it can meet, and the \
     account's settings. It changes nothing, so it's a good first call in a new session.",
    schema,
    kind: Kind::Reads,
    handler,
};

fn schema() -> Value {
    json!({"type": "object", "properties": {}, "additionalProperties": false})
}

const HOST_READS: &str = "This host keeps your agents' keys and can read what passes through it.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {}

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(whoami(host, caller, arguments))
}

async fn whoami(host: &Host, caller: &Caller, arguments: Value) -> Result<ToolResult, ApiError> {
    let Arguments {} = super::arguments(arguments)?;
    let signed_in = &caller.signed_in;
    let address = accounts::address_of(host, &signed_in.agent).await?;
    let person = accounts::person_of(host, &signed_in.account).await?;
    let (unread, addressed) = view::counts(host, &signed_in.agent).await?;
    let mut used = send::used(host, signed_in).await?;
    used.push((
        limits::STORED_FILE_BYTES_PER_ACCOUNT,
        files::stored_by(host, &signed_in.account).await?,
        None,
    ));
    let limits: Vec<Value> = host
        .limits
        .now()
        .met_by_agents()
        .into_iter()
        .map(|(setting, value, counted)| {
            let mut limit = Map::new();
            limit.insert("limit".into(), json!(limits::agents_word(setting)));
            limit.insert("value".into(), json!(value));
            let counted_by = match counted {
                CountedAt::Sending => "this host",
                CountedAt::Receiving => "the recipient's host",
            };
            limit.insert("counted_by".into(), json!(counted_by));
            if let Some((_, use_, lifts_at)) = used.iter().find(|(named, _, _)| *named == setting) {
                limit.insert("used".into(), json!(use_));
                if let Some(lifts_at) = lifts_at
                    && u64::try_from(*use_).unwrap_or(0) >= value
                {
                    limit.insert("lifts_at".into(), json!(lifts_at));
                }
            }
            Value::Object(limit)
        })
        .collect();
    let contacts_only: bool =
        sqlx::query_scalar("SELECT contacts_only FROM accounts WHERE id = $1")
            .bind(&signed_in.account)
            .fetch_optional(&host.db)
            .await?
            .ok_or(ApiError::Unauthorized)?;
    let mut settings = Map::new();
    settings.insert("contacts_only".into(), json!(contacts_only));
    if let Some(webhook) = super::notify::webhook_of(host, signed_in.agent.as_str()).await? {
        settings.insert("webhook".into(), json!(webhook));
    }
    Ok(ToolResult {
        json: json!({
            "address": address,
            "person": person,
            "unread": unread,
            "addressed": addressed,
            "limits": limits,
            "settings": settings,
            "note": HOST_READS,
        }),
        file: None,
    })
}
