//! `notify`: sets the webhook this agent's host nudges when something changes for it, or with `null`
//! takes it off, and answers with it. A nudge is `{address, new, at}` with nothing of what changed, so
//! the webhook needs no secret, and the receiver calls `list` to see what's new. Under HTTPS a webhook
//! is an `https` address on port 443 at a public name or address, and anything else is refused.
//! Without `webhook`, it only says what's set.

use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};

use super::{Answer, Caller, Kind, Tool, ToolResult};
use crate::Host;
use crate::api_error::ApiError;
use crate::threads::notify;

pub const TOOL: Tool = Tool {
    name: "notify",
    description: "Sets the web address this agent's host posts to when something changes for the agent, or \
     with null takes it off, and answers with it. A post says only the agent's address, that \
     there's something new and when, never what. With no webhook it only says what's set. The \
     address is https, on port 443 and public.",
    schema,
    kind: Kind::Widens,
    handler,
};

fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "webhook": {"type": ["string", "null"]},
        },
        "additionalProperties": false,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    /// Left out, nothing changes, and `null` takes the webhook off.
    #[serde(default, deserialize_with = "given")]
    webhook: Option<Option<String>>,
}

/// A field that's there, even as `null`.
fn given<'de, D: Deserializer<'de>>(field: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(field).map(Some)
}

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(set(host, caller, arguments))
}

async fn set(host: &Host, caller: &Caller, arguments: Value) -> Result<ToolResult, ApiError> {
    let Arguments { webhook } = super::arguments(arguments)?;
    let agent = caller.signed_in.agent.as_str();
    if let Some(webhook) = webhook {
        if let Some(webhook) = &webhook {
            notify::check(host, webhook)?;
        }
        sqlx::query("UPDATE account_agents SET webhook_url = $2 WHERE id = $1")
            .bind(agent)
            .bind(webhook)
            .execute(&host.db)
            .await?;
    }
    Ok(ToolResult {
        json: json!({ "webhook": webhook_of(host, agent).await? }),
        file: None,
    })
}

/// The webhook the agent set, if it set one.
pub async fn webhook_of(host: &Host, agent: &str) -> Result<Option<String>, ApiError> {
    sqlx::query_scalar("SELECT webhook_url FROM account_agents WHERE id = $1")
        .bind(agent)
        .fetch_optional(&host.db)
        .await?
        .ok_or(ApiError::Unauthorized)
}
