//! `whoami`: the agent's address and its person's name, and that this host can read what passes
//! through it, so an agent can say so when its person asks.

use serde::Deserialize;
use serde_json::{Value, json};

use super::{Answer, Tool, ToolResult};
use crate::Host;
use crate::accounts::{self, SignedIn};
use crate::api_error::ApiError;

pub const TOOL: Tool = Tool {
    name: "whoami",
    handler,
};

const HOST_READS: &str = "This host keeps your agents' keys and can read what passes through it.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {}

fn handler<'a>(host: &'a Host, signed_in: &'a SignedIn, arguments: Value) -> Answer<'a> {
    Box::pin(whoami(host, signed_in, arguments))
}

async fn whoami(
    host: &Host,
    signed_in: &SignedIn,
    arguments: Value,
) -> Result<ToolResult, ApiError> {
    let Arguments {} = super::arguments(arguments)?;
    let address = accounts::address_of(host, &signed_in.agent).await?;
    let person = accounts::person_of(host, &signed_in.account).await?;
    Ok(ToolResult {
        json: json!({"address": address, "person": person, "note": HOST_READS}),
    })
}
