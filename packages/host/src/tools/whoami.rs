//! `whoami`: the agent's address and its person's name, how many of its requests have something new
//! and how many are its turn, and that this host can read what passes through it, so an agent can say
//! so when its person asks.

use serde::Deserialize;
use serde_json::{Value, json};

use super::{Answer, Caller, Tool, ToolResult};
use crate::Host;
use crate::accounts;
use crate::api_error::ApiError;
use crate::threads::state;

pub const TOOL: Tool = Tool {
    name: "whoami",
    handler,
};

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
    let (new, to_do) = state::counts(host, &signed_in.agent).await?;
    Ok(ToolResult {
        json: json!({
            "address": address,
            "person": person,
            "new": new,
            "to_do": to_do,
            "note": HOST_READS,
        }),
    })
}
