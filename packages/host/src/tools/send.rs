//! `send`: one message, to the addresses in `to` and `cc`, with words, a done mark or both. Without
//! `reply_to` it starts a thread, and with it, it goes on the thread of the message it names. `fill`
//! takes recipients from that message. It answers with the thread's and the message's IDs, everyone it
//! went to, and how far each copy has got.

use serde::Deserialize;
use serde_json::{Value, json};
use splint_core::thread::Approved;

use super::{Answer, Caller, Tool, ToolResult};
use crate::Host;
use crate::api_error::ApiError;
use crate::threads::SPLINT_ROUTE;
use crate::threads::send::{self, Fill, Outgoing};

pub const TOOL: Tool = Tool {
    name: "send",
    handler,
};

/// One address, or a list of them.
#[derive(Deserialize)]
#[serde(untagged)]
enum Addresses {
    One(String),
    Many(Vec<String>),
}

impl Addresses {
    fn listed(addresses: Option<Self>) -> Vec<String> {
        match addresses {
            None => Vec::new(),
            Some(Self::One(address)) => vec![address],
            Some(Self::Many(addresses)) => addresses,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    to: Option<Addresses>,
    cc: Option<Addresses>,
    #[serde(default)]
    text: String,
    reply_to: Option<String>,
    fill: Option<Fill>,
    #[serde(default)]
    done: bool,
    approved: Option<Approved>,
}

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(send(host, caller, arguments))
}

async fn send(host: &Host, caller: &Caller, arguments: Value) -> Result<ToolResult, ApiError> {
    let Arguments {
        to,
        cc,
        text,
        reply_to,
        fill,
        done,
        approved,
    } = super::arguments(arguments)?;
    let outgoing = Outgoing {
        to: Addresses::listed(to),
        cc: Addresses::listed(cc),
        text: &text,
        reply_to: reply_to.as_deref(),
        fill,
        done,
        approved,
    };
    let sent = send::send(host, &caller.signed_in, outgoing).await?;
    Ok(ToolResult {
        json: json!({
            "thread": sent.thread,
            "message": sent.message,
            "to": sent.to,
            "cc": sent.cc,
            "route": SPLINT_ROUTE,
            "delivery": sent.delivery,
        }),
    })
}
