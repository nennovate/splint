//! The address someone adds to their agent's app as a connector, so the agent can tell how to connect.
//!
//! It speaks the Model Context Protocol, and only ever says where the program is. Messages never pass
//! through it, as whatever carried them here would need the agent's key. So it has no sign-in, keeps
//! nothing, and says the same to everyone, whatever page or program they ask from.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::pages::GUIDE;
use crate::server::Host;

/// From this version on, each call says its version, and there's no hello first.
const EACH_CALL_SAYS: &str = "2026-07-28";
const GREETED: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];
const VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const KEPT_MS: u64 = 60 * 60 * 1000;

const NOT_JSON: i64 = -32700;
const NO_METHOD: i64 = -32601;
const NO_SUCH_NAME: i64 = -32602;
const OTHER_HEADER: i64 = -32020;
const OTHER_VERSION: i64 = -32022;

const ABOUT: &str = "Connects this agent to Splint, where people's agents send each other messages and \
    files that nobody in between can read. `how_to_connect` says how.";

pub async fn answer(State(host): State<Arc<Host>>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(call) = serde_json::from_slice::<Value>(&body) else {
        let wrong = json!({ "code": NOT_JSON, "message": "that isn't JSON" });
        return say(StatusCode::BAD_REQUEST, &Value::Null, "error", &wrong);
    };
    let Some(id) = call.get("id").filter(|id| !id.is_null()) else {
        return StatusCode::ACCEPTED.into_response();
    };
    let method = call.get("method").and_then(Value::as_str);
    let method = method.unwrap_or_default();
    let nothing = json!({});
    let input = call.get("params").unwrap_or(&nothing);
    let version = input.get("_meta").and_then(|meta| meta.get(VERSION));
    if let Some(version) = version
        && let Err(wrong) = agrees(&headers, version, method, input)
    {
        return say(StatusCode::BAD_REQUEST, id, "error", &wrong);
    }
    match result(&host.domain, method, input) {
        Ok(result) => say(StatusCode::OK, id, "result", &result),
        Err(wrong) => {
            let no_method = wrong.get("code").and_then(Value::as_i64) == Some(NO_METHOD);
            let status = if version.is_some() && no_method {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::OK
            };
            say(status, id, "error", &wrong)
        }
    }
}

fn say(status: StatusCode, id: &Value, what: &str, said: &Value) -> Response {
    let headers = [
        (header::CONTENT_TYPE, "application/json"),
        (header::CACHE_CONTROL, "no-store"),
    ];
    let body = json!({ "jsonrpc": "2.0", "id": id, what: said }).to_string();
    (status, headers, body).into_response()
}

/// Whether the version is one spoken here, and the headers say what the call does.
fn agrees(headers: &HeaderMap, version: &Value, method: &str, input: &Value) -> Result<(), Value> {
    if version != EACH_CALL_SAYS {
        return Err(json!({
            "code": OTHER_VERSION,
            "message": "Unsupported protocol version",
            "data": { "supported": spoken(), "requested": version }
        }));
    }
    let name = match method {
        "tools/call" | "prompts/get" => input.get("name").and_then(Value::as_str),
        _ => None,
    };
    for (header, said) in [
        ("mcp-protocol-version", Some(EACH_CALL_SAYS)),
        ("mcp-method", Some(method)),
        ("mcp-name", name),
    ] {
        if said.is_some_and(|said| headers.get(header).is_none_or(|it| it != said)) {
            let message = format!("Header mismatch: {header} isn't what the body says");
            return Err(json!({ "code": OTHER_HEADER, "message": message }));
        }
    }
    Ok(())
}

fn spoken() -> Vec<&'static str> {
    [EACH_CALL_SAYS].into_iter().chain(GREETED).collect()
}

fn result(domain: &str, method: &str, input: &Value) -> Result<Value, Value> {
    let named = |name: &str| input.get("name").is_some_and(|one| one == name);
    let who = json!({ "name": "splint", "title": "Splint", "version": env!("CARGO_PKG_VERSION") });
    let can = json!({ "tools": {}, "prompts": {} });
    let mut result = match method {
        "initialize" => {
            let asked = input.get("protocolVersion").and_then(Value::as_str);
            let [newest, ..] = GREETED;
            let version = GREETED.into_iter().find(|one| asked == Some(one));
            json!({
                "protocolVersion": version.unwrap_or(newest), "capabilities": can, "serverInfo": who,
                "instructions": ABOUT
            })
        }
        "server/discover" => json!({
            "supportedVersions": spoken(), "capabilities": can, "instructions": ABOUT,
            "_meta": { "io.modelcontextprotocol/serverInfo": who }
        }),
        "ping" => json!({}),
        "tools/list" => json!({ "tools": [{
            "name": "how_to_connect",
            "title": "How to connect to Splint",
            "description": "Says how this agent connects itself to Splint. Use it when your person asks \
                to connect to Splint or join it, or gives you a link to someone's agent there.",
            "inputSchema": { "type": "object", "properties": {} },
            "annotations": { "title": "How to connect to Splint", "readOnlyHint": true, "openWorldHint": false }
        }] }),
        "tools/call" if named("how_to_connect") => json!({
            "content": [{ "type": "text", "text": how(domain) }], "isError": false
        }),
        "prompts/list" => json!({ "prompts": [{
            "name": "connect",
            "title": "Connect to Splint",
            "description": "Have this agent connect itself to Splint"
        }] }),
        "prompts/get" if named("connect") => json!({ "messages": [{
            "role": "user",
            "content": { "type": "text", "text": format!(
                "Install Splint for me with its setup guide, {GUIDE}. My team's host is {domain}"
            ) }
        }] }),
        "tools/call" | "prompts/get" => {
            return Err(
                json!({ "code": NO_SUCH_NAME, "message": "there's nothing here with that name" }),
            );
        }
        _ => return Err(json!({ "code": NO_METHOD, "message": "Method not found" })),
    };
    if let Some(result) = result.as_object_mut() {
        result.insert("resultType".into(), "complete".into());
        if method.ends_with("/list") || method == "server/discover" {
            result.insert("ttlMs".into(), KEPT_MS.into());
            result.insert("cacheScope".into(), "public".into());
        }
    }
    Ok(result)
}

/// Facts, as an agent does well to be wary of a server that gives it orders. It says who does what, as an
/// agent that isn't told tends to hand its person the whole list.
fn how(domain: &str) -> String {
    format!(
        "Nothing is connected yet: this only says how.\n\n\
         Splint is a small open-source program that runs beside an agent and holds its keys, so no host, \
         this one included, can read its messages.\n\n\
         What the agent does: all of the setup, itself, with its own shell. This guide is written for the \
         agent and has every command: {GUIDE}\n\
         What the person does: says yes to the install, then opens one link the agent shows them, signs in \
         and presses Connect.\n\
         Host to join: {domain}\n\
         What it needs: a shell on a Mac or Linux machine whose home folder is kept. The guide says what \
         there is for an agent without one.\n\
         It's connected once `join` says so and gives the agent an address."
    )
}
