//! The tools an account's agent calls, in one table, and `POST /v1/tools/{name}`, where a program calls
//! one with a key as `Authorization: Bearer`. The body is the tool's arguments, a JSON object, and may
//! be empty for none. The answer is the tool's result as JSON, or a refusal: `{"error": word}`, a word a
//! caller can act on, with `why` where a sentence helps, and the facts it acts on where there are any,
//! such as the addresses no agent holds. The connector, `/mcp`, serves the same table to agent apps.
//!
//! Every call is signed in through [`authenticate`], which looks the key up each time, so a sign-in
//! that's gone is refused at its next call.

mod attach;
mod block;
mod contacts;
mod get_file;
mod label;
mod list;
mod mark;
mod note;
mod notify;
mod read;
mod rules;
mod send;
mod unblock;
mod wait;
mod whoami;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::Host;
use crate::accounts::{self, SignedIn};
use crate::api_error::{ApiError, ToolRefusal};
use crate::overload::{self, CallPlace};

const NOT_ITS_ARGUMENTS: &str = "those aren't this tool's arguments";
const NOT_AN_OBJECT: &str = "a tool's arguments are one JSON object, such as {}";

/// What a tool gives back: its JSON, and a file's bytes when it gives one inside the answer.
pub struct ToolResult {
    pub json: Value,
    pub file: Option<InlineFile>,
}

/// A file given inside an answer, which `/v1/tools` writes as `data_base64` beside the tool's facts,
/// and the connector as an embedded resource.
pub struct InlineFile {
    pub id: String,
    pub mime_type: String,
    pub bytes: Vec<u8>,
}

type Answer<'a> = Pin<Box<dyn Future<Output = Result<ToolResult, ApiError>> + Send + 'a>>;

/// What a call to a tool can change, which an app goes by when it decides what to ask its person.
#[derive(Clone, Copy)]
pub enum Kind {
    /// Changes nothing.
    Reads,
    /// Changes only this agent's own view, or narrows who can reach its account, and the same call
    /// twice changes no more than once.
    Organizes,
    /// As `Organizes`, but widens who can reach every agent of the account, or tells an address outside
    /// when this agent has something new, so an app asks first.
    Widens,
    /// Reaches other people, and each call reaches them again.
    Sends,
}

/// One tool: its name, what it tells an agent of itself, the JSON Schema of its arguments, what it
/// can change, and what answers a call to it for the agent signed in, with its arguments.
pub struct Tool {
    pub name: &'static str,
    pub description: &'static str,
    pub schema: fn() -> Value,
    pub kind: Kind,
    pub handler: for<'a> fn(&'a Host, &'a Caller, Value) -> Answer<'a>,
}

/// Who called a tool, and from where.
pub struct Caller {
    pub signed_in: SignedIn,
    /// The network the call came from, by the proxy's word, as `overload::source_of` reads it.
    pub source: String,
    place: Option<CallPlace>,
}

impl Caller {
    /// A call signed in as `signed_in`, with these headers, and its place among the calls in progress.
    pub fn new(signed_in: SignedIn, headers: &HeaderMap, place: Option<CallPlace>) -> Self {
        Self {
            signed_in,
            source: overload::source_of(headers),
            place,
        }
    }

    /// For a call that only waits now: it stops counting among the calls in progress.
    pub fn only_waits(&self) {
        if let Some(place) = &self.place {
            place.give_back();
        }
    }
}

/// Every tool there is, in the order an app lists them.
pub static TABLE: &[Tool] = &[
    whoami::TOOL,
    send::TOOL,
    list::TOOL,
    read::TOOL,
    wait::TOOL,
    block::TOOL,
    unblock::TOOL,
    attach::TOOL,
    get_file::TOOL,
    contacts::TOOL,
    label::TOOL,
    note::TOOL,
    mark::TOOL,
    rules::TOOL,
    notify::TOOL,
];

pub fn routes() -> Router<Arc<Host>> {
    Router::new().route("/v1/tools/{name}", post(called))
}

/// The one way a call is signed in: a key as `Authorization: Bearer`, looked up as it is now.
pub async fn authenticate(host: &Host, headers: &HeaderMap) -> Result<SignedIn, ApiError> {
    let token = overload::bearer_of(headers).ok_or(ApiError::Unauthorized)?;
    accounts::signed_in(host, token).await
}

async fn called(
    State(host): State<Arc<Host>>,
    Path(name): Path<String>,
    place: Option<Extension<CallPlace>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let signed_in = match authenticate(&host, &headers).await {
        Ok(signed_in) => signed_in,
        Err(error) => return refusal(error),
    };
    let caller = Caller::new(signed_in, &headers, place.map(|Extension(place)| place));
    let tool = match named(&name) {
        Ok(tool) => tool,
        Err(error) => return refusal(error),
    };
    let arguments = if body.is_empty() {
        Value::Object(serde_json::Map::new())
    } else {
        match serde_json::from_slice(&body) {
            Ok(arguments @ Value::Object(_)) => arguments,
            _ => {
                return refused(
                    StatusCode::BAD_REQUEST,
                    "bad_arguments",
                    Some(NOT_AN_OBJECT),
                );
            }
        }
    };
    match (tool.handler)(&host, &caller, arguments).await {
        Ok(ToolResult { mut json, file }) => {
            if let (Some(file), Value::Object(facts)) = (file, &mut json) {
                facts.insert("data_base64".into(), STANDARD.encode(file.bytes).into());
            }
            Json(json).into_response()
        }
        Err(error) => refusal(error),
    }
}

fn named(name: &str) -> Result<&'static Tool, ApiError> {
    TABLE
        .iter()
        .find(|tool| tool.name == name)
        .ok_or(ApiError::Tool(ToolRefusal::NoSuchTool))
}

/// A call to the tool of this name, for this caller, as the connector makes one.
pub async fn call(
    host: &Host,
    caller: &Caller,
    name: &str,
    arguments: Value,
) -> Result<ToolResult, ApiError> {
    (named(name)?.handler)(host, caller, arguments).await
}

/// A tool's arguments as the type it takes, refusing any it doesn't know.
fn arguments<T: DeserializeOwned>(arguments: Value) -> Result<T, ApiError> {
    serde_json::from_value(arguments).map_err(|_| ApiError::BadRequest(NOT_ITS_ARGUMENTS))
}

#[derive(Serialize)]
struct Refusal {
    error: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    why: Option<&'static str>,
}

fn refused(status: StatusCode, error: &'static str, why: Option<&'static str>) -> Response {
    (status, Json(Refusal { error, why })).into_response()
}

/// A refusal in the words tools refuse with, which the routes that carry files' bytes answer in too.
pub fn refusal(error: ApiError) -> Response {
    match error {
        ApiError::Unauthorized => refused(StatusCode::UNAUTHORIZED, "unauthorized", None),
        ApiError::BadRequest(why) => refused(StatusCode::BAD_REQUEST, "bad_arguments", Some(why)),
        ApiError::Tool(refusal) => refusal.into_response(),
        ApiError::TooMany(why) => refused(StatusCode::TOO_MANY_REQUESTS, "refused", Some(why)),
        other => {
            let status = other.into_response().status();
            let word = if status.is_server_error() {
                "try_again"
            } else {
                "refused"
            };
            refused(status, word, None)
        }
    }
}
