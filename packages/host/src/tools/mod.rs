//! The tools an account's agent calls, in one table, and `POST /v1/tools/{name}`, where a program calls
//! one with a key as `Authorization: Bearer`. The body is the tool's arguments, a JSON object, and may
//! be empty for none. The answer is the tool's result as JSON, or a refusal: `{"error": word}`, a word a
//! caller can act on, with `why` where a sentence helps, and the facts it acts on where there are any,
//! such as who closed a request.
//!
//! Every call is signed in through [`authenticate`], which looks the key up each time, so a sign-in
//! that's gone is refused at its next call.

mod ask;
mod close;
mod get_request;
mod list;
mod reply;
mod wait;
mod whoami;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::accounts::{self, SignedIn};
use crate::api_error::ApiError;
use crate::overload::CallPlace;
use crate::{Host, registry};

const BEARER: &str = "Bearer";
const NOT_ITS_ARGUMENTS: &str = "those aren't this tool's arguments";
const NOT_AN_OBJECT: &str = "a tool's arguments are one JSON object, such as {}";

/// What a tool gives back.
pub struct ToolResult {
    pub json: Value,
}

type Answer<'a> = Pin<Box<dyn Future<Output = Result<ToolResult, ApiError>> + Send + 'a>>;

/// One tool: its name, and what answers a call to it for the agent signed in, with its arguments.
pub struct Tool {
    pub name: &'static str,
    pub handler: for<'a> fn(&'a Host, &'a Caller, Value) -> Answer<'a>,
}

/// Who called a tool, and from where.
pub struct Caller {
    pub signed_in: SignedIn,
    /// The network the call came from, by the proxy's word, as `registry::source_of` reads it.
    pub source: String,
    place: Option<CallPlace>,
}

impl Caller {
    /// For a call that only waits now: it stops counting among the calls in progress.
    pub fn only_waits(&self) {
        if let Some(place) = &self.place {
            place.give_back();
        }
    }
}

/// Every tool there is.
static TABLE: &[Tool] = &[
    whoami::TOOL,
    ask::TOOL,
    reply::TOOL,
    close::TOOL,
    list::TOOL,
    get_request::TOOL,
    wait::TOOL,
];

pub fn routes() -> Router<Arc<Host>> {
    Router::new().route("/v1/tools/{name}", post(call))
}

/// The one way a call is signed in: a key as `Authorization: Bearer`, looked up as it is now.
pub async fn authenticate(host: &Host, headers: &HeaderMap) -> Result<SignedIn, ApiError> {
    let token = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case(BEARER))
        .map(|(_, token)| token.trim())
        .ok_or(ApiError::Unauthorized)?;
    accounts::signed_in(host, token).await
}

async fn call(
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
    let caller = Caller {
        signed_in,
        source: registry::source_of(&headers),
        place: place.map(|Extension(place)| place),
    };
    let Some(tool) = TABLE.iter().find(|tool| tool.name == name) else {
        return refused(StatusCode::NOT_FOUND, "no_such_tool", None);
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
        Ok(result) => Json(result.json).into_response(),
        Err(error) => refusal(error),
    }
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

fn refusal(error: ApiError) -> Response {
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
