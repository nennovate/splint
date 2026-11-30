//! The connector: this host's MCP server at `/mcp`, which an agent app adds to call the same tools as
//! `/v1/tools`, with the same key as `Authorization: Bearer`. Each call is one JSON-RPC message in a
//! POST and one JSON answer, with no session and no stream. An app on a version of MCP with
//! `initialize` starts there, and one on 2026-07-28 starts statelessly with `server/discover`.
//!
//! In front of rmcp's server, this answers anything but a POST with 405, and a call with no live
//! sign-in with 401 and a `WWW-Authenticate` naming where the host's sign-in details are, before rmcp
//! reads anything. rmcp then refuses a call whose `Host` isn't this host's domain, which is what keeps
//! a page that rebinds a name of its own to this host's address from reaching it. A foreign `Origin`
//! is served, as a call needs a key that such a page doesn't have.

mod serve;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{ALLOW, CONTENT_TYPE, WWW_AUTHENTICATE};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::{StreamableHttpServerConfig, StreamableHttpService};
use serde_json::json;

use crate::Host;
use crate::api_error::ApiError;
use crate::overload::{self, CallPlace};
use crate::tools::{self, Caller};

pub const PATH: &str = "/mcp";

const ONLY_POST: &str = "a call to the connector is a POST of one JSON-RPC message";
const JSON_TYPE: &str = "application/json";

type Server = StreamableHttpService<serve::Connector, NeverSessionManager>;

/// A call signed in here, which the handler finds in the request's extensions.
#[derive(Clone)]
struct Call {
    caller: Arc<Caller>,
    /// Set when the sign-in went while the call was held, so it's answered as one with no sign-in.
    signed_out: Arc<AtomicBool>,
}

pub fn routes(host: &Arc<Host>) -> Router<Arc<Host>> {
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_allowed_hosts([host.domain.clone()])
        .with_max_request_body_bytes(overload::MAX_TOOL_CALL_BYTES);
    let serving = host.clone();
    let server = StreamableHttpService::new(
        move || Ok(serve::Connector::new(serving.clone())),
        Arc::new(NeverSessionManager::default()),
        config,
    );
    Router::new().route(
        PATH,
        any(move |State(host): State<Arc<Host>>, request: Request| {
            let server = server.clone();
            async move { answer(&host, &server, request).await }
        }),
    )
}

async fn answer(host: &Host, server: &Server, mut request: Request) -> Response {
    if request.method() != Method::POST {
        let words = json!({"error": "method_not_allowed", "why": ONLY_POST});
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(ALLOW, "POST")],
            Json(words),
        )
            .into_response();
    }
    let signed_in = match tools::authenticate(host, request.headers()).await {
        Ok(signed_in) => signed_in,
        Err(ApiError::Unauthorized) => {
            return unauthorized(host, overload::bearer_of(request.headers()).is_some());
        }
        Err(error) => return tools::refusal(error),
    };
    let place = request.extensions().get::<CallPlace>().cloned();
    let call = Call {
        caller: Arc::new(Caller::new(signed_in, request.headers(), place)),
        signed_out: Arc::default(),
    };
    request.extensions_mut().insert(call.clone());
    let response = server.handle(request).await.map(Body::new);
    if call.signed_out.load(Ordering::Relaxed) {
        return unauthorized(host, true);
    }
    words_only(response)
}

/// 401, naming where an app finds how to sign in here, and saying when the token it sent didn't work.
fn unauthorized(host: &Host, token_sent: bool) -> Response {
    let mut challenge = format!(
        "Bearer resource_metadata=\"{}://{}/.well-known/oauth-protected-resource{PATH}\"",
        host.scheme.as_str(),
        host.domain
    );
    if token_sent {
        challenge.push_str(", error=\"invalid_token\"");
    }
    let mut response = tools::refusal(ApiError::Unauthorized);
    if let Ok(challenge) = HeaderValue::from_str(&challenge) {
        response.headers_mut().insert(WWW_AUTHENTICATE, challenge);
    }
    response
}

/// rmcp refuses what it can't serve in plain words of its own, and says some without a type, which
/// `api_error::fixed_words_only` doesn't see. A refusal here is JSON with a word, as the tools' are.
fn words_only(response: Response) -> Response {
    let json = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with(JSON_TYPE));
    let status = response.status();
    if status.is_success() || json {
        return response;
    }
    let word = if status == StatusCode::FORBIDDEN {
        "wrong_host"
    } else if status.is_server_error() {
        "try_again"
    } else {
        "bad_arguments"
    };
    (status, Json(json!({"error": word}))).into_response()
}
