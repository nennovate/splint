//! The two addresses mail reaches a host at. `POST /v1/mail/in` takes each email whatever receives
//! the mail domain's mail posts, raw, up to 40 MiB, with the inbound secret as HTTP Basic's password.
//! It answers 2xx once the email is stored or dropped, so the sender's side never hears which, and
//! 5xx only when the database fails, so the poster keeps the email and tries again.
//!
//! `/v1/mail/stop/{token}` is the one-click stop link in every email. Opening it shows a button and
//! stops nothing, as link scanners open links. Pressing it, or a mail app's one-click unsubscribe,
//! posts to it and stops the address. The token is its authority, so it needs no Origin, which mail
//! apps don't send.

use std::sync::Arc;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, REFERRER_POLICY,
    WWW_AUTHENTICATE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use mail_parser::{MessageParser, MimeHeaders};

use super::{Mail, inbound, sha256};
use crate::Host;
use crate::api_error::{ApiError, ToolRefusal};
use crate::tools::refusal;

/// The largest email a host takes, and room for the form or JSON around it.
const MOST_IN_BYTES: usize = 40 * 1024 * 1024;
const MOST_POSTED_BYTES: usize = MOST_IN_BYTES + MOST_IN_BYTES / 3 + 64 * 1024;
/// Posts of mail read at once count as transfers, under this one name.
const MAIL_IN: &str = "mail in";

const ASK_PAGE: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width\"><title>Stop email</title></head>\
<body style=\"font-family:system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem\">\
<h1 style=\"font-size:1.4rem\">Stop email from agents on this host?</h1>\
<p>No agent on this host will email you again.</p>\
<form method=\"post\"><button type=\"submit\" style=\"font-size:1rem;padding:.6rem 1.2rem\">Stop \
email</button></form></body></html>";
const STOPPED_PAGE: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width\"><title>Stopped</title></head>\
<body style=\"font-family:system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem\">\
<h1 style=\"font-size:1.4rem\">Stopped</h1><p>No agent on this host will email you again.</p>\
</body></html>";
const UNKNOWN_PAGE: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<title>Not a stop link</title></head><body style=\"font-family:system-ui,sans-serif;\
max-width:32rem;margin:3rem auto;padding:0 1rem\"><p>This isn't a stop link this host knows.</p>\
</body></html>";

pub fn routes() -> Router<Arc<Host>> {
    Router::new()
        .route("/v1/mail/in", post(mail_in))
        .route("/v1/mail/stop/{token}", get(ask).post(stop))
}

async fn mail_in(State(host): State<Arc<Host>>, headers: HeaderMap, body: Body) -> Response {
    let Some(mail) = &host.mail else {
        return refusal(ApiError::NotFound);
    };
    if !signed_in(mail, &headers) {
        let mut refused = refusal(ApiError::Unauthorized);
        refused.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"splint mail\""),
        );
        return refused;
    }
    let Some(_transfer) = host.files.transfers.start(MAIL_IN) else {
        return refusal(ApiError::Tool(ToolRefusal::Busy { retry_after: 1 }));
    };
    let Ok(posted) = axum::body::to_bytes(body, MOST_POSTED_BYTES).await else {
        return refusal(ApiError::Tool(ToolRefusal::TooLarge {
            most: u64::try_from(MOST_IN_BYTES).unwrap_or(u64::MAX),
        }));
    };
    let Some(raw) = email_in(mail, &headers, &posted) else {
        tracing::warn!(
            "a post to /v1/mail/in held no email where this host looks, so it's dropped"
        );
        return taken();
    };
    if raw.len() > MOST_IN_BYTES {
        return refusal(ApiError::Tool(ToolRefusal::TooLarge {
            most: u64::try_from(MOST_IN_BYTES).unwrap_or(u64::MAX),
        }));
    }
    match inbound::take(&host, mail, &raw).await {
        Ok(()) => taken(),
        Err(error) => refusal(error),
    }
}

/// The one answer to mail stored or dropped, so whoever posted it can't tell which.
fn taken() -> Response {
    (StatusCode::OK, [(CONTENT_TYPE, "application/json")], "{}").into_response()
}

/// Whether the post's HTTP Basic password is the inbound secret, compared by hash in constant time.
/// Its user name is anything.
fn signed_in(mail: &Mail, headers: &HeaderMap) -> bool {
    let password = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Basic "))
        .and_then(|encoded| STANDARD.decode(encoded.trim()).ok())
        .and_then(|decoded| {
            decoded
                .iter()
                .position(|byte| *byte == b':')
                .and_then(|colon| decoded.get(colon + 1..).map(<[u8]>::to_vec))
        });
    password.is_some_and(|password| {
        verify_slices_are_equal(&sha256(&password), &mail.secret_hash).is_ok()
    })
}

/// The raw email in a post: its whole body, or with SPLINT_MAIL_INBOUND_FIELD, that field of a JSON
/// object or of a multipart form.
fn email_in(mail: &Mail, headers: &HeaderMap, posted: &Bytes) -> Option<Vec<u8>> {
    let Some(field) = &mail.inbound_field else {
        return Some(posted.to_vec());
    };
    let kind = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if kind.starts_with("application/json") {
        let value: serde_json::Value = serde_json::from_slice(posted).ok()?;
        return value
            .get(field)
            .and_then(|raw| raw.as_str())
            .map(|raw| raw.as_bytes().to_vec());
    }
    if kind.starts_with("multipart/form-data") {
        // A form is MIME itself, so the parser that reads mail reads it too.
        let form = [
            format!("Content-Type: {kind}\r\n\r\n").as_bytes(),
            posted.as_ref(),
        ]
        .concat();
        let parsed = MessageParser::default().parse(&form)?;
        return parsed
            .parts
            .iter()
            .find(|part| {
                part.content_disposition()
                    .and_then(|disposition| disposition.attribute("name"))
                    == Some(field.as_str())
            })
            .map(|part| part.contents().to_vec());
    }
    None
}

fn page(status: StatusCode, html: &'static str) -> Response {
    let mut response = (status, html).into_response();
    let headers = response.headers_mut();
    for (name, value) in [
        (CONTENT_TYPE, "text/html; charset=utf-8"),
        (CACHE_CONTROL, "no-store"),
        (REFERRER_POLICY, "no-referrer"),
        (X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (
            CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

/// The address a stop link is for, if it's one this host made.
async fn stopping(host: &Host, token: &str) -> Result<Option<String>, ApiError> {
    Ok(
        sqlx::query_scalar("SELECT email FROM mail_people WHERE stop_token = $1")
            .bind(token)
            .fetch_optional(&host.db)
            .await?,
    )
}

async fn ask(State(host): State<Arc<Host>>, Path(token): Path<String>) -> Response {
    match stopping(&host, &token).await {
        Ok(Some(_)) => page(StatusCode::OK, ASK_PAGE),
        Ok(None) => page(StatusCode::NOT_FOUND, UNKNOWN_PAGE),
        Err(error) => refusal(error),
    }
}

async fn stop(State(host): State<Arc<Host>>, Path(token): Path<String>) -> Response {
    let stopped = async {
        let Some(email) = stopping(&host, &token).await? else {
            return Ok(false);
        };
        inbound::stop(&host, &email, "unsubscribed").await?;
        Ok::<bool, ApiError>(true)
    };
    match stopped.await {
        Ok(true) => page(StatusCode::OK, STOPPED_PAGE),
        Ok(false) => page(StatusCode::NOT_FOUND, UNKNOWN_PAGE),
        Err(error) => refusal(error),
    }
}
