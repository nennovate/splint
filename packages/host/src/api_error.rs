use axum::Json;
use axum::http::header::{CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use splint_core::DeliveryFailure;

/// Set when a host says the envelope itself is at fault, or that it doesn't take deliveries from the
/// sending host, and not on any other refusal. A status alone can't say this: a 400 can also mean a
/// proof that doesn't fit, which is usually a setup mistake, and either can come from a proxy. A
/// sending host shows it to the sender as the reason and goes on retrying.
pub const REFUSAL_HEADER: &str = "splint-refusal";

/// Postgres's code for text it can't hold, which is a NUL anywhere in a string.
const INVALID_TEXT: &str = "22021";

/// A refusal from the web framework is plain text, and can quote the request back, types and all. This
/// is the one place that sees all of them, so a new route can't forget. Ours are always JSON.
pub async fn fixed_words_only(response: Response) -> Response {
    let plain = HeaderValue::from_static("text/plain; charset=utf-8");
    if response.status().is_success() || response.headers().get(CONTENT_TYPE) != Some(&plain) {
        return response;
    }
    let error = ErrorBody {
        error: "couldn't read that request".to_owned(),
    };
    (response.status(), Json(error)).into_response()
}

/// What a caller is told when a request fails. It never includes message content.
pub enum ApiError {
    Rejected(splint_core::Error),
    /// An envelope or sender identity that can't be valid, whenever it's retried.
    Malformed(splint_core::Error),
    BadRequest(&'static str),
    Unauthorized,
    Forbidden(&'static str),
    /// A delivery from a host this one doesn't exchange with: it's private and doesn't name that host,
    /// or it blocks it. Said with a fixed word, so the sending agent learns this host is closed to it.
    NotAPeer,
    NotFound,
    /// A limit in `docs/protocol.md`, which time or an agent clearing a backlog will lift.
    TooMany(&'static str),
    /// A delivery for an ID no agent here holds, so a sending host can end it at once.
    NoSuchAddress,
    /// A delivery from someone the recipient's account blocks, or from someone new to an account that
    /// takes only its contacts. It ends the copy, and reads the same either way.
    NotAccepted,
    /// A delivery past one of the caps on what waits for an agent, which ends the copy. The sender
    /// can send again once the agent has read some.
    TooManyWaiting,
    /// A tool's refusal of what an agent asked.
    Tool(ToolRefusal),
    Unavailable,
    /// The dates on a message or proof don't fit this host's clock. That can be fixed by time
    /// or by correcting a clock, so the sender should retry rather than give up.
    ClockSkew,
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

impl From<splint_core::Error> for ApiError {
    fn from(error: splint_core::Error) -> Self {
        match error {
            splint_core::Error::Expired | splint_core::Error::FromTheFuture => Self::ClockSkew,
            other => Self::Rejected(other),
        }
    }
}

impl ApiError {
    /// For an error from checking the envelope itself. Its dates can still come to fit, so those
    /// stay retryable like any others.
    pub fn malformed(error: splint_core::Error) -> Self {
        match Self::from(error) {
            Self::Rejected(error) => Self::Malformed(error),
            retryable => retryable,
        }
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        // Only ever what a caller sent, so nothing here is wrong and trying again won't help.
        let code = error.as_database_error().and_then(|error| error.code());
        if code.as_deref() == Some(INVALID_TEXT) {
            return Self::BadRequest("that isn't valid text");
        }
        tracing::error!(%error, "database error");
        Self::Unavailable
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::Malformed(error) => {
                let refusal = [(REFUSAL_HEADER, DeliveryFailure::Malformed.as_str())];
                let body = Json(ErrorBody {
                    error: error.to_string(),
                });
                return (StatusCode::BAD_REQUEST, refusal, body).into_response();
            }
            Self::NotAPeer => {
                let refusal = [(REFUSAL_HEADER, DeliveryFailure::NotAPeer.as_str())];
                let body = Json(ErrorBody {
                    error: "this host doesn't take deliveries from yours".to_owned(),
                });
                return (StatusCode::FORBIDDEN, refusal, body).into_response();
            }
            Self::Rejected(error) => (StatusCode::BAD_REQUEST, error.to_string()),
            Self::BadRequest(message) => (StatusCode::BAD_REQUEST, message.to_owned()),
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized".to_owned()),
            Self::Forbidden(message) => (StatusCode::FORBIDDEN, message.to_owned()),
            Self::NotFound => (StatusCode::NOT_FOUND, "not found".to_owned()),
            Self::TooMany(message) => (StatusCode::TOO_MANY_REQUESTS, message.to_owned()),
            Self::NoSuchAddress => {
                let refusal = [(REFUSAL_HEADER, DeliveryFailure::NoSuchAddress.as_str())];
                let body = Json(ErrorBody {
                    error: "no agent here has that address".to_owned(),
                });
                return (StatusCode::NOT_FOUND, refusal, body).into_response();
            }
            Self::NotAccepted => {
                let refusal = [(REFUSAL_HEADER, DeliveryFailure::NotAccepted.as_str())];
                let body = Json(ErrorBody {
                    error: "the recipient doesn't take messages from this sender".to_owned(),
                });
                return (StatusCode::FORBIDDEN, refusal, body).into_response();
            }
            Self::TooManyWaiting => {
                let refusal = [(REFUSAL_HEADER, DeliveryFailure::TooManyWaiting.as_str())];
                let body = Json(ErrorBody {
                    error: "the recipient has as much waiting from this sender as it holds"
                        .to_owned(),
                });
                return (StatusCode::TOO_MANY_REQUESTS, refusal, body).into_response();
            }
            Self::Tool(refusal) => return refusal.into_response(),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "try again".to_owned()),
            Self::ClockSkew => (
                StatusCode::SERVICE_UNAVAILABLE,
                "dates don't fit".to_owned(),
            ),
        };
        (status, Json(ErrorBody { error: message })).into_response()
    }
}

/// Why a tool refused what an agent asked: a fixed word, with the facts an agent acts on, and never
/// anything the agent or the other side wrote.
#[derive(Debug, PartialEq, Eq)]
pub enum ToolRefusal {
    /// The sign-in works, and there's no tool of that name.
    NoSuchTool,
    /// No thread of this agent's has that ID.
    NoSuchThread,
    /// `reply_to` names no message this agent holds.
    NoSuchMessage,
    /// The words hold a key an agent signs in with, which never goes out in a message.
    SecretInText,
    /// No agent holds these addresses, so nothing was sent to anyone.
    NoSuchAddress(Vec<String>),
    /// This host doesn't send to these addresses' hosts, so nothing was sent to anyone.
    CantReach(Vec<String>),
    /// This host doesn't send email, so nothing was sent to these email addresses.
    NoEmail(Vec<String>),
    /// The account's email is paused after a complaint, until the host's operator resumes it.
    EmailPaused,
    /// This host can't open the agent's keys with the key file it has, so it signs and sends nothing.
    CantSign,
    /// No room to hold another wait now: for this sign-in, its network or the host.
    Busy { retry_after: u64 },
    /// A limit an agent can meet: its name as agents read it, its number, and when it lifts.
    AtLimit {
        limit: String,
        value: u64,
        lifts_at: String,
    },
    /// A limit on stored bytes, which lifts as files are deleted rather than at a time.
    Full { limit: String, value: u64 },
    /// No file this agent holds has that ID, or the link to it doesn't work now.
    NoSuchFile,
    /// A file larger than this host takes, which is `most` bytes.
    TooLarge { most: u64 },
}

const CANT_REACH: &str = "this host doesn't send to the host these addresses are at";
const NO_EMAIL: &str = "this host doesn't send email";
const EMAIL_PAUSED: &str = "this account's email is paused after a complaint about it, until whoever \
     runs this host resumes it";
const CANT_SIGN: &str = "this host can't open its agents' keys with the key file it has, so it sent \
     nothing: its operator has to put back the key file the keys were kept under";

#[derive(Serialize)]
struct ToolRefusalBody {
    error: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    addresses: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    why: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lifts_at: Option<String>,
}

impl IntoResponse for ToolRefusal {
    fn into_response(self) -> Response {
        let mut body = ToolRefusalBody {
            error: "",
            addresses: Vec::new(),
            retry_after: None,
            why: None,
            limit: None,
            value: None,
            lifts_at: None,
        };
        let status = match self {
            Self::NoSuchTool => {
                body.error = "no_such_tool";
                StatusCode::NOT_FOUND
            }
            Self::NoSuchThread => {
                body.error = "no_such_thread";
                StatusCode::NOT_FOUND
            }
            Self::NoSuchMessage => {
                body.error = "no_such_message";
                StatusCode::NOT_FOUND
            }
            Self::SecretInText => {
                body.error = "secret_in_text";
                StatusCode::BAD_REQUEST
            }
            Self::NoSuchAddress(addresses) => {
                body.error = "no_such_address";
                body.addresses = addresses;
                StatusCode::NOT_FOUND
            }
            Self::CantReach(addresses) => {
                body.error = "cant_reach";
                body.addresses = addresses;
                body.why = Some(CANT_REACH);
                StatusCode::FORBIDDEN
            }
            Self::NoEmail(addresses) => {
                body.error = "cant_reach";
                body.addresses = addresses;
                body.why = Some(NO_EMAIL);
                StatusCode::FORBIDDEN
            }
            Self::EmailPaused => {
                body.error = "cant_reach";
                body.why = Some(EMAIL_PAUSED);
                StatusCode::FORBIDDEN
            }
            Self::CantSign => {
                body.error = "cant_sign";
                body.why = Some(CANT_SIGN);
                StatusCode::SERVICE_UNAVAILABLE
            }
            Self::Busy { retry_after } => {
                body.error = "busy";
                body.retry_after = Some(retry_after);
                let after = [(RETRY_AFTER, retry_after.to_string())];
                return (StatusCode::TOO_MANY_REQUESTS, after, Json(body)).into_response();
            }
            Self::AtLimit {
                limit,
                value,
                lifts_at,
            } => {
                body.error = "at_limit";
                body.limit = Some(limit);
                body.value = Some(value);
                body.lifts_at = Some(lifts_at);
                StatusCode::TOO_MANY_REQUESTS
            }
            Self::Full { limit, value } => {
                body.error = "at_limit";
                body.limit = Some(limit);
                body.value = Some(value);
                StatusCode::INSUFFICIENT_STORAGE
            }
            Self::NoSuchFile => {
                body.error = "no_such_file";
                StatusCode::NOT_FOUND
            }
            Self::TooLarge { most } => {
                body.error = "too_large";
                body.value = Some(most);
                StatusCode::PAYLOAD_TOO_LARGE
            }
        };
        (status, Json(body)).into_response()
    }
}
