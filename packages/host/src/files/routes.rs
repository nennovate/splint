//! The routes that carry a file's bytes, which stream them rather than hold them: an upload to the
//! address `attach` gave, a download from the link `get_file` gave, and a fetch by another host.
//!
//! These sit outside the limits that read a whole body before a route sees it. Each counts among the
//! transfers at once, for the host and for one sign-in or one other host, and the connection's own
//! clock gives a transfer a second more for every 128 KiB it reads, so a large one on a good line
//! finishes and one trickling a byte at a time gains nothing. An upload and a download are bound to
//! the sign-in that made their address, and stop working when it's removed.

use std::future::poll_fn;
use std::io;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::Json;
use axum::Router;
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{Path, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE,
    REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use http_body::{Frame, SizeHint};
use serde_json::{Value, json};
use sqlx::Row;
use tokio::io::{AsyncRead, ReadBuf};

use super::{STORED, Transfer, fetch, store};
use crate::Host;
use crate::api_error::{ApiError, ToolRefusal};
use crate::database;
use crate::tools::refusal;

const UPLOADED_ALREADY: &str = "this file is uploaded already: name it in a message with {file}";
const SHORT: &str = "the upload ended before the size attach was given for it";
/// What a file is read from disk in, as it's served.
const SERVE_CHUNK: usize = 64 * 1024;

pub fn routes() -> Router<Arc<Host>> {
    Router::new()
        .route("/v1/uploads/{token}", put(upload))
        .route("/v1/files/{token}", get(download))
        .route("/v1/fetch/{sha256}", get(fetch::serve))
}

/// Stops reading past `most` bytes, staging what it reads, and refuses a body that says it's longer.
pub(super) async fn staged_body(
    host: &Host,
    headers: &HeaderMap,
    body: Body,
    most: u64,
) -> Result<store::Staging, ApiError> {
    let said = headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if said.is_some_and(|said| said > most) {
        return Err(ApiError::Tool(ToolRefusal::TooLarge { most }));
    }
    let mut staging = host
        .files
        .blobs
        .staging()
        .await
        .map_err(|_| ApiError::Unavailable)?;
    let mut body = pin!(body);
    while let Some(frame) = poll_fn(|context| body.as_mut().poll_frame(context)).await {
        let frame = frame.map_err(|_| ApiError::BadRequest(SHORT))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        let whole = staging
            .size()
            .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        if whole > most {
            return Err(ApiError::Tool(ToolRefusal::TooLarge { most }));
        }
        staging
            .write(&data)
            .await
            .map_err(|_| ApiError::Unavailable)?;
    }
    Ok(staging)
}

async fn upload(
    State(host): State<Arc<Host>>,
    Path(token): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    match take_upload(&host, &token, &headers, body).await {
        Ok(answer) => Json(answer).into_response(),
        Err(error) => refusal(error),
    }
}

/// The bytes for a file `attach` made, up to the size it was given and the largest file this host
/// takes. A whole upload within the stored-bytes limits is hashed, its type told, and stored. One
/// refused or broken leaves the file uploading, for another PUT until its address expires.
async fn take_upload(
    host: &Host,
    token: &str,
    headers: &HeaderMap,
    body: Body,
) -> Result<Value, ApiError> {
    let row = sqlx::query(
        "SELECT f.id, f.account, f.size, f.state, l.sign_in
         FROM file_links AS l JOIN files AS f ON f.id = l.file
         WHERE l.token_hash = $1 AND l.purpose = 'upload' AND l.expires_at > now()",
    )
    .bind(super::token_hash(token))
    .fetch_optional(&host.db)
    .await?
    .ok_or(ApiError::Tool(ToolRefusal::NoSuchFile))?;
    let (id, account, state, sign_in): (String, String, String, String) = (
        row.try_get("id")?,
        row.try_get("account")?,
        row.try_get("state")?,
        row.try_get("sign_in")?,
    );
    if state != super::UPLOADING {
        return Err(ApiError::BadRequest(UPLOADED_ALREADY));
    }
    let size = u64::try_from(row.try_get::<i64, _>("size")?).unwrap_or(u64::MAX);
    let most = size.min(super::most_bytes(host));
    let _transfer = host
        .files
        .transfers
        .start(&sign_in)
        .ok_or(ApiError::Tool(ToolRefusal::Busy { retry_after: 1 }))?;
    let staging = staged_body(host, headers, body, most).await?;
    if staging.size() != size {
        return Err(ApiError::BadRequest(SHORT));
    }
    let mut staged = staging.finish().await.map_err(|_| ApiError::Unavailable)?;
    let mut storing = database::begin(&host.db).await?;
    store::hold(&mut storing, &staged.sha256).await?;
    super::within_storage(&mut storing, host, &account, &staged.sha256, size).await?;
    let stored = sqlx::query(
        "UPDATE files SET state = 'stored', sha256 = $2, looks_like = $3
         WHERE id = $1 AND state = 'uploading'",
    )
    .bind(&id)
    .bind(&staged.sha256)
    .bind(staged.looks_like)
    .execute(&mut *storing)
    .await?;
    if stored.rows_affected() == 0 {
        return Err(ApiError::BadRequest(UPLOADED_ALREADY));
    }
    host.files
        .blobs
        .link(&mut staged)
        .await
        .map_err(|_| ApiError::Unavailable)?;
    storing.commit().await?;
    Ok(json!({
        "file": id,
        "state": STORED,
        "size": size,
        "sha256": staged.sha256,
        "looks_like": staged.looks_like,
    }))
}

async fn download(State(host): State<Arc<Host>>, Path(token): Path<String>) -> Response {
    match served(&host, &token).await {
        Ok(response) => response,
        Err(error) => refusal(error),
    }
}

/// A file from the link `get_file` gave, as an attachment that never renders. The link needs no
/// sign-in header, and works for an hour while the sign-in that made it stays. A link in an email
/// works the same way for 7 days, with no sign-in behind it, and every such link shares one count of
/// transfers.
async fn served(host: &Host, token: &str) -> Result<Response, ApiError> {
    let row = sqlx::query(
        "SELECT f.id, f.sha256, f.name, f.size, coalesce(l.sign_in, l.purpose) AS who
         FROM file_links AS l JOIN files AS f ON f.id = l.file
         WHERE l.token_hash = $1 AND l.purpose IN ('download', 'mail') AND l.expires_at > now()
             AND f.state = 'stored'",
    )
    .bind(super::token_hash(token))
    .fetch_optional(&host.db)
    .await?
    .ok_or(ApiError::Tool(ToolRefusal::NoSuchFile))?;
    let (id, sha256, name, who): (String, String, String, String) = (
        row.try_get("id")?,
        row.try_get("sha256")?,
        row.try_get("name")?,
        row.try_get("who")?,
    );
    let size = u64::try_from(row.try_get::<i64, _>("size")?).unwrap_or(0);
    let transfer = host
        .files
        .transfers
        .start(&who)
        .ok_or(ApiError::Tool(ToolRefusal::Busy { retry_after: 1 }))?;
    let body = open_or_gone(host, &id, &sha256, size, transfer).await?;
    let mut response = body.into_response();
    let headers = response.headers_mut();
    for (header, value) in [
        (CONTENT_TYPE, "application/octet-stream"),
        (X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (CONTENT_SECURITY_POLICY, "sandbox; default-src 'none'"),
        (CACHE_CONTROL, "no-store"),
        (REFERRER_POLICY, "no-referrer"),
    ] {
        headers.insert(header, HeaderValue::from_static(value));
    }
    if let Ok(disposition) = HeaderValue::from_str(&attachment(&name)) {
        headers.insert(CONTENT_DISPOSITION, disposition);
    }
    Ok(response)
}

/// A file's blob as a body that streams it, or, when its bytes aren't here, as after a restore that
/// didn't bring them back, the file marked gone and refused.
pub(super) async fn open_or_gone(
    host: &Host,
    id: &str,
    sha256: &str,
    size: u64,
    transfer: Transfer,
) -> Result<Body, ApiError> {
    match host.files.blobs.open(sha256).await {
        Ok(file) => Ok(Body::new(FileBody {
            file,
            left: size,
            buffer: vec![0; SERVE_CHUNK],
            _transfer: transfer,
        })),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            sqlx::query("UPDATE files SET state = 'gone' WHERE id = $1 AND state = 'stored'")
                .bind(id)
                .execute(&host.db)
                .await?;
            Err(ApiError::Tool(ToolRefusal::NoSuchFile))
        }
        Err(_) => Err(ApiError::Unavailable),
    }
}

/// `attachment`, with the name as RFC 6266's `filename*` writes it: UTF-8, each byte that isn't a
/// letter, digit or one of `-._~` as `%XX`, so no name can end the header or add to it.
fn attachment(name: &str) -> String {
    let encoded: String = name
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect();
    format!("attachment; filename*=UTF-8''{encoded}")
}

/// A blob, read from disk as it's sent, holding its transfer's places until the last byte goes or
/// the caller hangs up.
struct FileBody {
    file: tokio::fs::File,
    left: u64,
    buffer: Vec<u8>,
    _transfer: Transfer,
}

impl HttpBody for FileBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let this = self.get_mut();
        if this.left == 0 {
            return Poll::Ready(None);
        }
        let want = usize::try_from(this.left)
            .unwrap_or(usize::MAX)
            .min(this.buffer.len());
        let Some(room) = this.buffer.get_mut(..want) else {
            return Poll::Ready(Some(Err(io::ErrorKind::InvalidData.into())));
        };
        let mut read = ReadBuf::new(room);
        match Pin::new(&mut this.file).poll_read(cx, &mut read) {
            Poll::Ready(Ok(())) => {
                let filled = read.filled();
                if filled.is_empty() {
                    return Poll::Ready(Some(Err(io::ErrorKind::UnexpectedEof.into())));
                }
                this.left = this
                    .left
                    .saturating_sub(u64::try_from(filled.len()).unwrap_or(u64::MAX));
                Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(filled)))))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Some(Err(error))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.left)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bug caught: a file's name ending the header or adding one of its own, or a name with spaces
    /// or letters outside ASCII that a browser then can't save under its name.
    #[test]
    fn a_name_in_a_download_s_header_is_always_one_encoded_word() {
        assert_eq!(
            attachment("lease.pdf"),
            "attachment; filename*=UTF-8''lease.pdf"
        );
        assert_eq!(
            attachment("a b\r\nSet-Cookie: x\".pdf"),
            "attachment; filename*=UTF-8''a%20b%0D%0ASet-Cookie%3A%20x%22.pdf"
        );
        assert_eq!(attachment("é"), "attachment; filename*=UTF-8''%C3%A9");
    }
}
