//! Files between hosts. A recipient's host fetches each file a message names from the host that
//! delivered it, never from anywhere a message says, with a fetch proof: a note it signs naming the
//! copy it was sent, the hash and both hosts, good for two minutes. The holder gives the bytes only to
//! a host it sent that copy to, for a hash that copy's message names, and answers 404 to anything
//! else, so a caller learns nothing about what it holds.
//!
//! The fetcher stops reading past the size the message gave, checks the hash even when the same bytes
//! are stored here already, tells their type, and only then stores the file and wakes its agent. A try
//! that doesn't get through is tried again with growing gaps, as deliveries are, until the delivery
//! window ends, when the file fails `ran_out`. What one sending host's files bring in an hour is
//! limited, and past that a fetch waits for the hour to move on.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::json;
use splint_core::{CopyId, FileFetch, canonical_domain, unix_now};
use sqlx::Row;

use super::{FAILED, RAN_OUT, REFUSED, Transfer, store};
use crate::api_error::ApiError;
use crate::{Host, database, host_identity, overload, threads};

/// The header a fetch carries its proof in.
const PROOF_HEADER: &str = "splint-fetch";
/// Fetches started in one pass. More wait for the next.
const PER_PASS: i64 = 16;
const PASS_EVERY: Duration = Duration::from_secs(1);
/// A try has 45 seconds, and a second more for every 128 KiB the file is.
const TRY_BASE_SECS: u64 = 45;
const BYTES_PER_SEC: u64 = 128 * 1024;
const MOST_BACKOFF_SECS: u64 = 300;

pub fn fetch_path(sha256: &str, copy_id: &str) -> String {
    format!("/v1/fetch/{sha256}?m={copy_id}")
}

/// What a holder answers anything it won't serve, whatever the reason.
fn not_found() -> Response {
    (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response()
}

/// `GET /v1/fetch/{sha256}?m={copy}`, from another host, with its proof.
pub async fn serve(
    State(host): State<Arc<Host>>,
    Path(sha256): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    match served(&host, &sha256, query.as_deref(), &headers).await {
        Ok(response) => response,
        Err(_) => not_found(),
    }
}

async fn served(
    host: &Host,
    sha256: &str,
    query: Option<&str>,
    headers: &HeaderMap,
) -> Result<Response, ApiError> {
    let copy: CopyId = query
        .and_then(|query| query.strip_prefix("m="))
        .and_then(|copy| serde_json::from_value(json!(copy)).ok())
        .filter(CopyId::is_well_formed)
        .ok_or(ApiError::NotFound)?;
    let proof = headers
        .get(PROOF_HEADER)
        .and_then(|value| value.to_str().ok())
        .ok_or(ApiError::NotFound)?;
    let fetcher = FileFetch::claimed_fetcher(proof)?;
    if canonical_domain(&fetcher).ok().as_deref() != Some(fetcher.as_str())
        || !host.peers.current().exchanges_with(&fetcher)
    {
        return Err(ApiError::NotFound);
    }
    // What this host holds is checked first, so noise costs a lookup here and never a call out for
    // a key.
    let row = sqlx::query(
        "SELECT f.id, f.size FROM copies AS c
         JOIN messages AS m ON m.seq = c.message
         JOIN files AS f ON f.message = m.seq
         WHERE c.copy_id = $1 AND c.recipient_host = $2 AND m.from_me
             AND f.sha256 = $3 AND f.state = 'stored'
         LIMIT 1",
    )
    .bind(copy.as_str())
    .bind(&fetcher)
    .bind(sha256)
    .fetch_optional(&host.db)
    .await?
    .ok_or(ApiError::NotFound)?;
    let source = overload::source_of(headers);
    let key = host_identity::key_for_delivery(host, &fetcher, &source).await?;
    FileFetch::verify(
        proof,
        key.key(),
        &copy,
        sha256,
        &fetcher,
        &host.domain,
        unix_now(),
    )?;
    host_identity::pin(host, &fetcher, &key, &source).await?;
    let id: String = row.try_get("id")?;
    let size = u64::try_from(row.try_get::<i64, _>("size")?).unwrap_or(0);
    let transfer = host
        .files
        .transfers
        .start(&fetcher)
        .ok_or(ApiError::NotFound)?;
    let body = super::routes::open_or_gone(host, &id, sha256, size, transfer).await?;
    let mut response = body.into_response();
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    tracing::info!(
        fetcher,
        "served a file's bytes to a host the message went to"
    );
    Ok(response)
}

/// A file to fetch, as the worker claimed it.
struct Due {
    id: String,
    agent: String,
    account: String,
    thread: String,
    message: i64,
    sha256: String,
    size: u64,
    from_host: String,
    attempts: i32,
}

/// What one try came to.
enum Tried {
    Fetched(store::Staged),
    Failed(&'static str),
    /// Tried again after this many seconds.
    Later(u64),
}

/// Fetches what's due, as many at once as transfers allow, and is woken the moment a file turns to
/// fetching.
pub async fn run_worker(host: Arc<Host>) {
    loop {
        match claim(&host).await {
            Ok(due) => {
                for due in due {
                    match host.files.transfers.start(&due.from_host) {
                        Some(transfer) => {
                            tokio::spawn(attempt(host.clone(), due, transfer));
                        }
                        None => {
                            let _ = postpone(&host, &due.id, 1).await;
                        }
                    }
                }
            }
            Err(error) => tracing::warn!(%error, "couldn't claim files to fetch"),
        }
        tokio::select! {
            () = host.files.wake.notified() => {}
            () = tokio::time::sleep(PASS_EVERY) => {}
        }
    }
}

/// Files whose next try is due, each held off for as long as its try may take, so no other pass takes
/// it meanwhile, and a crash leaves it to be tried again.
async fn claim(host: &Host) -> Result<Vec<Due>, sqlx::Error> {
    let rows = sqlx::query(
        "UPDATE files
         SET attempts = attempts + 1,
             next_attempt_at = now() + make_interval(secs => (60 + size / $2)::double precision)
         WHERE id IN (SELECT id FROM files WHERE state = 'fetching' AND next_attempt_at <= now()
                      ORDER BY next_attempt_at LIMIT $1 FOR UPDATE SKIP LOCKED)
         RETURNING id, agent, account, thread, message, sha256, size, from_host, attempts",
    )
    .bind(PER_PASS)
    .bind(i64::try_from(BYTES_PER_SEC).unwrap_or(i64::MAX))
    .fetch_all(&host.db)
    .await?;
    let mut due = Vec::with_capacity(rows.len());
    for row in rows {
        due.push(Due {
            id: row.try_get("id")?,
            agent: row.try_get("agent")?,
            account: row.try_get("account")?,
            thread: row
                .try_get::<Option<String>, _>("thread")?
                .unwrap_or_default(),
            message: row.try_get::<Option<i64>, _>("message")?.unwrap_or(0),
            sha256: row
                .try_get::<Option<String>, _>("sha256")?
                .unwrap_or_default(),
            size: u64::try_from(row.try_get::<i64, _>("size")?).unwrap_or(0),
            from_host: row
                .try_get::<Option<String>, _>("from_host")?
                .unwrap_or_default(),
            attempts: row.try_get("attempts")?,
        });
    }
    Ok(due)
}

fn backoff_secs(attempts: i32) -> u64 {
    2_u64
        .saturating_pow(u32::try_from(attempts).unwrap_or(0))
        .min(MOST_BACKOFF_SECS)
}

async fn attempt(host: Arc<Host>, due: Due, transfer: Transfer) {
    let tried = match try_fetch(&host, &due).await {
        Ok(tried) => tried,
        Err(_) => Tried::Later(backoff_secs(due.attempts)),
    };
    drop(transfer);
    let recorded = match tried {
        Tried::Fetched(staged) => stored(&host, &due, staged).await,
        Tried::Failed(reason) => failed(&host, &due, reason).await,
        Tried::Later(secs) => postpone(&host, &due.id, secs).await,
    };
    if recorded.is_err() {
        tracing::warn!(file = %due.id, "couldn't record a fetch, which is tried again");
    }
}

async fn try_fetch(host: &Host, due: &Due) -> Result<Tried, ApiError> {
    let message = sqlx::query(
        "SELECT copy_id, created_at < now() - interval '7 days' AS ran_out
         FROM messages WHERE seq = $1",
    )
    .bind(due.message)
    .fetch_optional(&host.db)
    .await?;
    let Some(message) = message else {
        return Ok(Tried::Later(MOST_BACKOFF_SECS));
    };
    if message.try_get::<bool, _>("ran_out")? {
        return Ok(Tried::Failed(RAN_OUT));
    }
    let copy_id: Option<String> = message.try_get("copy_id")?;
    let copy: CopyId = serde_json::from_value(json!(copy_id.unwrap_or_default()))
        .map_err(|_| ApiError::Unavailable)?;

    let limit = host.limits.now().file_bytes_per_host_per_hour;
    let (used, lifts_in): (i64, Option<i64>) = sqlx::query_as(
        "SELECT coalesce(sum(size), 0)::bigint,
             extract(epoch FROM min(fetched_at) + interval '1 hour' - now())::bigint
         FROM files
         WHERE from_host = $1 AND id <> $2 AND fetched_at > now() - interval '1 hour'",
    )
    .bind(&due.from_host)
    .bind(&due.id)
    .fetch_one(&host.db)
    .await?;
    if u64::try_from(used).unwrap_or(0).saturating_add(due.size) > limit {
        let secs = u64::try_from(lifts_in.unwrap_or(60)).unwrap_or(1).max(1);
        return Ok(Tried::Later(secs));
    }
    sqlx::query("UPDATE files SET fetched_at = now() WHERE id = $1")
        .bind(&due.id)
        .execute(&host.db)
        .await?;

    let now = unix_now();
    let proof = FileFetch::sign(
        host.own.now().key(),
        &copy,
        &due.sha256,
        &host.domain,
        &due.from_host,
        now,
    )?;
    let Ok(call) = host.call(&due.from_host, &fetch_path(&due.sha256, copy.as_str())) else {
        return Ok(Tried::Later(backoff_secs(due.attempts)));
    };
    let allowed = Duration::from_secs(TRY_BASE_SECS.saturating_add(due.size / BYTES_PER_SEC));
    let Ok(mut response) = call
        .get()
        .timeout(allowed)
        .header(PROOF_HEADER, proof)
        .send()
        .await
    else {
        return Ok(Tried::Later(backoff_secs(due.attempts)));
    };
    if response.status() != StatusCode::OK {
        return Ok(Tried::Later(backoff_secs(due.attempts)));
    }
    let mut staging = host
        .files
        .blobs
        .staging()
        .await
        .map_err(|_| ApiError::Unavailable)?;
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let whole = staging
                    .size()
                    .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
                if whole > due.size {
                    return Ok(Tried::Failed(REFUSED));
                }
                staging
                    .write(&chunk)
                    .await
                    .map_err(|_| ApiError::Unavailable)?;
            }
            Ok(None) => break,
            Err(_) => return Ok(Tried::Later(backoff_secs(due.attempts))),
        }
    }
    if staging.size() != due.size {
        return Ok(Tried::Later(backoff_secs(due.attempts)));
    }
    let staged = staging.finish().await.map_err(|_| ApiError::Unavailable)?;
    if staged.sha256 != due.sha256 {
        return Ok(Tried::Failed(REFUSED));
    }
    Ok(Tried::Fetched(staged))
}

/// Holds the file's thread, as every change to a thread is counted under its row lock.
async fn hold_thread(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    due: &Due,
) -> Result<bool, sqlx::Error> {
    let held: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM threads WHERE agent = $1 AND id = $2 FOR UPDATE")
            .bind(&due.agent)
            .bind(&due.thread)
            .fetch_optional(&mut **transaction)
            .await?;
    Ok(held.is_some())
}

/// Stores fetched bytes whose hash checked out, and wakes the agent, in one transaction. With no room
/// left under the stored-bytes limits, it's tried again later.
async fn stored(host: &Host, due: &Due, mut staged: store::Staged) -> Result<(), ApiError> {
    let mut storing = database::begin(&host.db).await?;
    if !hold_thread(&mut storing, due).await? {
        return Ok(());
    }
    store::hold(&mut storing, &due.sha256).await?;
    match super::within_storage(&mut storing, host, &due.account, &due.sha256, due.size).await {
        Err(ApiError::Tool(_)) => {
            drop(storing);
            return postpone(host, &due.id, backoff_secs(due.attempts)).await;
        }
        within => within?,
    }
    let marked = sqlx::query(
        "UPDATE files SET state = 'stored', looks_like = $2, next_attempt_at = NULL
         WHERE id = $1 AND state = 'fetching'",
    )
    .bind(&due.id)
    .bind(staged.looks_like)
    .execute(&mut *storing)
    .await?;
    if marked.rows_affected() == 0 {
        return Ok(());
    }
    host.files
        .blobs
        .link(&mut staged)
        .await
        .map_err(|_| ApiError::Unavailable)?;
    threads::changed(&mut storing, &due.agent, &due.thread).await?;
    storing.commit().await?;
    tracing::info!(file = %due.id, from_host = %due.from_host, "fetched a file, checked its hash and stored it");
    Ok(())
}

async fn failed(host: &Host, due: &Due, reason: &'static str) -> Result<(), ApiError> {
    let mut failing = database::begin(&host.db).await?;
    if !hold_thread(&mut failing, due).await? {
        return Ok(());
    }
    let marked = sqlx::query(
        "UPDATE files SET state = $2, failure = $3, next_attempt_at = NULL
         WHERE id = $1 AND state = 'fetching'",
    )
    .bind(&due.id)
    .bind(FAILED)
    .bind(reason)
    .execute(&mut *failing)
    .await?;
    if marked.rows_affected() > 0 {
        threads::changed(&mut failing, &due.agent, &due.thread).await?;
    }
    failing.commit().await?;
    tracing::info!(file = %due.id, from_host = %due.from_host, reason, "a file's fetch failed for good");
    Ok(())
}

async fn postpone(host: &Host, id: &str, secs: u64) -> Result<(), ApiError> {
    sqlx::query(
        "UPDATE files SET next_attempt_at = now() + make_interval(secs => $2::double precision)
         WHERE id = $1 AND state = 'fetching'",
    )
    .bind(id)
    .bind(i64::try_from(secs).unwrap_or(i64::MAX))
    .execute(&host.db)
    .await?;
    Ok(())
}
