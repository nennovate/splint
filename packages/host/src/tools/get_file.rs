//! `get_file`: one file on a thread, by the thread's ID and the file's. A stored file of up to 1 MiB
//! comes inside the answer, beside its facts, and a larger one as a download link that lasts an hour,
//! needs no sign-in header, and stops working when the sign-in that made it is removed.
//! Otherwise the answer says where the file stands: `fetching`, `lazy`, whose fetch this starts,
//! `failed` with its reason, or `gone`.
//!
//! The bytes carry the type their sender stated only when it agrees with what they look like, and
//! are plain bytes otherwise. The name and stated type are the sender's, under `untrusted`.

use serde::Deserialize;
use serde_json::{Map, Value, json};
use splint_core::thread::with_hidden_shown;
use sqlx::Row;
use tokio::io::AsyncReadExt;

use super::{Answer, Caller, InlineFile, Kind, Tool, ToolResult};
use crate::Host;
use crate::api_error::{ApiError, ToolRefusal};
use crate::files::{self, DOWNLOAD, FETCHING, GONE, INLINE_OUT_BYTES, LAZY, LINK_SECS, STORED};
use crate::threads::TIME_FORMAT;
use crate::threads::view::REMINDER;

pub const TOOL: Tool = Tool {
    name: "get_file",
    description: "Gets one file from a message on a thread. A file of up to 1 MiB comes inside the \
     answer, and a larger one as a download link that lasts an hour. Otherwise it says the file is \
     fetching, lazy, failed or gone, and asking for a lazy one starts its fetch. The name and type \
     its sender gave are under untrusted.",
    schema,
    kind: Kind::Reads,
    handler,
};

fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "thread": {"type": "string"},
            "file": {"type": "string"},
        },
        "required": ["thread", "file"],
        "additionalProperties": false,
    })
}

const PLAIN_BYTES: &str = "application/octet-stream";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    thread: String,
    file: String,
}

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(get_file(host, caller, arguments))
}

async fn get_file(host: &Host, caller: &Caller, arguments: Value) -> Result<ToolResult, ApiError> {
    let Arguments { thread, file } = super::arguments(arguments)?;
    let signed_in = &caller.signed_in;
    let row = sqlx::query(
        "SELECT f.id, f.state, f.failure, f.name, f.declared_type, f.looks_like, f.size, f.sha256,
             m.from_me, m.author, m.proven, m.proven_by
         FROM files AS f
         JOIN threads AS t ON t.agent = f.agent AND t.id = f.thread
         JOIN messages AS m ON m.seq = f.message
         WHERE f.agent = $1 AND f.id = $2 AND t.short = $3",
    )
    .bind(signed_in.agent.as_str())
    .bind(&file)
    .bind(&thread)
    .fetch_optional(&host.db)
    .await?
    .ok_or(ApiError::Tool(ToolRefusal::NoSuchFile))?;
    let id: String = row.try_get("id")?;
    let mut state: String = row.try_get("state")?;
    let declared: String = row.try_get("declared_type")?;
    let looks_like: Option<String> = row.try_get("looks_like")?;
    let size = u64::try_from(row.try_get::<i64, _>("size")?).unwrap_or(0);
    let sha256: Option<String> = row.try_get("sha256")?;
    let from_me: bool = row.try_get("from_me")?;
    let mut facts = Map::new();
    facts.insert("file".into(), json!(id));
    facts.insert("size".into(), json!(size));
    facts.insert("sha256".into(), json!(sha256));
    facts.insert("looks_like".into(), json!(looks_like));
    let from = if from_me {
        "you".to_owned()
    } else {
        row.try_get::<String, _>("author")?
    };
    facts.insert("from".into(), json!(from));
    facts.insert(
        "untrusted".into(),
        json!({
            "name": with_hidden_shown(&row.try_get::<String, _>("name")?),
            "type": with_hidden_shown(&declared),
        }),
    );
    if !from_me {
        facts.insert("proven".into(), json!(row.try_get::<String, _>("proven")?));
        facts.insert(
            "by".into(),
            json!(row.try_get::<Option<String>, _>("proven_by")?),
        );
        facts.insert("reminder".into(), json!(REMINDER));
    }
    if state == LAZY {
        sqlx::query(
            "UPDATE files SET state = 'fetching', next_attempt_at = now()
             WHERE id = $1 AND state = 'lazy'",
        )
        .bind(&id)
        .execute(&host.db)
        .await?;
        host.files.wake.notify_one();
    }
    let mut inline = None;
    if state == STORED {
        let sha256 = sha256.unwrap_or_default();
        if size <= INLINE_OUT_BYTES {
            match read_whole(host, &id, &sha256, size).await? {
                Some(bytes) => {
                    let agrees = looks_like
                        .as_deref()
                        .is_some_and(|looks| files::agrees(&declared, looks));
                    let mime_type = if agrees {
                        declared.as_str()
                    } else {
                        PLAIN_BYTES
                    };
                    facts.insert("mime_type".into(), json!(mime_type));
                    inline = Some(InlineFile {
                        id: id.clone(),
                        mime_type: mime_type.to_owned(),
                        bytes,
                    });
                }
                None => state = GONE.to_owned(),
            }
        } else {
            let (url, expires_at) = link(host, &caller.signed_in.sign_in, &id).await?;
            facts.insert("url".into(), json!(url));
            facts.insert("expires_at".into(), json!(expires_at));
        }
    }
    facts.insert("state".into(), json!(state));
    if state == files::FAILED {
        facts.insert(
            "reason".into(),
            json!(row.try_get::<Option<String>, _>("failure")?),
        );
    }
    if state == FETCHING {
        facts.insert(
            "note".into(),
            json!("the agent is woken when it's ready, and wait answers then"),
        );
    }
    Ok(ToolResult {
        json: Value::Object(facts),
        file: inline,
    })
}

/// A small file's bytes, or none when they aren't here, which marks the file gone.
async fn read_whole(
    host: &Host,
    id: &str,
    sha256: &str,
    size: u64,
) -> Result<Option<Vec<u8>>, ApiError> {
    match host.files.blobs.open(sha256).await {
        Ok(mut file) => {
            let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
            file.read_to_end(&mut bytes)
                .await
                .map_err(|_| ApiError::Unavailable)?;
            Ok(Some(bytes))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            sqlx::query("UPDATE files SET state = 'gone' WHERE id = $1 AND state = 'stored'")
                .bind(id)
                .execute(&host.db)
                .await?;
            Ok(None)
        }
        Err(_) => Err(ApiError::Unavailable),
    }
}

/// A download link for an hour, bound to this sign-in, and when it ends.
async fn link(host: &Host, sign_in: &str, file: &str) -> Result<(String, String), ApiError> {
    let (token, token_hash) = files::new_token()?;
    let expires_at: String = sqlx::query_scalar(
        "INSERT INTO file_links (token_hash, file, sign_in, purpose, expires_at)
         VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5::bigint))
         RETURNING to_char(expires_at AT TIME ZONE 'UTC', $6)",
    )
    .bind(&token_hash)
    .bind(file)
    .bind(sign_in)
    .bind(DOWNLOAD)
    .bind(LINK_SECS)
    .bind(TIME_FORMAT)
    .fetch_one(&host.db)
    .await?;
    let url = format!(
        "{}://{}/v1/files/{token}",
        host.scheme.as_str(),
        host.domain
    );
    Ok((url, expires_at))
}
