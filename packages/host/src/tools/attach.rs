//! `attach`: stages a file for a message, by its name, stated type and size. It answers with the file's
//! ID and an address to upload its bytes to with an HTTP PUT, which needs no sign-in header and works
//! for 24 hours while the sign-in that made it stays. Once the PUT has stored it, `send` names it as
//! `{file}`. A file nobody sends is deleted after 24 hours.

use serde::Deserialize;
use serde_json::{Value, json};

use super::{Answer, Caller, Kind, Tool, ToolResult};
use crate::Host;
use crate::api_error::{ApiError, ToolRefusal};
use crate::files::{self, KEEP_STAGED_SECS, UPLOAD, UPLOADING};
use crate::threads::{self, TIME_FORMAT};

pub const TOOL: Tool = Tool {
    name: "attach",
    description: "Stages a file to send that's too large to give in the call, by its name, its \
     type and its size in bytes. It answers with the file's ID and an upload_url to PUT its bytes \
     to within 24 hours. send then names it as {file}.",
    schema,
    kind: Kind::Organizes,
    handler,
};

fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "name": {"type": "string"},
            "type": {"type": "string", "description": "Its type, such as application/pdf."},
            "size": {"type": "integer", "minimum": 0},
        },
        "required": ["name", "type", "size"],
        "additionalProperties": false,
    })
}

const NOT_A_FILE: &str = "a file's name is 1 to 255 characters with no / or \\ or line break, and \
     its type 1 to 127 printable ASCII characters, such as application/pdf";
const TOO_MANY_STAGED: &str = "this agent has as many files staged and not yet uploaded as it may";
/// Staged files one agent may have waiting for their bytes at once.
const MOST_UPLOADING: i64 = 100;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    name: String,
    r#type: String,
    size: u64,
}

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(attach(host, caller, arguments))
}

async fn attach(host: &Host, caller: &Caller, arguments: Value) -> Result<ToolResult, ApiError> {
    let Arguments { name, r#type, size } = super::arguments(arguments)?;
    if !splint_core::thread::name_and_type_fit(&name, &r#type) {
        return Err(ApiError::BadRequest(NOT_A_FILE));
    }
    let most = files::most_bytes(host);
    if size > most {
        return Err(ApiError::Tool(ToolRefusal::TooLarge { most }));
    }
    let signed_in = &caller.signed_in;
    let id = threads::new_short()?;
    let (token, token_hash) = files::new_token()?;
    let mut staging = crate::database::begin(&host.db).await?;
    let waiting: i64 =
        sqlx::query_scalar("SELECT count(*) FROM files WHERE agent = $1 AND state = 'uploading'")
            .bind(signed_in.agent.as_str())
            .fetch_one(&mut *staging)
            .await?;
    if waiting >= MOST_UPLOADING {
        return Err(ApiError::TooMany(TOO_MANY_STAGED));
    }
    sqlx::query(
        "INSERT INTO files (id, agent, account, name, declared_type, size, state)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&id)
    .bind(signed_in.agent.as_str())
    .bind(&signed_in.account)
    .bind(&name)
    .bind(&r#type)
    .bind(i64::try_from(size).unwrap_or(i64::MAX))
    .bind(UPLOADING)
    .execute(&mut *staging)
    .await?;
    let expires_at: String = sqlx::query_scalar(
        "INSERT INTO file_links (token_hash, file, sign_in, purpose, expires_at)
         VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5::bigint))
         RETURNING to_char(expires_at AT TIME ZONE 'UTC', $6)",
    )
    .bind(&token_hash)
    .bind(&id)
    .bind(&signed_in.sign_in)
    .bind(UPLOAD)
    .bind(KEEP_STAGED_SECS)
    .bind(TIME_FORMAT)
    .fetch_one(&mut *staging)
    .await?;
    staging.commit().await?;
    Ok(ToolResult {
        json: json!({
            "file": id,
            "upload_url": format!("{}://{}/v1/uploads/{token}", host.scheme.as_str(), host.domain),
            "expires_at": expires_at,
        }),
        file: None,
    })
}
