//! `block`: refuses one sender for every agent of the account, by an address, an email address, a
//! domain, or every caller over A2A, or with `new_senders: true` turns on contacts only, which refuses
//! everyone the account doesn't know. A refused sender reads `not_accepted` either way. It answers with
//! the account's blocks and whether it takes only its contacts. `unblock` takes the same arguments.
//!
//! An email block, or a domain block, refuses mail from that From to a thread's reply address. A2A
//! blocks are kept now and refuse once that route is built. Each block and the setting change only
//! who may reach the account, and nothing anyone else sees.

use serde::Deserialize;
use serde_json::{Value, json};
use splint_core::{canonical_address, canonical_domain};

use super::{Answer, Caller, Kind, Tool, ToolResult};
use crate::Host;
use crate::accounts;
use crate::api_error::ApiError;

pub const TOOL: Tool = Tool {
    name: "block",
    description: "Refuses one sender for every agent of this account: an address, an email \
     address, a domain, or a2a: true for every caller over A2A. new_senders: true lets only \
     senders the account knows through. Give one of these. A refused sender reads not_accepted. It \
     answers with the account's blocks and whether it takes only its contacts.",
    schema,
    kind: Kind::Organizes,
    handler,
};

fn schema() -> Value {
    named_schema()
}

const BLOCKS_A2A: &str = "a2a";
/// The most blocks one account keeps. A domain covers many senders at once. Provisional.
const MAX_BLOCKS: i64 = 1000;

const ONE_OF: &str = "block and unblock take one of address, email, domain, a2a: true or \
     new_senders: true";
const NOT_AN_ADDRESS: &str = "address is a Splint address, such as research.ana~splint.example";
const NOT_AN_EMAIL: &str = "email is an email address, such as ana@example.com";
const NOT_A_DOMAIN: &str = "domain is a domain, such as example.com or @example.com";
const TOO_MANY_BLOCKS: &str = "this account has as many blocks as a host keeps for one: unblock \
     some, or block a domain instead";

/// What `block` and `unblock` name.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    address: Option<String>,
    email: Option<String>,
    domain: Option<String>,
    #[serde(default)]
    a2a: bool,
    #[serde(default)]
    new_senders: bool,
}

/// What `block` and `unblock` take, one of which is given.
pub(super) fn named_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "address": {
                "type": "string",
                "description": "A Splint address, such as research.ana~splint.example.",
            },
            "email": {"type": "string"},
            "domain": {
                "type": "string",
                "description": "Such as example.com, for every address there.",
            },
            "a2a": {"type": "boolean"},
            "new_senders": {"type": "boolean"},
        },
        "additionalProperties": false,
    })
}

/// One thing `block` and `unblock` act on.
pub(super) enum Named {
    /// A block, by its kind and what it names in its one spelling.
    Block(&'static str, String),
    /// Contacts only.
    NewSenders,
}

/// The one thing the arguments name, in its one spelling.
pub(super) fn named(arguments: Value) -> Result<Named, ApiError> {
    let Arguments {
        address,
        email,
        domain,
        a2a,
        new_senders,
    } = super::arguments(arguments)?;
    let given = [
        address.is_some(),
        email.is_some(),
        domain.is_some(),
        a2a,
        new_senders,
    ];
    if given.iter().filter(|given| **given).count() != 1 {
        return Err(ApiError::BadRequest(ONE_OF));
    }
    if let Some(address) = address {
        let address = canonical_address(&address)
            .ok()
            .filter(|address| !address.contains('@'))
            .ok_or(ApiError::BadRequest(NOT_AN_ADDRESS))?;
        return Ok(Named::Block(crate::threads::BLOCKS_ADDRESS, address));
    }
    if let Some(email) = email {
        let email = accounts::email_of(&email).ok_or(ApiError::BadRequest(NOT_AN_EMAIL))?;
        return Ok(Named::Block(crate::threads::BLOCKS_EMAIL, email));
    }
    if let Some(domain) = domain {
        let typed = domain.strip_prefix('@').unwrap_or(&domain);
        let domain = canonical_domain(typed).map_err(|_| ApiError::BadRequest(NOT_A_DOMAIN))?;
        return Ok(Named::Block(crate::threads::BLOCKS_DOMAIN, domain));
    }
    if a2a {
        return Ok(Named::Block(BLOCKS_A2A, String::new()));
    }
    Ok(Named::NewSenders)
}

/// The account's blocks, oldest first, and whether it takes only its contacts.
pub(super) async fn settings(host: &Host, account: &str) -> Result<ToolResult, ApiError> {
    let blocks: Vec<(String, String)> = sqlx::query_as(
        "SELECT kind, value FROM blocks WHERE account = $1 ORDER BY created_at, kind, value",
    )
    .bind(account)
    .fetch_all(&host.db)
    .await?;
    let contacts_only: bool =
        sqlx::query_scalar("SELECT contacts_only FROM accounts WHERE id = $1")
            .bind(account)
            .fetch_optional(&host.db)
            .await?
            .ok_or(ApiError::Unauthorized)?;
    let blocks: Vec<Value> = blocks
        .into_iter()
        .map(|(kind, value)| {
            if kind == BLOCKS_A2A {
                json!({ "a2a": true })
            } else {
                json!({ kind: value })
            }
        })
        .collect();
    Ok(ToolResult {
        json: json!({ "blocks": blocks, "contacts_only": contacts_only }),
        file: None,
    })
}

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(block(host, caller, arguments))
}

async fn block(host: &Host, caller: &Caller, arguments: Value) -> Result<ToolResult, ApiError> {
    let account = caller.signed_in.account.as_str();
    match named(arguments)? {
        Named::NewSenders => {
            sqlx::query("UPDATE accounts SET contacts_only = TRUE WHERE id = $1")
                .bind(account)
                .execute(&host.db)
                .await?;
        }
        Named::Block(kind, value) => {
            // Counted and added in one statement, and a block already there is left as it is.
            let added = sqlx::query(
                "INSERT INTO blocks (account, kind, value)
                 SELECT $1, $2, $3 WHERE (SELECT count(*) FROM blocks WHERE account = $1) < $4
                 ON CONFLICT DO NOTHING",
            )
            .bind(account)
            .bind(kind)
            .bind(&value)
            .bind(MAX_BLOCKS)
            .execute(&host.db)
            .await?;
            if added.rows_affected() == 0 {
                let there: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM blocks
                                    WHERE account = $1 AND kind = $2 AND value = $3)",
                )
                .bind(account)
                .bind(kind)
                .bind(&value)
                .fetch_one(&host.db)
                .await?;
                if !there {
                    return Err(ApiError::TooMany(TOO_MANY_BLOCKS));
                }
            }
        }
    }
    settings(host, account).await
}
