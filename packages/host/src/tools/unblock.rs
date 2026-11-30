//! `unblock`: removes one of the account's blocks, by what it names, or with `new_senders: true` turns
//! contacts only off. Either widens who can reach every agent of the account, so an app should ask the
//! person first. It answers as `block` does, and removing a block that isn't there changes nothing.

use serde_json::Value;

use super::block::{self, Named};
use super::{Answer, Caller, Kind, Tool, ToolResult};
use crate::Host;
use crate::api_error::ApiError;

pub const TOOL: Tool = Tool {
    name: "unblock",
    description: "Removes one of the account's blocks, named as block names it, or with \
     new_senders: true lets senders the account doesn't know through again. Either widens who can \
     reach every agent of this account. It answers as block does.",
    schema,
    kind: Kind::Widens,
    handler,
};

fn schema() -> Value {
    block::named_schema()
}

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(unblock(host, caller, arguments))
}

async fn unblock(host: &Host, caller: &Caller, arguments: Value) -> Result<ToolResult, ApiError> {
    let account = caller.signed_in.account.as_str();
    match block::named(arguments)? {
        Named::NewSenders => {
            sqlx::query("UPDATE accounts SET contacts_only = FALSE WHERE id = $1")
                .bind(account)
                .execute(&host.db)
                .await?;
        }
        Named::Block(kind, value) => {
            sqlx::query("DELETE FROM blocks WHERE account = $1 AND kind = $2 AND value = $3")
                .bind(account)
                .bind(kind)
                .bind(&value)
                .execute(&host.db)
                .await?;
        }
    }
    block::settings(host, account).await
}
