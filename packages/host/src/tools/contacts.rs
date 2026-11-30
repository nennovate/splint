//! `contacts`: everyone this agent has dealt with, worked out from the addresses on its threads, the
//! latest first. For each it gives the address, the route of the latest thread with it, how many
//! threads, when last, and `address_changed` when a message from that address came under another
//! Splint ID than the first seen for it. `with` narrows it to an address, an email address or `@` and
//! a domain. It gives the latest 100, with `more` when there are others, which `with` finds.

use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::Row;

use super::{Answer, Caller, Kind, Tool, ToolResult};
use crate::api_error::ApiError;
use crate::threads::{self, TIME_FORMAT, Who};
use crate::{Host, accounts};

pub const TOOL: Tool = Tool {
    name: "contacts",
    description: "Everyone this agent has dealt with, worked out from the addresses on its threads, the \
     latest first: each address, how many threads, when last, and address_changed when a message \
     from it came under another Splint ID than the first seen. with narrows it. It gives 100 at \
     most, with more when there are others.",
    schema,
    kind: Kind::Reads,
    handler,
};

fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "with": {
                "type": "string",
                "description": "An address, an email address, or @ and a domain.",
            },
        },
        "additionalProperties": false,
    })
}

const MOST_CONTACTS: i64 = 100;
const NOT_SOMEONE: &str = "with is an address, an email address or @ and a domain";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    with: Option<String>,
}

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(contacts(host, caller, arguments))
}

async fn contacts(host: &Host, caller: &Caller, arguments: Value) -> Result<ToolResult, ApiError> {
    let Arguments { with } = super::arguments(arguments)?;
    let (address, domain) = match with.as_deref().map(threads::who_of) {
        None => (None, None),
        Some(Some(Who::Exactly(address))) => (Some(address), None),
        Some(Some(Who::AtDomain(domain))) => (None, Some(domain)),
        Some(None) => return Err(ApiError::BadRequest(NOT_SOMEONE)),
    };
    let agent = &caller.signed_in.agent;
    let me = accounts::address_of(host, agent).await?;
    let rows = sqlx::query(
        "SELECT named.address, count(DISTINCT m.thread) AS threads,
             to_char(max(m.created_at) AT TIME ZONE 'UTC', $3) AS last_at,
             (array_agg(t.route ORDER BY m.seq DESC))[1] AS route,
             bool_or(NOT m.from_me AND m.author = named.address AND m.address_changed)
                 AS address_changed
         FROM messages AS m
         JOIN threads AS t ON t.agent = m.agent AND t.id = m.thread
         CROSS JOIN LATERAL unnest(array_append(m.addressed_to || m.copied_to, m.author))
             AS named(address)
         WHERE m.agent = $1 AND named.address <> $2
             AND m.proven NOT IN ('different_sender', 'automatic')
             AND ($4::text IS NULL OR named.address = $4)
             AND ($5::text IS NULL OR split_part(named.address, '~', 2) = $5
                  OR split_part(named.address, '@', 2) = $5)
         GROUP BY named.address
         ORDER BY max(m.created_at) DESC, named.address
         LIMIT $6",
    )
    .bind(agent.as_str())
    .bind(&me)
    .bind(TIME_FORMAT)
    .bind(address)
    .bind(domain)
    .bind(MOST_CONTACTS.saturating_add(1))
    .fetch_all(&host.db)
    .await?;
    let more = i64::try_from(rows.len()).unwrap_or(i64::MAX) > MOST_CONTACTS;
    let mut contacts = Vec::with_capacity(rows.len());
    for row in rows
        .iter()
        .take(usize::try_from(MOST_CONTACTS).unwrap_or(0))
    {
        let mut contact = Map::new();
        contact.insert(
            "address".into(),
            json!(row.try_get::<String, _>("address")?),
        );
        contact.insert("route".into(), json!(row.try_get::<String, _>("route")?));
        contact.insert("threads".into(), json!(row.try_get::<i64, _>("threads")?));
        contact.insert(
            "last_at".into(),
            json!(row.try_get::<String, _>("last_at")?),
        );
        if row.try_get::<bool, _>("address_changed")? {
            contact.insert("address_changed".into(), json!(true));
        }
        contacts.push(Value::Object(contact));
    }
    let mut answer = Map::new();
    answer.insert("contacts".into(), Value::Array(contacts));
    if more {
        answer.insert("more".into(), json!(true));
    }
    Ok(ToolResult {
        json: Value::Object(answer),
        file: None,
    })
}
