//! `rules`: adds or removes one of the rules this agent's host applies as each message from someone
//! else arrives, even while the agent isn't running, and answers with the agent's rules. With neither,
//! it only lists them.
//!
//! `add` takes one match, `from` (an address, an email address or `@` and a domain) or `words` (one
//! word, in any case), and one action or both: `label`, and `archive: true`. Every rule that matches
//! applies, so their order changes nothing. `remove` takes a rule's ID. A label such as `flagged`
//! serves as a flag. Rules never leave this host.

use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{Answer, Caller, Tool, ToolResult};
use crate::Host;
use crate::api_error::ApiError;
use crate::threads::rules::{self, Kind};
use crate::threads::{self, Who};

pub const TOOL: Tool = Tool {
    name: "rules",
    description: "Adds or removes a rule this agent's host applies to each message from someone else as it \
     arrives, and answers with the agent's rules. With neither add nor remove it only lists them. \
     A rule matches on one of from or words, one whole word, and then puts a label on the thread, \
     archives it, or both. remove takes a rule's ID. A rule never stops a message.",
    schema,
    kind: super::Kind::Organizes,
    handler,
};

fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "add": {
                "type": "object",
                "properties": {
                    "from": {
                        "type": "string",
                        "description": "An address, an email address, or @ and a domain.",
                    },
                    "words": {"type": "string", "maxLength": MOST_WORD_CHARS},
                    "label": {"type": "string"},
                    "archive": {"type": "boolean"},
                },
                "additionalProperties": false,
            },
            "remove": {"type": "string", "description": "A rule's ID."},
        },
        "additionalProperties": false,
    })
}

/// The longest word a rule matches.
const MOST_WORD_CHARS: usize = 64;

const ADD_OR_REMOVE: &str = "rules takes add or remove, or neither to list the rules";
const ONE_MATCH: &str = "a rule matches on one of from or words, and then labels, archives or both";
const NOT_SOMEONE: &str = "from is an address, an email address or @ and a domain";
const NOT_A_WORD: &str = "words is one word of up to 64 letters and digits";
const NOT_A_LABEL: &str = "a label is 1 to 40 characters, with no spaces";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Adding {
    from: Option<String>,
    words: Option<String>,
    label: Option<String>,
    #[serde(default)]
    archive: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    add: Option<Adding>,
    remove: Option<String>,
}

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(rules(host, caller, arguments))
}

/// A word as a rule keeps it, lowercase a letter at a time, as it's matched.
fn word_of(typed: &str) -> Option<String> {
    let fits = (1..=MOST_WORD_CHARS).contains(&typed.chars().count())
        && typed.chars().all(char::is_alphanumeric);
    fits.then(|| typed.chars().flat_map(char::to_lowercase).collect())
}

async fn rules(host: &Host, caller: &Caller, arguments: Value) -> Result<ToolResult, ApiError> {
    let Arguments { add, remove } = super::arguments(arguments)?;
    let agent = caller.signed_in.agent.as_str();
    match (add, remove) {
        (Some(_), Some(_)) => return Err(ApiError::BadRequest(ADD_OR_REMOVE)),
        (Some(adding), None) => {
            let (kind, value) = match (adding.from, adding.words) {
                (Some(from), None) => match threads::who_of(&from) {
                    Some(Who::Exactly(address)) => (Kind::From, address),
                    Some(Who::AtDomain(domain)) => (Kind::From, format!("@{domain}")),
                    None => return Err(ApiError::BadRequest(NOT_SOMEONE)),
                },
                (None, Some(words)) => (
                    Kind::Words,
                    word_of(&words).ok_or(ApiError::BadRequest(NOT_A_WORD))?,
                ),
                _ => return Err(ApiError::BadRequest(ONE_MATCH)),
            };
            let label = adding
                .label
                .map(|label| threads::label_of(&label).ok_or(ApiError::BadRequest(NOT_A_LABEL)))
                .transpose()?;
            if label.is_none() && !adding.archive {
                return Err(ApiError::BadRequest(ONE_MATCH));
            }
            rules::add(
                &host.db,
                agent,
                kind,
                &value,
                label.as_deref(),
                adding.archive,
            )
            .await?;
        }
        (None, Some(id)) => rules::remove(&host.db, agent, &id).await?,
        (None, None) => {}
    }
    let listed: Vec<Value> = rules::listed(&host.db, agent)
        .await?
        .into_iter()
        .map(|rule| {
            let mut shown = Map::new();
            shown.insert("rule".into(), json!(rule.id));
            shown.insert(rule.kind.word().into(), json!(rule.value));
            if let Some(label) = rule.label {
                shown.insert("label".into(), json!(label));
            }
            if rule.archive {
                shown.insert("archive".into(), json!(true));
            }
            Value::Object(shown)
        })
        .collect();
    Ok(ToolResult {
        json: json!({ "rules": listed }),
        file: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bug caught: a rule's word kept in a case it's never matched in, so it matches nothing, or a
    /// phrase or punctuation taken as one word, which no word in a message can equal.
    #[test]
    fn a_rule_takes_one_word_and_keeps_it_as_it_is_matched() {
        assert_eq!(word_of("Invoice").as_deref(), Some("invoice"));
        assert_eq!(word_of("ΣΟΦΊΑ").as_deref(), Some("σοφία"));
        for refused in ["", "two words", "invoice:", "e-mail", &"a".repeat(65)] {
            assert_eq!(word_of(refused), None, "{refused}");
        }
    }
}
