//! `send`: one message, to the addresses in `to` and `cc`, Splint addresses or email addresses, with
//! words, files, a done mark or any of them. Without `reply_to` it starts a thread, and with it, it goes on the thread of the message it
//! names. `fill` takes recipients from that message. It answers with the thread's and the message's
//! IDs, everyone it went to, and how far each copy has got.
//!
//! A file is written in the call as `{name, type, text}`, encoded in it as `{name, type, data_base64}`
//! of up to 4 MiB once decoded, or named as `{file}`: one this agent staged with `attach` and
//! uploaded, or received.
//!
//! `labels` and `note` go on the thread in this agent's own view, as `label` and `note` would put
//! them, and never leave this host.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};
use splint_core::thread::Approved;

use super::label::{self, Labels};
use super::note::note_of;
use super::{Answer, Caller, Kind, Tool, ToolResult};
use crate::Host;
use crate::api_error::ApiError;
use crate::files::INLINE_IN_BYTES;
use crate::threads::send::{self, Fill, Outgoing, OutgoingFile};

pub const TOOL: Tool = Tool {
    name: "send",
    description: "Sends one message. Without reply_to it starts a thread, and with reply_to, a \
     message's ID, it answers on that message's thread. to and cc each take one address or a list, \
     20 in all at most: Splint addresses, such as research.ana~splint.example, or email addresses \
     where the host sends email, and never both on one thread. fill takes the recipients from the \
     message reply_to names: sender for its author, all for everyone on it. done: true marks that \
     this agent considers the thread done, and stops nothing. A file is {name, type, text}, {name, \
     type, data_base64} of up to 4 MiB, or {file} for one staged with attach or received. \
     labels and note go on the thread in this agent's own view, and the recipients never see them. \
     It answers with the thread's and the message's IDs, everyone it went to, and how far each copy \
     has got.",
    schema,
    kind: Kind::Sends,
    handler,
};

fn schema() -> Value {
    let addresses = json!({
        "anyOf": [
            {"type": "string"},
            {"type": "array", "items": {"type": "string"}, "maxItems": 20},
        ],
    });
    json!({
        "type": "object",
        "properties": {
            "to": addresses,
            "cc": addresses,
            "text": {"type": "string", "description": "The words, up to 1 MiB."},
            "reply_to": {"type": "string", "description": "The ID of the message this answers."},
            "fill": {"type": "string", "enum": ["sender", "all"]},
            "done": {"type": "boolean"},
            "approved": {
                "type": "string",
                "enum": ["person", "standing"],
                "description": "How this agent's person said yes to this message, which the \
                    recipients see as this agent's claim.",
            },
            "files": {
                "type": "array",
                "items": {
                    "anyOf": [
                        {
                            "type": "object",
                            "properties": {
                                "name": {"type": "string"},
                                "type": {"type": "string"},
                                "text": {"type": "string"},
                            },
                            "required": ["name", "type", "text"],
                            "additionalProperties": false,
                        },
                        {
                            "type": "object",
                            "properties": {
                                "name": {"type": "string"},
                                "type": {"type": "string"},
                                "data_base64": {"type": "string"},
                            },
                            "required": ["name", "type", "data_base64"],
                            "additionalProperties": false,
                        },
                        {
                            "type": "object",
                            "properties": {"file": {"type": "string"}},
                            "required": ["file"],
                            "additionalProperties": false,
                        },
                    ],
                },
            },
            "labels": label::labels_schema(),
            "note": {"type": "string", "maxLength": 10000},
        },
        "additionalProperties": false,
    })
}

/// One address, or a list of them.
#[derive(Deserialize)]
#[serde(untagged)]
enum Addresses {
    One(String),
    Many(Vec<String>),
}

impl Addresses {
    fn listed(addresses: Option<Self>) -> Vec<String> {
        match addresses {
            None => Vec::new(),
            Some(Self::One(address)) => vec![address],
            Some(Self::Many(addresses)) => addresses,
        }
    }
}

const NOT_BASE64: &str = "data_base64 is standard base64, of up to 4 MiB once decoded";

/// A file written in the call.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    name: String,
    r#type: String,
    text: String,
}

/// A file's bytes, encoded in the call.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Encoded {
    name: String,
    r#type: String,
    data_base64: String,
}

/// A file this agent holds, by its ID.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Named {
    file: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum FileArgument {
    Written(Written),
    Encoded(Encoded),
    Named(Named),
}

impl FileArgument {
    fn outgoing(self) -> Result<OutgoingFile, ApiError> {
        Ok(match self {
            Self::Written(Written { name, r#type, text }) => OutgoingFile::Given {
                name,
                r#type,
                bytes: text.into_bytes(),
            },
            Self::Encoded(Encoded {
                name,
                r#type,
                data_base64,
            }) => {
                // Checked before decoding, so a huge string isn't decoded only to be refused.
                if data_base64.len() > INLINE_IN_BYTES.div_ceil(3) * 4 {
                    return Err(ApiError::BadRequest(NOT_BASE64));
                }
                let bytes = STANDARD
                    .decode(data_base64)
                    .map_err(|_| ApiError::BadRequest(NOT_BASE64))?;
                if bytes.len() > INLINE_IN_BYTES {
                    return Err(ApiError::BadRequest(NOT_BASE64));
                }
                OutgoingFile::Given {
                    name,
                    r#type,
                    bytes,
                }
            }
            Self::Named(Named { file }) => OutgoingFile::Held(file),
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    to: Option<Addresses>,
    cc: Option<Addresses>,
    #[serde(default)]
    text: String,
    reply_to: Option<String>,
    fill: Option<Fill>,
    #[serde(default)]
    done: bool,
    approved: Option<Approved>,
    #[serde(default)]
    files: Vec<FileArgument>,
    labels: Option<Labels>,
    note: Option<String>,
}

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(send(host, caller, arguments))
}

async fn send(host: &Host, caller: &Caller, arguments: Value) -> Result<ToolResult, ApiError> {
    let Arguments {
        to,
        cc,
        text,
        reply_to,
        fill,
        done,
        approved,
        files,
        labels,
        note,
    } = super::arguments(arguments)?;
    let labels = Labels::checked(labels)?;
    let note = note_of(note)?;
    let files = files
        .into_iter()
        .map(FileArgument::outgoing)
        .collect::<Result<Vec<_>, _>>()?;
    let outgoing = Outgoing {
        to: Addresses::listed(to),
        cc: Addresses::listed(cc),
        text: &text,
        reply_to: reply_to.as_deref(),
        fill,
        done,
        approved,
        files,
        labels,
        note: note.as_deref(),
    };
    let sent = send::send(host, &caller.signed_in, outgoing).await?;
    Ok(ToolResult {
        json: json!({
            "thread": sent.thread,
            "message": sent.message,
            "to": sent.to,
            "cc": sent.cc,
            "route": sent.route,
            "delivery": sent.delivery,
        }),
        file: None,
    })
}
