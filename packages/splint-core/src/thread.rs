//! A request between accounts: a thread of signed messages.
//!
//! Every message is an unsealed envelope, and its body is a [`Body`]. What a message carries is words,
//! files or both, with nothing to mark what they're meant as: the agents reading them tell. Either side
//! may close the thread, and a closed thread stays closed. The answerer's host also sends receipts,
//! each naming messages of the asker's that its agent has picked up.
//!
//! Messages stand alone, none pointing to or relying on another, so nothing numbers them. Who has
//! closed the thread is all the two hosts must agree on, and each gets it from the set of closes it
//! holds. Anything else, such as whose turn it is, each host works out alone from its own copy, in
//! [`word`]. See "Requests between accounts (v1)" in `docs/protocol.md`.

use serde::{Deserialize, Serialize};

use crate::identity::is_sha256_hex;
use crate::jws::MAX_ENVELOPE_LEN;
use crate::{Error, MessageId, parse_address};

/// The most a body can be, in bytes of UTF-8, measured on what is signed.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
/// The most files one message can name.
pub const MAX_FILES: usize = 100;
/// The largest file a message can name, in bytes.
pub const MAX_FILE_BYTES: u64 = 100 * 1024 * 1024;
/// The most messages one receipt can name.
pub const MAX_PICKED_UP: usize = 1_000;

const MAX_NAME_CHARS: usize = 255;
const MAX_TYPE_CHARS: usize = 127;

// Why a body of MAX_BODY_BYTES fits an envelope. Being JSON, a body has no raw control character
// left to escape, so writing it into the payload's `body` string adds at most one backslash a byte,
// before each `"` and `\`, which at most doubles it. The payload's other fields need under 1 KiB and
// are allowed 64 KiB here, base64 then adds a third, and the header, the two dots and the signature
// need under 200 bytes and are allowed 8 KiB.
const _: () = assert!((2 * MAX_BODY_BYTES + 64 * 1024) * 4 / 3 + 8 * 1024 < MAX_ENVELOPE_LEN);

/// One message's body, or a receipt's. Which fields it may have depends on its [`Shape`].
///
/// Bytes become a body only through [`Body::parse`], and a body becomes bytes only through
/// [`Body::encode`], so nothing reads or writes one past their checks. Neither of these compiles:
///
/// ```compile_fail
/// let body: splint_core::thread::Body = serde_json::from_str("{}").unwrap();
/// ```
///
/// ```compile_fail
/// # fn wrong(body: &splint_core::thread::Body) -> String {
/// serde_json::to_string(body).unwrap()
/// # }
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Body {
    /// The thread, named by its first message's ID. On every body but the first message's.
    pub on: Option<MessageId>,
    /// The asker's address, in its one spelling. On the first message, and only there.
    pub from: Option<String>,
    /// An earlier thread this one follows up, as a follow-up to a closed request is a new request.
    /// On the first message only.
    pub follows: Option<MessageId>,
    /// The sending side's own claim of how its person approved this message. Nothing checks it, and
    /// a reader shows it as their claim. Not on a receipt.
    pub approved: Option<Approved>,
    /// This message closes the thread. A first message can't: one that closed as it opened would
    /// never be counted as waiting, which would let a stranger get round a limit on waiting requests.
    pub close: bool,
    /// On a receipt only: the asker's messages the answerer's agent has now picked up, newest first.
    /// Each is listed, since one side's messages may arrive out of order.
    pub picked_up: Vec<MessageId>,
    /// Words, kept exactly as sent. Only U+0000 is refused, as a database's text can't hold it.
    /// Hidden and bidi characters are kept, for tools to show escaped.
    pub text: String,
    pub files: Vec<FileRef>,
}

/// A file a message carries. The bytes travel separately, and are checked against `size` and `sha256`.
/// Like a [`Body`], one is read from bytes only as part of a body [`Body::parse`] accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileRef {
    pub name: String,
    /// The type the sender gave, kept as they gave it.
    pub r#type: String,
    pub size: u64,
    pub sha256: String,
}

/// A body as JSON, which only [`Body::parse`] and [`Body::encode`] use. The keys are written in this
/// order, and one that is absent or empty is left out, so a body has one encoding.
#[derive(Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Wire {
    #[serde(skip_serializing_if = "Option::is_none")]
    on: Option<MessageId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    follows: Option<MessageId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    approved: Option<Approved>,
    #[serde(skip_serializing_if = "is_false")]
    close: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    picked_up: Vec<MessageId>,
    #[serde(skip_serializing_if = "String::is_empty")]
    text: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    files: Vec<WireFile>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireFile {
    name: String,
    r#type: String,
    size: u64,
    sha256: String,
}

impl From<Wire> for Body {
    fn from(wire: Wire) -> Self {
        Self {
            on: wire.on,
            from: wire.from,
            follows: wire.follows,
            approved: wire.approved,
            close: wire.close,
            picked_up: wire.picked_up,
            text: wire.text,
            files: wire
                .files
                .into_iter()
                .map(|file| FileRef {
                    name: file.name,
                    r#type: file.r#type,
                    size: file.size,
                    sha256: file.sha256,
                })
                .collect(),
        }
    }
}

impl From<&Body> for Wire {
    fn from(body: &Body) -> Self {
        Self {
            on: body.on.clone(),
            from: body.from.clone(),
            follows: body.follows.clone(),
            approved: body.approved,
            close: body.close,
            picked_up: body.picked_up.clone(),
            text: body.text.clone(),
            files: body
                .files
                .iter()
                .map(|file| WireFile {
                    name: file.name.clone(),
                    r#type: file.r#type.clone(),
                    size: file.size,
                    sha256: file.sha256.clone(),
                })
                .collect(),
        }
    }
}

/// How the sending side says its person approved a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Approved {
    /// The person did, for this message.
    Person,
    /// A standing rule or an answer the person left did.
    Standing,
}

/// The three kinds of body there are. Any body that is none of them is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    /// Opens the thread, from the asker: has `from`, may have `follows`, `approved`, `text` and
    /// `files`, and needs words or files.
    First,
    /// From either side: has `on`, may have `approved`, `close`, `text` and `files`, and needs words,
    /// files or a close.
    Later,
    /// From the answerer's host: `on` and 1 to [`MAX_PICKED_UP`] IDs in `picked_up`, and nothing else.
    Receipt,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl Body {
    /// Reads a body as it came. It is a thread body exactly when this accepts it: it parses with no
    /// unknown or repeated key, fits its shape and every field's rules, and is byte for byte what
    /// [`Self::encode`] writes for it, so spare bytes or another spelling can't carry anything past a
    /// host's checks.
    pub fn parse(body: &str) -> Result<Self, Error> {
        if body.len() > MAX_BODY_BYTES {
            return Err(Error::Malformed);
        }
        let parsed = Self::from(serde_json::from_str::<Wire>(body).map_err(|_| Error::Malformed)?);
        if parsed.encode()? == body {
            Ok(parsed)
        } else {
            Err(Error::Malformed)
        }
    }

    /// The body in its one encoding, for an envelope's `body`. A body that breaks a rule is refused
    /// here, so a host finds out before it signs.
    pub fn encode(&self) -> Result<String, Error> {
        self.validate()?;
        let encoded = serde_json::to_string(&Wire::from(self)).map_err(|_| Error::Malformed)?;
        if encoded.len() > MAX_BODY_BYTES {
            return Err(Error::Malformed);
        }
        Ok(encoded)
    }

    /// Which shape this is, by the field that marks it: `from` for the first message, `picked_up` for
    /// a receipt. Only a body [`Self::parse`] accepted, or one [`Self::encode`] wrote, is sure to have
    /// nothing its shape doesn't allow.
    pub fn shape(&self) -> Shape {
        if self.from.is_some() {
            Shape::First
        } else if self.picked_up.is_empty() {
            Shape::Later
        } else {
            Shape::Receipt
        }
    }

    fn validate(&self) -> Result<(), Error> {
        let carries = !self.text.is_empty() || !self.files.is_empty();
        let fits_its_shape = match self.shape() {
            Shape::First => {
                self.on.is_none() && !self.close && self.picked_up.is_empty() && carries
            }
            Shape::Later => self.on.is_some() && self.follows.is_none() && (carries || self.close),
            Shape::Receipt => {
                self.on.is_some()
                    && self.follows.is_none()
                    && self.approved.is_none()
                    && !self.close
                    && !carries
                    && self.picked_up.len() <= MAX_PICKED_UP
            }
        };
        let fields_fit = self
            .from
            .as_deref()
            .is_none_or(|from| parse_address(from).is_ok())
            && self
                .on
                .iter()
                .chain(&self.follows)
                .chain(&self.picked_up)
                .all(MessageId::is_well_formed)
            && !self.text.contains('\0')
            && self.files.len() <= MAX_FILES
            && self.files.iter().all(FileRef::fits);
        if fits_its_shape && fields_fit {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

impl FileRef {
    /// A name may become a file's name on someone's disk, so it can't name a folder, climb out of one
    /// or break a line.
    fn fits(&self) -> bool {
        let name_chars = self.name.chars().count();
        (1..=MAX_NAME_CHARS).contains(&name_chars)
            && self.name != "."
            && self.name != ".."
            && !self
                .name
                .chars()
                .any(|c| matches!(c, '/' | '\\') || c.is_control())
            && (1..=MAX_TYPE_CHARS).contains(&self.r#type.len())
            && self.r#type.bytes().all(|byte| matches!(byte, b' '..=b'~'))
            && self.size <= MAX_FILE_BYTES
            && is_sha256_hex(&self.sha256)
    }
}

/// A thread's one word, as this host sees it. See [`word`] for when each applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Word {
    Sent,
    Delivered,
    PickedUp,
    Replied,
    Closed,
    Expired,
    Failed,
}

/// Who has closed a thread, as this host sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClosedBy {
    Me,
    Them,
    /// Both sides, as when two closes crossed.
    Both,
}

impl ClosedBy {
    /// Who has closed once a close from this side, or from the other, joins the closes already held.
    /// The closes are a set, so both hosts reach the same answer whatever order they arrived in.
    pub fn adding(held: Option<Self>, from_me: bool) -> Self {
        match (held, from_me) {
            (None | Some(Self::Me), true) => Self::Me,
            (None | Some(Self::Them), false) => Self::Them,
            _ => Self::Both,
        }
    }
}

/// Why a thread reads [`Word::Failed`]: one fixed word, so nothing a peer writes reaches an agent
/// through it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// No agent holds that address.
    NoSuchAddress,
    /// The other side doesn't take messages from this one, as when it blocks it or takes only
    /// contacts.
    NotAccepted,
    /// The other side holds as many waiting from this one as it will.
    TooManyWaiting,
    /// The other host refused the message as malformed.
    Refused,
    /// The message expired while it was retried.
    RanOut,
    /// The other host couldn't be reached before the deadline.
    CantReach,
}

/// This host's view of a thread, from what it stores, which is all [`word`] reads. Only messages count
/// as the latest: receipts don't, and nor does anything a host keeps that isn't the counterpart's own
/// message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
    /// Whether this agent asked, so is the asker here rather than the answerer.
    pub i_asked: bool,
    /// Who has closed it, from the closes this host holds.
    pub closed_by: Option<ClosedBy>,
    /// The first message's `expires_at`, in seconds.
    pub deadline: u64,
    /// Whether the answerer has written anything on the thread.
    pub answerer_wrote: bool,
    /// Whether the latest message this host stored is this agent's.
    pub mine_latest: bool,
    /// Whether the asker's latest message reached the answerer's host or mailbox. Read only at the
    /// asker's host, as at the answerer's it is there.
    pub asker_latest_delivered: bool,
    /// Whether the answerer's agent has picked up the asker's latest message.
    pub asker_latest_picked_up: bool,
    /// Why this agent's latest message failed for good, if it did.
    pub mine_failed: Option<Reason>,
    /// Why the route, or the thread's first message, failed the thread, if one did.
    pub failed: Option<Reason>,
}

/// The thread's word, a reason when that word is [`Word::Failed`], and whether this agent is the one
/// to act. Words are tried in this order, and the first that fits is the word:
///
/// - closed: the host holds a close;
/// - failed: this agent's newest message failed for good with nothing newer since, or the route or
///   the first message failed the thread. When both did, the reason is the thread's, as it is what
///   a reply on the thread would be refused for;
/// - expired: the deadline is past and the answerer hasn't written, so a late reply still counts;
/// - replied: the newest message is the answerer's;
/// - picked up: the newest is the asker's, and the answerer's agent has picked it up;
/// - delivered: the newest is the asker's, and it has reached the answerer's host;
/// - sent: none of these, which only the asker's host can read.
///
/// This agent is the one to act when the thread is open, has neither failed nor expired, and the
/// newest message is the other side's: replied at the asker's host, delivered or picked up at the
/// answerer's.
pub fn word(summary: &Summary, now: u64) -> (Word, Option<Reason>, bool) {
    let failure = summary
        .failed
        .or(summary.mine_failed.filter(|_| summary.mine_latest));
    let answerers_latest = summary.mine_latest != summary.i_asked;
    let word = if summary.closed_by.is_some() {
        Word::Closed
    } else if failure.is_some() {
        Word::Failed
    } else if now >= summary.deadline && !summary.answerer_wrote {
        Word::Expired
    } else if answerers_latest {
        Word::Replied
    } else if summary.asker_latest_picked_up {
        Word::PickedUp
    } else if summary.asker_latest_delivered || !summary.i_asked {
        Word::Delivered
    } else {
        Word::Sent
    };
    let open = !matches!(word, Word::Closed | Word::Failed | Word::Expired);
    let reason = if word == Word::Failed { failure } else { None };
    (word, reason, open && !summary.mine_latest)
}

/// Control characters, bidi overrides and invisible format characters could hide what a reader is
/// shown, or carry words nobody sees. The tag block and the variation selectors can each spell out a
/// whole hidden instruction, a line separator could make one line of a record look like two, and
/// private use characters and blank letters draw as whatever a font likes, or as nothing.
fn is_hidden_character(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{AD}' | '\u{34F}' | '\u{600}'..='\u{605}' | '\u{61C}' | '\u{6DD}' | '\u{70F}'
            | '\u{890}'..='\u{891}' | '\u{8E2}' | '\u{115F}'..='\u{1160}' | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}' | '\u{2800}' | '\u{3164}' | '\u{E000}'..='\u{F8FF}'
            | '\u{FDD0}'..='\u{FDEF}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFB}' | '\u{FFFE}'..='\u{FFFF}' | '\u{110BD}' | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}' | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D159}'
            | '\u{1D173}'..='\u{1D17A}' | '\u{E0000}'..='\u{E0FFF}' | '\u{F0000}'..='\u{10FFFF}')
}

pub fn has_hidden_characters(text: &str) -> bool {
    text.chars().any(is_hidden_character)
}

/// Words for a person to read, with anything that could hide what they say shown as its code.
pub fn with_hidden_shown(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    for c in text.chars() {
        if is_hidden_character(c) {
            shown.extend(c.escape_unicode());
        } else {
            shown.push(c);
        }
    }
    shown
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SigningKey, VerifiedEnvelope, sign_envelope};

    const ASKER: &str = "research.ana~splint.example";
    const DEADLINE: u64 = 1_800_000_000;

    fn file() -> FileRef {
        FileRef {
            name: "lease-march-signed.pdf".to_owned(),
            r#type: "application/pdf".to_owned(),
            size: 184_211,
            sha256: "9b2d".repeat(16),
        }
    }

    /// Each shape with every field it may have.
    fn first() -> Body {
        Body {
            from: Some(ASKER.to_owned()),
            follows: Some(MessageId::of(b"an earlier thread")),
            approved: Some(Approved::Person),
            text: "Could you send the signed March lease? A PDF is fine.".to_owned(),
            files: vec![file()],
            ..Body::default()
        }
    }

    fn later() -> Body {
        Body {
            on: Some(MessageId::of(b"the first message")),
            approved: Some(Approved::Standing),
            close: true,
            text: "Thanks, got it.".to_owned(),
            files: vec![file()],
            ..Body::default()
        }
    }

    fn receipt() -> Body {
        Body {
            on: Some(MessageId::of(b"the first message")),
            picked_up: vec![
                MessageId::of(b"a reply"),
                MessageId::of(b"the first message"),
            ],
            ..Body::default()
        }
    }

    fn json<T: Serialize>(value: &T) -> String {
        serde_json::to_string(value).unwrap()
    }

    /// A body written as JSON with none of encode's checks, as a hostile host could write one.
    fn unchecked(body: &Body) -> String {
        json(&Wire::from(body))
    }

    /// A body's fields as written, in order, so a test can change one and write the rest as they were.
    fn fields_of(body: &Body) -> Vec<(&'static str, String)> {
        let mut fields = Vec::new();
        if let Some(on) = &body.on {
            fields.push(("on", json(on)));
        }
        if let Some(from) = &body.from {
            fields.push(("from", json(from)));
        }
        if let Some(follows) = &body.follows {
            fields.push(("follows", json(follows)));
        }
        if let Some(approved) = &body.approved {
            fields.push(("approved", json(approved)));
        }
        if body.close {
            fields.push(("close", json(&true)));
        }
        if !body.picked_up.is_empty() {
            fields.push(("picked_up", json(&body.picked_up)));
        }
        if !body.text.is_empty() {
            fields.push(("text", json(&body.text)));
        }
        if !body.files.is_empty() {
            fields.push(("files", json(&Wire::from(body).files)));
        }
        fields
    }

    fn file_fields() -> Vec<(&'static str, String)> {
        let file = file();
        vec![
            ("name", json(&file.name)),
            ("type", json(&file.r#type)),
            ("size", json(&file.size)),
            ("sha256", json(&file.sha256)),
        ]
    }

    fn written(fields: &[(&str, String)]) -> String {
        let fields: Vec<String> = fields
            .iter()
            .map(|(key, value)| format!("\"{key}\":{value}"))
            .collect();
        format!("{{{}}}", fields.join(","))
    }

    /// Every way to write one object's fields that isn't its one encoding: each field moved past the
    /// next, padded, written twice, null, or with its first character in a string escaped.
    fn respellings(fields: &[(&'static str, String)]) -> Vec<(String, String)> {
        let mut variants = Vec::new();
        for (index, (key, value)) in fields.iter().enumerate() {
            let with = |label: &str, field: String| {
                let mut changed: Vec<String> = fields
                    .iter()
                    .map(|(key, value)| format!("\"{key}\":{value}"))
                    .collect();
                changed[index] = field;
                (
                    format!("{key} {label}"),
                    format!("{{{}}}", changed.join(",")),
                )
            };
            if index + 1 < fields.len() {
                let mut swapped = fields.to_vec();
                swapped.swap(index, index + 1);
                variants.push((format!("{key} moved"), written(&swapped)));
            }
            variants.push(with("padded", format!("\"{key}\": {value}")));
            variants.push(with("padded after", format!("\"{key}\":{value} ")));
            variants.push(with(
                "twice",
                format!("\"{key}\":{value},\"{key}\":{value}"),
            ));
            variants.push(with("null", format!("\"{key}\":null")));
            let escaped_key: String = key
                .chars()
                .map(|c| format!("\\u{:04x}", u32::from(c)))
                .collect();
            variants.push(with("key escaped", format!("\"{escaped_key}\":{value}")));
            if let Some(quote) = value.find('"') {
                let (before, after) = value.split_at(quote + 1);
                let mut rest = after.chars();
                let first = rest.next().unwrap();
                let escaped = format!("{before}\\u{:04x}{}", u32::from(first), rest.as_str());
                variants.push(with("escaped", format!("\"{key}\":{escaped}")));
            }
        }
        variants
    }

    /// Bug caught: a body that parses but isn't its one encoding, or has a field out of bounds, would be
    /// a channel past a host's checks and give one message many IDs. Each field of each shape is moved,
    /// padded, repeated, nulled, respelled and given values just outside its rules, and every variant
    /// is refused, while the bodies they came from are read back exactly.
    #[test]
    fn every_change_to_a_body_but_its_one_encoding_is_refused() {
        let hex = MessageId::of(b"the first message").to_string();
        let upper = hex.to_uppercase();
        let short = hex.get(1..).unwrap().to_owned();
        let long = format!("{hex}0");
        let quoted = |text: &str| json(&text);
        let file_with = |key: &str, value: String| {
            let fields: Vec<(&str, String)> = file_fields()
                .into_iter()
                .map(|(name, old)| {
                    if name == key {
                        (name, value.clone())
                    } else {
                        (name, old)
                    }
                })
                .collect();
            format!("[{}]", written(&fields))
        };
        let mut bad_files = vec![
            ("none".to_owned(), "[]".to_owned()),
            ("not a list".to_owned(), written(&file_fields())),
            (
                "one more key".to_owned(),
                format!(
                    "[{}]",
                    written(&[file_fields(), vec![("mime", quoted("x"))]].concat())
                ),
            ),
            (
                "a key left out".to_owned(),
                format!("[{}]", written(file_fields().get(..3).unwrap())),
            ),
        ];
        for (label, variant) in respellings(&file_fields()) {
            bad_files.push((format!("a file's {label}"), format!("[{variant}]")));
        }
        for (key, value) in [
            ("name", quoted("")),
            ("name", quoted(&"a".repeat(256))),
            ("name", quoted(".")),
            ("name", quoted("..")),
            ("name", quoted("a/b")),
            ("name", quoted("a\\b")),
            ("name", quoted("a\nb")),
            ("name", quoted("a\u{85}b")),
            ("type", quoted("")),
            ("type", quoted(&"a".repeat(128))),
            ("type", quoted("text/pl\u{e4}in")),
            ("type", quoted("text\tplain")),
            ("type", quoted("text\u{7f}")),
            ("type", quoted("text\u{1f}")),
            ("size", "104857601".to_owned()),
            ("size", "-1".to_owned()),
            ("size", "1.0".to_owned()),
            ("size", "1e3".to_owned()),
            ("size", quoted("1")),
            ("sha256", quoted(&"9B2D".repeat(16))),
            ("sha256", quoted("9b2d".repeat(16).get(1..).unwrap())),
            ("sha256", quoted(&format!("{}0", "9b2d".repeat(16)))),
            ("sha256", quoted("")),
        ] {
            bad_files.push((format!("a file's {key} {value}"), file_with(key, value)));
        }
        let bad_values: Vec<(&str, String)> = [
            ("on", quoted(&upper)),
            ("on", quoted(&short)),
            ("on", quoted(&long)),
            ("on", format!("[{}]", quoted(&hex))),
            ("from", quoted("Research.ana~splint.example")),
            ("from", quoted("research.ana~Splint.example")),
            ("from", quoted("research.ana~splint.example.")),
            ("from", quoted("research.ana~splint.example:443")),
            ("from", quoted("research.ana::splint.example")),
            ("from", quoted("research.ana~@splint.example")),
            ("from", quoted("research.ana")),
            ("follows", quoted(&upper)),
            ("follows", quoted("")),
            ("follows", quoted(&long)),
            ("approved", quoted("Person")),
            ("approved", quoted("owner")),
            ("approved", "true".to_owned()),
            ("close", "false".to_owned()),
            ("close", quoted("true")),
            ("close", "1".to_owned()),
            ("picked_up", "[]".to_owned()),
            ("picked_up", format!("[{}]", quoted(&upper))),
            ("picked_up", format!("[{}]", quoted(&long))),
            ("picked_up", quoted(&hex)),
            ("text", quoted("")),
            ("text", quoted("a\u{0}b")),
            ("text", "1".to_owned()),
        ]
        .into_iter()
        .chain(bad_files.iter().map(|(_, value)| ("files", value.clone())))
        .collect();

        for body in [first(), later(), receipt()] {
            let encoded = body.encode().unwrap();
            let fields = fields_of(&body);
            assert_eq!(
                written(&fields),
                encoded,
                "control: the fields are written as encode writes them"
            );
            assert_eq!(
                Body::parse(&encoded),
                Ok(body.clone()),
                "control: {encoded}"
            );
            let mut variants = respellings(&fields);
            for (key, value) in &bad_values {
                if let Some(index) = fields.iter().position(|(present, _)| present == key) {
                    let mut changed = fields.clone();
                    changed[index].1.clone_from(value);
                    variants.push((format!("{key} as {value}"), written(&changed)));
                }
            }
            let unknown = written(&[fields.clone(), vec![("offer", quoted("lease"))]].concat());
            variants.push(("an unknown key".to_owned(), unknown));
            variants.push(("a space first".to_owned(), format!(" {encoded}")));
            variants.push(("a line after".to_owned(), format!("{encoded}\n")));
            variants.push(("a byte order mark".to_owned(), format!("\u{feff}{encoded}")));
            for (label, variant) in variants {
                assert_ne!(variant, encoded, "{label}");
                assert_eq!(
                    Body::parse(&variant),
                    Err(Error::Malformed),
                    "{label}: {variant}"
                );
            }
        }
    }

    /// Bug caught: a limit off by one, counted in characters where it means bytes, or moved from the
    /// number both hosts go by, lets a body or a file past what a host has room for, or refuses one
    /// another host sent. Each is read at the protocol's number and refused one past it.
    #[test]
    fn each_limit_holds_at_its_edge() {
        // The protocol's numbers, written out rather than read from the code under test.
        const BODY_BYTES: usize = 1_048_576;
        const FILES: usize = 100;
        const FILE_BYTES: u64 = 104_857_600;
        const PICKED_UP: usize = 1_000;
        let refused = |body: &Body| {
            assert_eq!(body.encode(), Err(Error::Malformed));
            assert_eq!(Body::parse(&unchecked(body)), Err(Error::Malformed));
        };
        let read = |body: &Body| {
            let encoded = body.encode().unwrap();
            assert_eq!(Body::parse(&encoded).as_ref(), Ok(body));
            encoded
        };
        let with_text = |text: String| Body {
            from: Some(ASKER.to_owned()),
            text,
            ..Body::default()
        };
        let overhead = with_text("a".to_owned()).encode().unwrap().len() - 1;
        let room = BODY_BYTES - overhead;
        assert_eq!(read(&with_text("a".repeat(room))).len(), BODY_BYTES);
        let over = with_text("a".repeat(room + 1));
        assert_eq!(unchecked(&over).len(), BODY_BYTES + 1);
        refused(&over);
        // Two bytes a character: well under the limit in characters, one byte over it in bytes.
        let odd = if room.is_multiple_of(2) { "a" } else { "" };
        let wide = with_text(format!("{odd}{}", "\u{e9}".repeat(room.div_ceil(2))));
        assert!(wide.text.chars().count() < BODY_BYTES);
        assert_eq!(unchecked(&wide).len(), BODY_BYTES + 1);
        refused(&wide);

        let with_files = |count| Body {
            files: vec![file(); count],
            ..with_text(String::new())
        };
        read(&with_files(FILES));
        refused(&with_files(FILES + 1));

        let sized = |size| Body {
            files: vec![FileRef { size, ..file() }],
            ..with_text(String::new())
        };
        read(&sized(0));
        read(&sized(FILE_BYTES));
        refused(&sized(FILE_BYTES + 1));

        let named = |name: String| Body {
            files: vec![FileRef { name, ..file() }],
            ..with_text(String::new())
        };
        read(&named("\u{e9}".repeat(255)));
        refused(&named("\u{e9}".repeat(256)));
        let typed = |r#type: String| Body {
            files: vec![FileRef { r#type, ..file() }],
            ..with_text(String::new())
        };
        read(&typed("a".repeat(127)));
        refused(&typed("a".repeat(128)));
        // Printable ASCII runs from the space to `~`, so a type with parameters is kept as given.
        read(&typed("text/plain; charset=utf-8 ~".to_owned()));

        let naming = |count: usize| Body {
            picked_up: (0..count)
                .map(|n| MessageId::of(&n.to_be_bytes()))
                .collect(),
            ..receipt()
        };
        read(&naming(PICKED_UP));
        refused(&naming(PICKED_UP + 1));
    }

    /// Bug caught: words changed on the way, or refused for holding characters a person can write.
    /// Line breaks, tabs, joiners, bidi controls and other hidden characters are kept exactly as sent,
    /// in the one spelling JSON requires, and only U+0000 is refused.
    #[test]
    fn words_are_kept_as_sent_and_only_a_zero_character_is_refused() {
        let with_text = |text: &str| Body {
            from: Some(ASKER.to_owned()),
            text: text.to_owned(),
            ..Body::default()
        };
        let kept = "two\nlines\r\n\ta \u{1F469}\u{200D}\u{1F4BB}, \u{202E}reversed\u{202C}, \u{FEFF}\u{1}\u{8}\u{c}\u{1f}\u{7f}\u{85}\u{2028} \"quoted\" \\ /";
        let encoded = with_text(kept).encode().unwrap();
        assert_eq!(Body::parse(&encoded).unwrap().text, kept);
        // The one spelling, which another implementation has to write byte for byte.
        assert_eq!(
            encoded,
            "{\"from\":\"research.ana~splint.example\",\"text\":\"two\\nlines\\r\\n\\ta \u{1F469}\u{200D}\u{1F4BB}, \
             \u{202E}reversed\u{202C}, \u{FEFF}\\u0001\\b\\f\\u001f\u{7f}\u{85}\u{2028} \\\"quoted\\\" \\\\ /\"}"
        );
        for respelled in ["\\u001F", "\\/", "\\u00e9"] {
            let changed = encoded.replacen("\\u001f", respelled, 1);
            assert_eq!(Body::parse(&changed), Err(Error::Malformed), "{respelled}");
        }
        for refused in ["\0", "a\0b", "\0\0"] {
            assert_eq!(with_text(refused).encode(), Err(Error::Malformed));
            assert_eq!(
                Body::parse(&unchecked(&with_text(refused))),
                Err(Error::Malformed)
            );
        }
    }

    /// Bug caught: a body whose shape a host misreads, such as a first message carrying `on`, which
    /// would join a thread it didn't open, a close that opens one, or a receipt that carries words.
    /// Each shape is read at its fullest and its least, and refused with any field outside it.
    #[test]
    fn each_shape_refuses_every_field_outside_it() {
        let on = || Some(MessageId::of(b"the first message"));
        let words = || "hello".to_owned();
        for (body, shape) in [
            (first(), Shape::First),
            (
                Body {
                    from: Some(ASKER.to_owned()),
                    text: words(),
                    ..Body::default()
                },
                Shape::First,
            ),
            (
                Body {
                    from: Some(ASKER.to_owned()),
                    files: vec![file()],
                    ..Body::default()
                },
                Shape::First,
            ),
            (later(), Shape::Later),
            (
                Body {
                    on: on(),
                    close: true,
                    ..Body::default()
                },
                Shape::Later,
            ),
            (
                Body {
                    on: on(),
                    text: words(),
                    ..Body::default()
                },
                Shape::Later,
            ),
            (
                Body {
                    on: on(),
                    files: vec![file()],
                    ..Body::default()
                },
                Shape::Later,
            ),
            (receipt(), Shape::Receipt),
        ] {
            let parsed = Body::parse(&body.encode().unwrap()).unwrap();
            assert_eq!(parsed, body);
            assert_eq!(parsed.shape(), shape);
        }
        for (what, body) in [
            (
                "a first message with on",
                Body {
                    on: on(),
                    ..first()
                },
            ),
            (
                "a first message that closes",
                Body {
                    close: true,
                    ..first()
                },
            ),
            (
                "a first message with picked_up",
                Body {
                    picked_up: receipt().picked_up,
                    ..first()
                },
            ),
            (
                "a first message with nothing in it",
                Body {
                    text: String::new(),
                    files: Vec::new(),
                    ..first()
                },
            ),
            (
                "a later message with from",
                Body {
                    from: Some(ASKER.to_owned()),
                    ..later()
                },
            ),
            (
                "a later message with follows",
                Body {
                    follows: first().follows,
                    ..later()
                },
            ),
            (
                "a later message with nothing in it",
                Body {
                    on: on(),
                    approved: Some(Approved::Person),
                    ..Body::default()
                },
            ),
            (
                "a receipt with words",
                Body {
                    text: words(),
                    ..receipt()
                },
            ),
            (
                "a receipt with files",
                Body {
                    files: vec![file()],
                    ..receipt()
                },
            ),
            (
                "a receipt with approved",
                Body {
                    approved: Some(Approved::Person),
                    ..receipt()
                },
            ),
            (
                "a receipt that closes",
                Body {
                    close: true,
                    ..receipt()
                },
            ),
            (
                "a receipt with follows",
                Body {
                    follows: first().follows,
                    ..receipt()
                },
            ),
            (
                "a receipt with from",
                Body {
                    from: Some(ASKER.to_owned()),
                    ..receipt()
                },
            ),
            (
                "a receipt with no IDs",
                Body {
                    picked_up: Vec::new(),
                    ..receipt()
                },
            ),
            (
                "a receipt with no on",
                Body {
                    on: None,
                    ..receipt()
                },
            ),
            (
                "a body with neither from nor on",
                Body {
                    text: words(),
                    ..Body::default()
                },
            ),
        ] {
            assert_eq!(body.encode(), Err(Error::Malformed), "{what}");
            assert_eq!(
                Body::parse(&unchecked(&body)),
                Err(Error::Malformed),
                "{what}"
            );
        }
    }

    /// Bug caught: the escaping inside an envelope's payload pushing a body the format allows past
    /// what an envelope may be, so a host could sign a message no host would take. A body at the limit
    /// made of nothing but quotes, each escaped twice over, is signed, verified and read back.
    #[test]
    fn a_body_at_the_limit_fits_an_envelope_however_it_is_escaped() {
        const NOW: u64 = 1_800_000_000;
        let key = SigningKey::generate().unwrap();
        let ana = crate::test_identity(&key);
        let ben = crate::test_identity(&SigningKey::generate().unwrap());
        let quotes = |count| Body {
            from: Some(ASKER.to_owned()),
            text: "\"".repeat(count),
            ..Body::default()
        };
        let room = MAX_BODY_BYTES - (quotes(1).encode().unwrap().len() - 2);
        let mut body = quotes(room / 2);
        if room % 2 == 1 {
            body.text.push('a');
        }
        let encoded = body.encode().unwrap();
        assert_eq!(encoded.len(), MAX_BODY_BYTES);
        let signed = sign_envelope(&key, &ana, ben.id(), encoded, NOW, 3_600).unwrap();
        // Control: the escaping did double it, so this is the worst case and not an easy one.
        assert!(signed.compact.len() > 8 * MAX_BODY_BYTES / 3);
        let arrived = VerifiedEnvelope::verify(&signed.compact, &ana, NOW).unwrap();
        assert_eq!(Body::parse(arrived.body()), Ok(body));
    }

    /// Bug caught: two hosts reading different closers for one thread when its closes arrived in
    /// different orders, a repeated close from either side passing for both, or a close after both
    /// had closed passing for one side's.
    #[test]
    fn who_closed_depends_only_on_which_sides_closed() {
        let held = |closes: &[bool]| {
            closes
                .iter()
                .fold(None, |held, &from_me| Some(ClosedBy::adding(held, from_me)))
        };
        assert_eq!(held(&[true]), Some(ClosedBy::Me));
        assert_eq!(held(&[false]), Some(ClosedBy::Them));
        assert_eq!(held(&[false, false]), Some(ClosedBy::Them));
        assert_eq!(held(&[true, true]), Some(ClosedBy::Me));
        assert_eq!(held(&[true, false]), Some(ClosedBy::Both));
        assert_eq!(held(&[false, true]), Some(ClosedBy::Both));
        assert_eq!(held(&[false, true, false]), Some(ClosedBy::Both));
        assert_eq!(held(&[true, false, true]), Some(ClosedBy::Both));
    }

    fn asker() -> Summary {
        Summary {
            i_asked: true,
            closed_by: None,
            deadline: DEADLINE,
            answerer_wrote: false,
            mine_latest: true,
            asker_latest_delivered: false,
            asker_latest_picked_up: false,
            mine_failed: None,
            failed: None,
        }
    }

    fn answerer() -> Summary {
        Summary {
            i_asked: false,
            mine_latest: false,
            asker_latest_delivered: true,
            ..asker()
        }
    }

    /// Bug caught: a word or a turn that misleads an agent, such as a failure hidden by a deadline, a
    /// late reply never read, a turn left with a failed message, or a closed thread asking for an
    /// answer. Each row is a moment on a thread, seen from one side.
    #[test]
    fn the_word_and_whose_turn_from_each_side() {
        use Reason::{CantReach, NoSuchAddress, RanOut};
        use Word::{Closed, Delivered, Expired, Failed, PickedUp, Replied, Sent};
        let before = DEADLINE - 1;
        let after = DEADLINE;
        let delivered = Summary {
            asker_latest_delivered: true,
            ..asker()
        };
        let they_wrote = Summary {
            answerer_wrote: true,
            mine_latest: false,
            ..delivered
        };
        let i_wrote = Summary {
            answerer_wrote: true,
            mine_latest: true,
            ..answerer()
        };
        let rows = [
            // At the asker's host.
            ("asked", asker(), before, (Sent, None, false)),
            (
                "their host took it",
                delivered,
                before,
                (Delivered, None, false),
            ),
            (
                "a receipt named it",
                Summary {
                    asker_latest_picked_up: true,
                    ..delivered
                },
                before,
                (PickedUp, None, false),
            ),
            (
                "a receipt came before the delivery was recorded",
                Summary {
                    asker_latest_picked_up: true,
                    ..asker()
                },
                before,
                (PickedUp, None, false),
            ),
            ("they wrote back", they_wrote, before, (Replied, None, true)),
            (
                "this agent wrote again",
                Summary {
                    mine_latest: true,
                    asker_latest_delivered: false,
                    ..they_wrote
                },
                before,
                (Sent, None, false),
            ),
            (
                "the deadline passed with no reply",
                delivered,
                after,
                (Expired, None, false),
            ),
            (
                "a receipt doesn't stop it expiring",
                Summary {
                    asker_latest_picked_up: true,
                    ..delivered
                },
                after,
                (Expired, None, false),
            ),
            (
                "they wrote back after the deadline",
                they_wrote,
                after,
                (Replied, None, true),
            ),
            (
                "this agent wrote again after a late reply",
                Summary {
                    mine_latest: true,
                    ..they_wrote
                },
                after,
                (Delivered, None, false),
            ),
            (
                "the ask failed for good, past the deadline",
                Summary {
                    failed: Some(NoSuchAddress),
                    mine_failed: Some(NoSuchAddress),
                    ..asker()
                },
                after,
                (Failed, Some(NoSuchAddress), false),
            ),
            (
                "the route failed the thread",
                Summary {
                    failed: Some(CantReach),
                    ..delivered
                },
                before,
                (Failed, Some(CantReach), false),
            ),
            (
                "the route failed the thread after this agent's latest failed too",
                Summary {
                    mine_latest: true,
                    mine_failed: Some(RanOut),
                    failed: Some(CantReach),
                    ..they_wrote
                },
                before,
                (Failed, Some(CantReach), false),
            ),
            (
                "a later message failed and is still the latest",
                Summary {
                    mine_latest: true,
                    mine_failed: Some(RanOut),
                    ..they_wrote
                },
                before,
                (Failed, Some(RanOut), false),
            ),
            (
                "they wrote after this agent's failed message",
                Summary {
                    mine_failed: Some(RanOut),
                    ..they_wrote
                },
                before,
                (Replied, None, true),
            ),
            (
                "this agent closed after their reply",
                Summary {
                    closed_by: Some(ClosedBy::Me),
                    ..they_wrote
                },
                before,
                (Closed, None, false),
            ),
            (
                "they closed a thread that had failed",
                Summary {
                    closed_by: Some(ClosedBy::Them),
                    failed: Some(RanOut),
                    ..asker()
                },
                after,
                (Closed, None, false),
            ),
            (
                "both closed",
                Summary {
                    closed_by: Some(ClosedBy::Both),
                    ..they_wrote
                },
                before,
                (Closed, None, false),
            ),
            // At the answerer's host.
            ("it arrived", answerer(), before, (Delivered, None, true)),
            (
                "this agent opened it",
                Summary {
                    asker_latest_picked_up: true,
                    ..answerer()
                },
                before,
                (PickedUp, None, true),
            ),
            (
                "this agent wrote back",
                i_wrote,
                before,
                (Replied, None, false),
            ),
            (
                "the asker wrote again",
                Summary {
                    mine_latest: false,
                    ..i_wrote
                },
                before,
                (Delivered, None, true),
            ),
            (
                "the deadline passed and this agent wrote nothing",
                Summary {
                    asker_latest_picked_up: true,
                    ..answerer()
                },
                after,
                (Expired, None, false),
            ),
            (
                "this agent wrote back after the deadline",
                i_wrote,
                after,
                (Replied, None, false),
            ),
            (
                "its reply failed for good",
                Summary {
                    mine_failed: Some(RanOut),
                    ..i_wrote
                },
                before,
                (Failed, Some(RanOut), false),
            ),
            (
                "the asker wrote after its failed reply",
                Summary {
                    mine_latest: false,
                    mine_failed: Some(RanOut),
                    ..i_wrote
                },
                before,
                (Delivered, None, true),
            ),
            (
                "the asker closed",
                Summary {
                    closed_by: Some(ClosedBy::Them),
                    ..answerer()
                },
                before,
                (Closed, None, false),
            ),
        ];
        for (moment, summary, now, expected) in rows {
            assert_eq!(word(&summary, now), expected, "{moment}");
        }
    }

    /// Bug caught: an agent told it's its turn when it isn't, or never told when it is. Across every
    /// combination of what a host can hold, `to_do` is true exactly for replied at the asker's host and
    /// for delivered and picked up at the answerer's, a reason comes only with failed, and the
    /// answerer's host never reads sent.
    #[test]
    fn to_do_is_true_exactly_on_this_agents_turn() {
        let both = [false, true];
        let mut seen = Vec::new();
        for i_asked in both {
            for mine_latest in both {
                for answerer_wrote in both {
                    for asker_latest_delivered in both {
                        for asker_latest_picked_up in both {
                            for closed_by in [None, Some(ClosedBy::Me)] {
                                for mine_failed in [None, Some(Reason::RanOut)] {
                                    for failed in [None, Some(Reason::CantReach)] {
                                        for now in [DEADLINE - 1, DEADLINE] {
                                            let summary = Summary {
                                                i_asked,
                                                closed_by,
                                                deadline: DEADLINE,
                                                answerer_wrote,
                                                mine_latest,
                                                asker_latest_delivered,
                                                asker_latest_picked_up,
                                                mine_failed,
                                                failed,
                                            };
                                            let (word, reason, to_do) = word(&summary, now);
                                            let turn = if i_asked {
                                                word == Word::Replied
                                            } else {
                                                matches!(word, Word::Delivered | Word::PickedUp)
                                            };
                                            assert_eq!(to_do, turn, "{summary:?} at {now}");
                                            assert_eq!(reason.is_some(), word == Word::Failed);
                                            assert!(i_asked || word != Word::Sent, "{summary:?}");
                                            if !seen.contains(&(i_asked, word)) {
                                                seen.push((i_asked, word));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        // Control: the grid reaches every word each side can read.
        assert_eq!(seen.len(), 7 + 6);
    }

    /// Bug caught: a kind of hidden character taken for plain words, or shown to a person as anything
    /// but its code: a control character, a bidi override or isolate, an invisible format character, a
    /// tag spelling out a hidden word, a variation selector, a line separator, a private use character
    /// or a blank letter. Each range's first and last character is tried, and the variation selectors
    /// inside the tag block.
    #[test]
    fn hidden_characters_are_found_and_shown_as_their_codes() {
        let hidden = "\u{0}\n\u{1F}\u{7F}\u{9F}\u{AD}\u{34F}\u{600}\u{605}\u{61C}\u{6DD}\u{70F}\u{890}\
            \u{891}\u{8E2}\u{115F}\u{1160}\u{17B4}\u{17B5}\u{180B}\u{180F}\u{200B}\u{200F}\
            \u{2028}\u{202E}\u{2060}\u{206F}\u{2800}\u{3164}\u{E000}\u{F8FF}\u{FDD0}\u{FDEF}\
            \u{FE00}\u{FE0F}\u{FEFF}\u{FFA0}\u{FFF0}\u{FFFB}\u{FFFE}\u{FFFF}\u{110BD}\u{110CD}\
            \u{13430}\u{1343F}\u{1BCA0}\u{1BCA3}\u{1D159}\u{1D173}\u{1D17A}\u{E0000}\u{E0100}\
            \u{E01EF}\u{E0FFF}\u{F0000}\u{10FFFF}";
        for character in hidden.chars() {
            let text = format!("a{character}b");
            let code = format!("\\u{{{:x}}}", u32::from(character));
            assert!(has_hidden_characters(&text), "{code}");
            assert_eq!(with_hidden_shown(&text), format!("a{code}b"));
        }
        // Control: plain words, accents and emoji among them, are neither.
        let plain = "abc caf\u{e9} \u{1F469}";
        assert!(!has_hidden_characters(plain));
        assert_eq!(with_hidden_shown(plain), plain);
    }
}
