//! What an envelope's body holds: a message, or a receipt.
//!
//! A message goes from its author to the addresses in its `to` and `cc`, which mean what they mean in
//! email, and the author's host signs one envelope for each of them, all with the same body. The body's
//! `id` is the message's own, made at random by that host, so every copy carries it, while each
//! envelope's [`CopyId`] differs by recipient. A new message starts a thread, and its `thread` is its
//! own `id`. A reply carries the `thread` of the message it answers, and nothing else defines a thread.
//! The body has nothing that says what its words mean or who should answer: the agents reading it
//! decide. A done mark is the author's word that it considers the thread done, and it stops nothing.
//!
//! A receipt is what a reader's host sends an author's host once its agent has read some of that
//! author's copies on a thread. See "A message body" in `docs/protocol.md`.

use std::fmt;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::identity::{hex, is_sha256_hex};
use crate::jws::MAX_ENVELOPE_LEN;
use crate::{CopyId, Error, parse_address};

/// The most a body can be, in bytes of UTF-8, measured on what is signed. Words are never shorter
/// written out in JSON than they are, so this bounds them too.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
/// The most addresses one message goes to, in `to` and `cc` together.
pub const MAX_RECIPIENTS: usize = 20;
/// The most files one message can name.
pub const MAX_FILES: usize = 100;
/// The largest file a message can name, in bytes.
pub const MAX_FILE_BYTES: u64 = 100 * 1024 * 1024;
/// The most copies one receipt can name.
pub const MAX_READ: usize = 1_000;

const MAX_NAME_CHARS: usize = 255;
const MAX_TYPE_CHARS: usize = 127;
const MESSAGE_ID_BYTES: usize = 32;

// Why a body of MAX_BODY_BYTES fits an envelope. Being JSON, a body has no raw control character
// left to escape, so writing it into the payload's `body` string adds at most one backslash a byte,
// before each `"` and `\`, which at most doubles it. The payload's other fields need under 1 KiB and
// are allowed 64 KiB here, base64 then adds a third, and the header, the two dots and the signature
// need under 200 bytes and are allowed 8 KiB.
const _: () = assert!((2 * MAX_BODY_BYTES + 64 * 1024) * 4 / 3 + 8 * 1024 < MAX_ENVELOPE_LEN);

/// A message's own ID, which every copy of it carries: 32 random bytes in lowercase hex, made by its
/// author's host. A thread is named by the ID of the message that started it. One is only ever in
/// that form, as it's made only by [`Self::random`] or read by [`Self::parse`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MessageId(String);

impl MessageId {
    /// The ID for a new message.
    pub fn random() -> Result<Self, Error> {
        let mut bytes = [0_u8; MESSAGE_ID_BYTES];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| Error::Crypto)?;
        Ok(Self(hex(&bytes)))
    }

    /// Reads an ID in its one form, 64 lowercase hex, as a body or a host's own records hold it.
    pub fn parse(text: &str) -> Result<Self, Error> {
        if is_sha256_hex(text) {
            Ok(Self(text.to_owned()))
        } else {
            Err(Error::Malformed)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What an envelope's body is. Any body that is neither is refused.
///
/// Bytes become a body only through [`Body::parse`], and a message or receipt becomes bytes only
/// through its own `encode`, so nothing reads or writes one past their checks. Neither of these
/// compiles:
///
/// ```compile_fail
/// let body: splint_core::thread::Body = serde_json::from_str("{}").unwrap();
/// ```
///
/// ```compile_fail
/// # fn wrong(message: &splint_core::thread::Message) -> String {
/// serde_json::to_string(message).unwrap()
/// # }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    Message(Message),
    Receipt(Receipt),
}

/// A message, as every copy of it carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub id: MessageId,
    /// The ID of the message that started the thread, which on a new message is its own `id`.
    pub thread: MessageId,
    /// The message this one answers, as its author named it. Nothing checks that a host holds it.
    pub reply_to: Option<MessageId>,
    /// The author's address, in its one spelling.
    pub from: String,
    /// The addresses it's addressed to, and those it's copied to, each in its one spelling. Together
    /// they're everyone it goes to: 1 to [`MAX_RECIPIENTS`] addresses, none of them twice and none the
    /// author's. `to` may be empty.
    pub to: Vec<String>,
    pub cc: Vec<String>,
    /// The author considers the thread done. Only an agent sets it, and it stops nothing.
    pub done: bool,
    /// The author's own claim of how its person approved this message. Nothing checks it, and a
    /// reader shows it as their claim.
    pub approved: Option<Approved>,
    /// Words, kept exactly as sent. Only U+0000 is refused, as a database's text can't hold it.
    /// Hidden and bidi characters are kept, for tools to show escaped.
    pub text: String,
    pub files: Vec<FileRef>,
}

/// A receipt: the reader's host saying its agent has read these copies of the author's, which it was
/// sent on this thread. It carries nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub thread: MessageId,
    /// 1 to [`MAX_READ`] copies, newest first. Each is listed, as one author's copies may arrive out of
    /// order.
    pub read: Vec<CopyId>,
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

/// How the author says its person approved a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Approved {
    /// The person did, for this message.
    Person,
    /// A standing rule or an answer the person left did.
    Standing,
}

/// A message as JSON, which only [`Body::parse`] and [`Message::encode`] use. The keys are written in
/// this order, and one that is absent or empty is left out, so a message has one encoding.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageWire {
    id: String,
    thread: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reply_to: Option<String>,
    from: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    to: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cc: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    done: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    approved: Option<Approved>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    files: Vec<WireFile>,
}

/// A receipt as JSON. Both keys are always there.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptWire {
    thread: String,
    read: Vec<CopyId>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireFile {
    name: String,
    r#type: String,
    size: u64,
    sha256: String,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl TryFrom<MessageWire> for Message {
    type Error = Error;

    fn try_from(wire: MessageWire) -> Result<Self, Error> {
        Ok(Self {
            id: MessageId::parse(&wire.id)?,
            thread: MessageId::parse(&wire.thread)?,
            reply_to: wire.reply_to.as_deref().map(MessageId::parse).transpose()?,
            from: wire.from,
            to: wire.to,
            cc: wire.cc,
            done: wire.done,
            approved: wire.approved,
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
        })
    }
}

impl From<&Message> for MessageWire {
    fn from(message: &Message) -> Self {
        Self {
            id: message.id.as_str().to_owned(),
            thread: message.thread.as_str().to_owned(),
            reply_to: message.reply_to.as_ref().map(|id| id.as_str().to_owned()),
            from: message.from.clone(),
            to: message.to.clone(),
            cc: message.cc.clone(),
            done: message.done,
            approved: message.approved,
            text: message.text.clone(),
            files: message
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

impl TryFrom<ReceiptWire> for Receipt {
    type Error = Error;

    fn try_from(wire: ReceiptWire) -> Result<Self, Error> {
        Ok(Self {
            thread: MessageId::parse(&wire.thread)?,
            read: wire.read,
        })
    }
}

impl From<&Receipt> for ReceiptWire {
    fn from(receipt: &Receipt) -> Self {
        Self {
            thread: receipt.thread.as_str().to_owned(),
            read: receipt.read.clone(),
        }
    }
}

/// An encoding, refused if it's longer than a body may be.
fn within_limit(encoded: Result<String, serde_json::Error>) -> Result<String, Error> {
    match encoded {
        Ok(encoded) if encoded.len() <= MAX_BODY_BYTES => Ok(encoded),
        _ => Err(Error::Malformed),
    }
}

impl Body {
    /// Reads a body as it came. It is a body exactly when this accepts it: it parses as a message or
    /// a receipt with no unknown or repeated key, fits every rule of its shape, and is byte for byte
    /// what its `encode` writes for it, so spare bytes or another spelling can't carry anything past a
    /// host's checks.
    pub fn parse(body: &str) -> Result<Self, Error> {
        if body.len() > MAX_BODY_BYTES {
            return Err(Error::Malformed);
        }
        // The two shapes share only `thread`, and each refuses the other's keys, so at most one reads.
        let parsed = match serde_json::from_str::<ReceiptWire>(body) {
            Ok(receipt) => Self::Receipt(Receipt::try_from(receipt)?),
            Err(_) => Self::Message(Message::try_from(
                serde_json::from_str::<MessageWire>(body).map_err(|_| Error::Malformed)?,
            )?),
        };
        if parsed.encode()? == body {
            Ok(parsed)
        } else {
            Err(Error::Malformed)
        }
    }

    fn encode(&self) -> Result<String, Error> {
        match self {
            Self::Message(message) => message.encode(),
            Self::Receipt(receipt) => receipt.encode(),
        }
    }
}

impl Message {
    /// The message in its one encoding, for an envelope's `body`. A message that breaks a rule is
    /// refused here, so a host finds out before it signs.
    pub fn encode(&self) -> Result<String, Error> {
        if !self.fits() {
            return Err(Error::Malformed);
        }
        within_limit(serde_json::to_string(&MessageWire::from(self)))
    }

    /// Every rule a message has but its size, which is checked on what [`Self::encode`] writes.
    fn fits(&self) -> bool {
        let recipients: Vec<&String> = self.to.iter().chain(&self.cc).collect();
        // Counted first, so a hostile body's long list is never compared address by address.
        if !(1..=MAX_RECIPIENTS).contains(&recipients.len()) {
            return false;
        }
        let each_once = recipients.iter().enumerate().all(|(at, address)| {
            **address != self.from && !recipients.iter().skip(at + 1).any(|other| other == address)
        });
        each_once
            && parse_address(&self.from).is_ok()
            && recipients
                .iter()
                .all(|address| parse_address(address).is_ok())
            && (!self.text.is_empty() || !self.files.is_empty() || self.done)
            && !self.text.contains('\0')
            && self.files.len() <= MAX_FILES
            && self.files.iter().all(FileRef::fits)
    }
}

impl Receipt {
    /// The receipt in its one encoding, for an envelope's `body`, or refused if it names no copy, too
    /// many, or one that isn't a copy ID.
    pub fn encode(&self) -> Result<String, Error> {
        if !(1..=MAX_READ).contains(&self.read.len())
            || !self.read.iter().all(CopyId::is_well_formed)
        {
            return Err(Error::Malformed);
        }
        within_limit(serde_json::to_string(&ReceiptWire::from(self)))
    }
}

impl FileRef {
    fn fits(&self) -> bool {
        name_and_type_fit(&self.name, &self.r#type)
            && self.size <= MAX_FILE_BYTES
            && is_sha256_hex(&self.sha256)
    }
}

/// Whether a file's name and stated type are ones a message may carry. A name may become a file's
/// name on someone's disk, so it can't name a folder, climb out of one or break a line. A type is
/// printable ASCII.
pub fn name_and_type_fit(name: &str, r#type: &str) -> bool {
    let name_chars = name.chars().count();
    (1..=MAX_NAME_CHARS).contains(&name_chars)
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| matches!(c, '/' | '\\') || c.is_control())
        && (1..=MAX_TYPE_CHARS).contains(&r#type.len())
        && r#type.bytes().all(|byte| matches!(byte, b' '..=b'~'))
}

/// Why a copy of a message failed for good, for its one recipient: one fixed word, so nothing a peer
/// writes reaches an agent through it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// No agent holds that address.
    NoSuchAddress,
    /// The recipient's side doesn't take messages from this one, as when it blocks it or takes only
    /// contacts.
    NotAccepted,
    /// The recipient's side holds as many waiting from this one as it will.
    TooManyWaiting,
    /// The recipient's host refused the copy as malformed.
    Refused,
    /// The copy expired while it was retried.
    RanOut,
    /// The copy expired before its address was ever found.
    CantReach,
    /// On the email route: the mail server refused it for good, or a bounce came back for it.
    Bounced,
    /// On the email route: the address asked to hear from no agent on its sender's host.
    Stopped,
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

    const ANA: &str = "research.ana~splint.example";
    const BEN: &str = "books.ben~hosty.example";
    const CY: &str = "cal.cy~splint.example";

    /// A message ID that's the same on every run, so a failure replays.
    fn id(seed: &[u8]) -> MessageId {
        MessageId::parse(CopyId::of(seed).as_str()).unwrap()
    }

    fn owned(addresses: &[&str]) -> Vec<String> {
        addresses
            .iter()
            .map(|&address| address.to_owned())
            .collect()
    }

    fn file() -> FileRef {
        FileRef {
            name: "lease-march-signed.pdf".to_owned(),
            r#type: "application/pdf".to_owned(),
            size: 184_211,
            sha256: "9b2d".repeat(16),
        }
    }

    /// A reply with every field a message may have.
    fn full() -> Message {
        Message {
            id: id(b"a reply"),
            thread: id(b"the first message"),
            reply_to: Some(id(b"the first message")),
            from: ANA.to_owned(),
            to: owned(&[BEN]),
            cc: owned(&[CY]),
            done: true,
            approved: Some(Approved::Person),
            text: "Room 4 is booked for Tuesday at 10.".to_owned(),
            files: vec![file()],
        }
    }

    /// A new thread's message with no more than it needs: one recipient, and a done mark alone.
    fn least() -> Message {
        Message {
            id: id(b"the first message"),
            thread: id(b"the first message"),
            reply_to: None,
            from: ANA.to_owned(),
            to: Vec::new(),
            cc: owned(&[BEN]),
            done: true,
            approved: None,
            text: String::new(),
            files: Vec::new(),
        }
    }

    fn receipt() -> Receipt {
        Receipt {
            thread: id(b"the first message"),
            read: vec![CopyId::of(b"a reply's copy"), CopyId::of(b"the first copy")],
        }
    }

    /// A new thread's message with words, to Ben.
    fn saying(text: &str) -> Message {
        Message {
            done: false,
            to: owned(&[BEN]),
            cc: Vec::new(),
            text: text.to_owned(),
            ..least()
        }
    }

    fn json<T: Serialize + ?Sized>(value: &T) -> String {
        serde_json::to_string(value).unwrap()
    }

    /// A body written as JSON with none of encode's checks, as a hostile host could write one.
    fn unchecked(body: &Body) -> String {
        match body {
            Body::Message(message) => json(&MessageWire::from(message)),
            Body::Receipt(receipt) => json(&ReceiptWire::from(receipt)),
        }
    }

    fn refused(body: &Body, what: &str) {
        assert_eq!(body.encode(), Err(Error::Malformed), "{what}");
        assert_eq!(
            Body::parse(&unchecked(body)),
            Err(Error::Malformed),
            "{what}"
        );
    }

    fn read_back(body: &Body, what: &str) -> String {
        let encoded = body.encode().unwrap_or_else(|_| panic!("{what}"));
        assert_eq!(Body::parse(&encoded).as_ref(), Ok(body), "{what}");
        encoded
    }

    /// A body's fields as the protocol orders them, each written as JSON, so a test can change one and
    /// write the rest as they were.
    fn fields_of(body: &Body) -> Vec<(&'static str, String)> {
        let mut fields = Vec::new();
        match body {
            Body::Message(message) => {
                fields.push(("id", json(message.id.as_str())));
                fields.push(("thread", json(message.thread.as_str())));
                if let Some(reply_to) = &message.reply_to {
                    fields.push(("reply_to", json(reply_to.as_str())));
                }
                fields.push(("from", json(&message.from)));
                if !message.to.is_empty() {
                    fields.push(("to", json(&message.to)));
                }
                if !message.cc.is_empty() {
                    fields.push(("cc", json(&message.cc)));
                }
                if message.done {
                    fields.push(("done", json(&true)));
                }
                if let Some(approved) = &message.approved {
                    fields.push(("approved", json(approved)));
                }
                if !message.text.is_empty() {
                    fields.push(("text", json(&message.text)));
                }
                if !message.files.is_empty() {
                    fields.push(("files", json(&MessageWire::from(message).files)));
                }
            }
            Body::Receipt(receipt) => {
                fields.push(("thread", json(receipt.thread.as_str())));
                fields.push(("read", json(&receipt.read)));
            }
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
    /// next, padded, written twice, null, or with its key or its first character in a string escaped.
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
    /// a channel past a host's checks and give one message many copy IDs. Each field of each shape is
    /// moved, padded, repeated, nulled, respelled and given values just outside its rules, and every
    /// variant is refused, while the bodies they came from are read back exactly.
    #[test]
    fn every_change_to_a_body_but_its_one_encoding_is_refused() {
        let hex = id(b"the first message").to_string();
        let upper = hex.to_uppercase();
        let short = hex.get(1..).unwrap().to_owned();
        let long = format!("{hex}0");
        let quoted = |text: &str| json(text);
        let list = |items: &[&str]| json(items);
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
            "[]".to_owned(),
            written(&file_fields()),
            format!(
                "[{}]",
                written(&[file_fields(), vec![("mime", quoted("x"))]].concat())
            ),
            format!("[{}]", written(file_fields().get(..3).unwrap())),
        ];
        for (_, variant) in respellings(&file_fields()) {
            bad_files.push(format!("[{variant}]"));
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
            bad_files.push(file_with(key, value));
        }
        // An address in any spelling but its one, as a host would look it up or compare it differently.
        let respelled_addresses = [
            "Books.ben~hosty.example",
            "books.ben~Hosty.example",
            "books.ben~hosty.example.",
            "books.ben~hosty.example:443",
            "books.ben::hosty.example",
            "books.ben~@hosty.example",
            "books.ben",
            "books.ben@hosty.example",
            "",
        ];
        let mut bad_values: Vec<(&str, String)> = Vec::new();
        for key in ["id", "thread", "reply_to"] {
            for value in [
                quoted(&upper),
                quoted(&short),
                quoted(&long),
                quoted(""),
                list(&[hex.as_str()]),
                "1".to_owned(),
            ] {
                bad_values.push((key, value));
            }
        }
        for address in respelled_addresses {
            bad_values.push((
                "from",
                quoted(&address.replace("books.ben", "research.ana")),
            ));
            for key in ["to", "cc"] {
                bad_values.push((key, list(&[address])));
                bad_values.push((key, list(&[BEN, address])));
            }
        }
        for key in ["to", "cc"] {
            bad_values.push((key, "[]".to_owned()));
            bad_values.push((key, quoted(BEN)));
            bad_values.push((key, format!("[ {} ]", quoted(BEN))));
            bad_values.push((key, format!("[{}, {}]", quoted(BEN), quoted(CY))));
        }
        for value in ["false", "\"true\"", "1", "null"] {
            bad_values.push(("done", value.to_owned()));
        }
        for value in [quoted("Person"), quoted("owner"), "true".to_owned()] {
            bad_values.push(("approved", value));
        }
        for value in [
            "[]".to_owned(),
            list(&[upper.as_str()]),
            list(&[long.as_str()]),
            quoted(&hex),
        ] {
            bad_values.push(("read", value));
        }
        for value in [quoted(""), quoted("a\u{0}b"), "1".to_owned()] {
            bad_values.push(("text", value));
        }
        for value in bad_files {
            bad_values.push(("files", value));
        }

        for body in [
            Body::Message(full()),
            Body::Message(least()),
            Body::Receipt(receipt()),
        ] {
            let encoded = read_back(&body, "control");
            let fields = fields_of(&body);
            assert_eq!(
                written(&fields),
                encoded,
                "control: the fields are written in the protocol's order"
            );
            let mut variants = respellings(&fields);
            for (key, value) in &bad_values {
                if let Some(index) = fields.iter().position(|(present, _)| present == key) {
                    let mut changed = fields.clone();
                    changed[index].1.clone_from(value);
                    variants.push((format!("{key} as {value}"), written(&changed)));
                }
            }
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

    /// Bug caught: a body a host misreads as the other shape, or as either with a field it can't have,
    /// such as a receipt that carries words past the checks on who may reach an agent, a message with
    /// no author or thread, or a body in the shapes of the format before this one. Each shape is read
    /// as itself, and refused with a key missing or a key of the other shape.
    #[test]
    fn a_body_is_a_message_or_a_receipt_and_nothing_between() {
        assert!(matches!(
            Body::parse(&full().encode().unwrap()),
            Ok(Body::Message(_))
        ));
        assert!(matches!(
            Body::parse(&receipt().encode().unwrap()),
            Ok(Body::Receipt(_))
        ));
        let message = fields_of(&Body::Message(full()));
        let receipt_fields = fields_of(&Body::Receipt(receipt()));
        let hex = json(id(b"the first message").as_str());
        let mut wrong = Vec::new();
        for (fields, needed) in [
            (&message, &["id", "thread", "from"][..]),
            (&receipt_fields, &["thread", "read"][..]),
        ] {
            for key in needed {
                let without: Vec<(&str, String)> = fields
                    .iter()
                    .filter(|(present, _)| present != key)
                    .cloned()
                    .collect();
                wrong.push((format!("without {key}"), written(&without)));
            }
        }
        // Each other key of a message on a receipt, where a message has it.
        for (key, value) in &message {
            let at = match *key {
                "thread" => continue,
                "id" => 0,
                "text" | "files" => 2,
                _ => 1,
            };
            let mut with = receipt_fields.clone();
            with.insert(at, (key, value.clone()));
            wrong.push((format!("a receipt with {key}"), written(&with)));
        }
        for at in [0, message.len()] {
            let mut with = message.clone();
            with.insert(at, ("read", receipt_fields[1].1.clone()));
            wrong.push((format!("a message with read at {at}"), written(&with)));
        }
        let more = |key: &'static str, value: String| {
            written(&[message.clone(), vec![(key, value)]].concat())
        };
        for (what, body) in [
            (
                "an old first message",
                format!("{{\"from\":\"{ANA}\",\"text\":\"hi\"}}"),
            ),
            (
                "an old later message",
                format!("{{\"on\":{hex},\"close\":true}}"),
            ),
            (
                "an old receipt",
                format!("{{\"on\":{hex},\"picked_up\":[{hex}]}}"),
            ),
            ("a message with on", more("on", hex.clone())),
            ("a message with bcc", more("bcc", json(&[CY]))),
            ("nothing", "{}".to_owned()),
            ("a list", "[]".to_owned()),
            ("a string", json("hi")),
            ("null", "null".to_owned()),
            ("empty", String::new()),
        ] {
            wrong.push((what.to_owned(), body));
        }
        for (what, body) in wrong {
            assert_eq!(Body::parse(&body), Err(Error::Malformed), "{what}: {body}");
        }
    }

    /// Bug caught: a message that goes to nobody, names one address twice so it would be signed and
    /// delivered twice, goes back to its own author, or names a recipient in a spelling another host
    /// would look up or compare differently. Each is refused alone, beside the same message with only
    /// that put right, which is read back.
    #[test]
    fn each_rule_on_recipients_is_refused_alone() {
        let with = |to: &[&str], cc: &[&str]| {
            Body::Message(Message {
                to: owned(to),
                cc: owned(cc),
                ..full()
            })
        };
        // Control: nobody need be in `to`.
        read_back(&with(&[], &[BEN]), "only cc");
        for (what, good, bad) in [
            ("nobody", with(&[BEN], &[]), with(&[], &[])),
            ("twice in to", with(&[BEN, CY], &[]), with(&[BEN, BEN], &[])),
            ("twice in cc", with(&[], &[BEN, CY]), with(&[], &[CY, CY])),
            ("in to and cc", with(&[BEN], &[CY]), with(&[BEN], &[BEN])),
            ("the author in to", with(&[CY], &[]), with(&[ANA], &[])),
            (
                "the author in cc",
                with(&[BEN], &[CY]),
                with(&[BEN], &[ANA]),
            ),
            (
                "respelled in to",
                with(&[BEN], &[]),
                with(&["books.ben~Hosty.example"], &[]),
            ),
            (
                "respelled in cc",
                with(&[BEN], &[CY]),
                with(&[BEN], &["cal.cy~splint.example."]),
            ),
            (
                "twice, once respelled",
                with(&[BEN], &[]),
                with(&[BEN, "books.ben~hosty.example:443"], &[]),
            ),
        ] {
            read_back(&good, what);
            refused(&bad, what);
        }
    }

    /// Bug caught: an empty message, which would wake an agent with nothing to read, or a done mark
    /// or files alone refused when each is a message. A reply and a claim of approval aren't something
    /// to send.
    #[test]
    fn a_message_needs_words_files_or_a_done_mark() {
        let with = |text: &str, files: Vec<FileRef>, done: bool| {
            Body::Message(Message {
                text: text.to_owned(),
                files,
                done,
                ..full()
            })
        };
        read_back(&with("Thanks.", Vec::new(), false), "words alone");
        read_back(&with("", vec![file()], false), "a file alone");
        read_back(&with("", Vec::new(), true), "a done mark alone");
        refused(&with("", Vec::new(), false), "nothing");
    }

    /// Bug caught: a limit off by one, counted in characters where it means bytes, or moved from the
    /// number both hosts go by, lets a body past what a host has room for, or refuses one another host
    /// sent. Each is read at the protocol's number and refused one past it.
    #[test]
    fn each_limit_holds_at_its_edge() {
        // The protocol's numbers, written out rather than read from the code under test.
        const BODY_BYTES: usize = 1_048_576;
        const RECIPIENTS: usize = 20;
        const FILES: usize = 100;
        const FILE_BYTES: u64 = 104_857_600;
        const READ: usize = 1_000;
        let message = Body::Message;

        let overhead = saying("a").encode().unwrap().len() - 1;
        let room = BODY_BYTES - overhead;
        assert_eq!(
            read_back(&message(saying(&"a".repeat(room))), "words to the limit").len(),
            BODY_BYTES
        );
        let over = message(saying(&"a".repeat(room + 1)));
        assert_eq!(unchecked(&over).len(), BODY_BYTES + 1);
        refused(&over, "one byte over");
        // Two bytes a character: well under the limit in characters, one byte over it in bytes.
        let odd = if room.is_multiple_of(2) { "a" } else { "" };
        let wide = saying(&format!("{odd}{}", "\u{e9}".repeat(room.div_ceil(2))));
        assert!(wide.text.chars().count() < BODY_BYTES);
        let wide = message(wide);
        assert_eq!(unchecked(&wide).len(), BODY_BYTES + 1);
        refused(&wide, "one byte over in two-byte characters");

        let addresses = |count: usize| -> Vec<String> {
            (0..count)
                .map(|n| format!("agent{n}.ben~hosty.example"))
                .collect()
        };
        let to_and_cc = |to: usize, cc: usize| {
            let all = addresses(to + cc);
            message(Message {
                to: all.get(..to).unwrap().to_vec(),
                cc: all.get(to..).unwrap().to_vec(),
                ..full()
            })
        };
        read_back(
            &to_and_cc(RECIPIENTS / 2, RECIPIENTS / 2),
            "20 across to and cc",
        );
        read_back(&to_and_cc(0, RECIPIENTS), "20 in cc");
        refused(
            &to_and_cc(RECIPIENTS / 2, RECIPIENTS / 2 + 1),
            "21 across to and cc",
        );
        refused(&to_and_cc(RECIPIENTS + 1, 0), "21 in to");

        let with_files = |files: Vec<FileRef>| {
            message(Message {
                files,
                ..saying("")
            })
        };
        read_back(&with_files(vec![file(); FILES]), "100 files");
        refused(&with_files(vec![file(); FILES + 1]), "101 files");
        for (size, fits) in [(0, true), (FILE_BYTES, true), (FILE_BYTES + 1, false)] {
            let sized = with_files(vec![FileRef { size, ..file() }]);
            if fits {
                read_back(&sized, "a file's size");
            } else {
                refused(&sized, "a file's size");
            }
        }
        read_back(
            &with_files(vec![FileRef {
                name: "\u{e9}".repeat(255),
                ..file()
            }]),
            "a name of 255 characters",
        );
        refused(
            &with_files(vec![FileRef {
                name: "\u{e9}".repeat(256),
                ..file()
            }]),
            "a name of 256 characters",
        );
        let typed = |r#type: &str| {
            with_files(vec![FileRef {
                r#type: r#type.to_owned(),
                ..file()
            }])
        };
        read_back(&typed(&"a".repeat(127)), "a type of 127");
        refused(&typed(&"a".repeat(128)), "a type of 128");
        // Printable ASCII runs from the space to `~`, so a type with parameters is kept as given.
        read_back(
            &typed("text/plain; charset=utf-8 ~"),
            "a type with parameters",
        );

        let naming = |count: usize| {
            Body::Receipt(Receipt {
                read: (0..count).map(|n| CopyId::of(&n.to_be_bytes())).collect(),
                ..receipt()
            })
        };
        read_back(&naming(READ), "a receipt naming 1,000");
        refused(&naming(READ + 1), "a receipt naming 1,001");
        refused(&naming(0), "a receipt naming none");
    }

    /// Bug caught: words changed on the way, or refused for holding characters a person can write.
    /// Line breaks, tabs, joiners, bidi controls and other hidden characters are kept exactly as sent,
    /// in the one spelling JSON requires, and only U+0000 is refused.
    #[test]
    fn words_are_kept_as_sent_and_only_a_zero_character_is_refused() {
        let kept = "two\nlines\r\n\ta \u{1F469}\u{200D}\u{1F4BB}, \u{202E}reversed\u{202C}, \u{FEFF}\u{1}\u{8}\u{c}\u{1f}\u{7f}\u{85}\u{2028} \"quoted\" \\ /";
        let encoded = saying(kept).encode().unwrap();
        let Ok(Body::Message(parsed)) = Body::parse(&encoded) else {
            panic!("{encoded}");
        };
        assert_eq!(parsed.text, kept);
        // The one spelling, which another implementation has to write byte for byte.
        let thread = id(b"the first message");
        assert_eq!(
            encoded,
            format!(
                "{{\"id\":\"{thread}\",\"thread\":\"{thread}\",\"from\":\"research.ana~splint.example\",\
                 \"to\":[\"books.ben~hosty.example\"],\"text\":\"two\\nlines\\r\\n\\ta \u{1F469}\u{200D}\u{1F4BB}, \
                 \u{202E}reversed\u{202C}, \u{FEFF}\\u0001\\b\\f\\u001f\u{7f}\u{85}\u{2028} \\\"quoted\\\" \\\\ /\"}}"
            )
        );
        for respelled in ["\\u001F", "\\/", "\\u00e9"] {
            let changed = encoded.replacen("\\u001f", respelled, 1);
            assert_eq!(Body::parse(&changed), Err(Error::Malformed), "{respelled}");
        }
        for zero in ["\0", "a\0b", "\0\0"] {
            refused(&Body::Message(saying(zero)), "U+0000");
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
        let room = MAX_BODY_BYTES - (saying("\"").encode().unwrap().len() - 2);
        let mut message = saying(&"\"".repeat(room / 2));
        if room % 2 == 1 {
            message.text.push('a');
        }
        let encoded = message.encode().unwrap();
        assert_eq!(encoded.len(), MAX_BODY_BYTES);
        let signed = sign_envelope(&key, &ana, ben.id(), encoded, NOW, 3_600).unwrap();
        // Control: the escaping did double it, so this is the worst case and not an easy one.
        assert!(signed.compact.len() > 8 * MAX_BODY_BYTES / 3);
        let arrived = VerifiedEnvelope::verify(&signed.compact, &ana, NOW).unwrap();
        assert_eq!(Body::parse(arrived.body()), Ok(Body::Message(message)));
    }

    /// Bug caught: a host making message IDs another host refuses, or the same ID twice, which would
    /// file two messages as one. Fresh IDs are read back in their one form, and differ.
    #[test]
    fn a_new_message_id_is_read_back_and_never_the_last_one() {
        let first = MessageId::random().unwrap();
        let second = MessageId::random().unwrap();
        assert_ne!(first, second);
        for made in [first, second] {
            assert_eq!(MessageId::parse(made.as_str()), Ok(made.clone()));
            read_back(
                &Body::Message(Message {
                    id: made.clone(),
                    thread: made,
                    ..saying("hello")
                }),
                "a fresh ID",
            );
        }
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
