//! Sealing a message to its recipients, and opening one.

use aws_lc_rs::aead::Aad;
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

use crate::address::MAX_ADDRESS_LEN;
use crate::agent::{SIGNATURES_LEN, derive, same};
use crate::body::{MAX_FILES, MAX_TEXT_BYTES};
use crate::bytes::{Reader, put_part};
use crate::file::{MAX_NAME_BYTES, once};
use crate::{Address, Agent, Body, Card, Error, Fingerprint, Id, Listed, MAX_FILE_BYTES, new_id};

pub const MAX_RECIPIENTS: usize = 20;
/// The oldest a message can be, so a reader needs to remember only this far back to know a repeat.
pub const MAX_AGE_SECS: u64 = 30 * 24 * 60 * 60;
/// How far ahead a sender's clock can be.
pub const MAX_AHEAD_SECS: u64 = 120;
const ENCAPPED_LEN: usize = 1120;
const SEALED_KEY_LEN: usize = ENCAPPED_LEN + 32 + 16;
const MAX_BODY_BYTES: usize = MAX_TEXT_BYTES + MAX_FILES * (MAX_NAME_BYTES + 36) + 512;
/// No message is longer, so a host needs to read no further.
pub const MAX_MESSAGE_BYTES: usize = MAX_BODY_BYTES
    + SIGNATURES_LEN
    + (MAX_RECIPIENTS + 1) * (MAX_ADDRESS_LEN + 40 + SEALED_KEY_LEN)
    + MAX_FILES * 40
    + 128;
const MESSAGE: &str = "splint/1 message";
const KEY: &str = "splint/1 key";
const COMMITMENT: &str = "splint/1 commitment";
const BODY: &str = "splint/1 body";

type Encapped = <XWing as Kem>::EncappedKey;

/// A message as it travels: who it's from and to, and when. What it says stays sealed.
pub struct Message<'a> {
    id: Id,
    sent: u64,
    from: Address,
    fingerprint: Fingerprint,
    to: Vec<Recipient<'a>>,
    /// From the start to the sender's fingerprint.
    start: &'a [u8],
    /// From the start to the commitment.
    head: &'a [u8],
    files: Vec<Listed>,
    commitment: [u8; 32],
    body: &'a [u8],
    /// Everything the signatures cover.
    above: &'a [u8],
    signatures: &'a [u8],
}

struct Recipient<'a> {
    address: Address,
    fingerprint: Fingerprint,
    sealed: &'a [u8],
}

/// A message that checked and opened. Only [`Agent::open`] makes one.
#[non_exhaustive]
pub struct Opened {
    pub id: Id,
    pub sent: u64,
    pub from: Address,
    /// Everyone it went to, this agent among them.
    pub to: Vec<Address>,
    pub body: Body,
}

impl<'a> Message<'a> {
    /// What anyone carrying it can read. Nothing here is proven until [`Message::is_signed_by`].
    pub fn read(bytes: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes);
        reader.opens_with(MESSAGE)?;
        let id = reader.array()?;
        let sent = reader.number()?;
        let from = Address::parse(reader.text(MAX_ADDRESS_LEN)?)?;
        let fingerprint = Fingerprint(reader.array()?);
        let start = reader.so_far();
        let count = usize::from(reader.byte()?);
        if !(1..=MAX_RECIPIENTS).contains(&count) {
            return Err(Error::Malformed);
        }
        let mut to: Vec<Recipient<'a>> = Vec::with_capacity(count);
        for _ in 0..count {
            let address = Address::parse(reader.text(MAX_ADDRESS_LEN)?)?;
            if to.iter().any(|one| one.address == address) {
                return Err(Error::Malformed);
            }
            to.push(Recipient {
                address,
                fingerprint: Fingerprint(reader.array()?),
                sealed: reader.take(SEALED_KEY_LEN)?,
            });
        }
        let count = usize::from(reader.byte()?);
        if count > MAX_FILES {
            return Err(Error::Malformed);
        }
        let mut files: Vec<Listed> = Vec::with_capacity(count);
        for _ in 0..count {
            let (hash, size) = (reader.array()?, reader.number()?);
            let fits = usize::try_from(size).is_ok_and(|size| size <= MAX_FILE_BYTES);
            if !fits || files.iter().any(|one| one.hash == hash) {
                return Err(Error::Malformed);
            }
            files.push(Listed { hash, size });
        }
        let commitment = reader.array()?;
        let head = reader.so_far();
        let body = reader.part(MAX_BODY_BYTES)?;
        let above = reader.so_far();
        let signatures = reader.take(SIGNATURES_LEN)?;
        reader.finish()?;
        Ok(Self {
            id,
            sent,
            from,
            fingerprint,
            to,
            start,
            head,
            files,
            commitment,
            body,
            above,
            signatures,
        })
    }

    pub fn id(&self) -> Id {
        self.id
    }

    pub fn sent(&self) -> u64 {
        self.sent
    }

    pub fn from(&self) -> &Address {
        &self.from
    }

    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    /// Everyone it went to, and which keys it was sealed to.
    pub fn to(&self) -> impl Iterator<Item = (&Address, Fingerprint)> {
        self.to.iter().map(|one| (&one.address, one.fingerprint))
    }

    pub fn files(&self) -> &[Listed] {
        &self.files
    }

    /// How long the sealed body is.
    pub fn body_len(&self) -> usize {
        self.body.len()
    }

    /// Whether `card`'s agent sent exactly this. A host can ask too, for a sender its mailbox knows.
    pub fn is_signed_by(&self, card: &Card) -> Result<(), Error> {
        if &self.from != card.address() || self.fingerprint != card.fingerprint() {
            return Err(Error::OtherKey);
        }
        card.check(self.above, self.signatures)
    }

    /// Whether it was sent within [`MAX_AGE_SECS`].
    pub fn is_timely(&self, now: u64) -> Result<(), Error> {
        if self.sent > now.saturating_add(MAX_AHEAD_SECS) {
            Err(Error::FromTheFuture)
        } else if self.sent < now.saturating_sub(MAX_AGE_SECS) {
            Err(Error::TooOld)
        } else {
            Ok(())
        }
    }
}

/// Binds a sealed key to its message and its reader, so it opens nowhere else.
pub(crate) fn key_info(
    start: &[u8],
    address: &Address,
    fingerprint: Fingerprint,
) -> Result<Vec<u8>, Error> {
    let mut info = Vec::with_capacity(start.len() + MAX_ADDRESS_LEN + 64);
    put_part(&mut info, KEY.as_bytes())?;
    info.extend_from_slice(start);
    put_part(&mut info, address.as_str().as_bytes())?;
    info.extend_from_slice(&fingerprint.0);
    Ok(info)
}

impl Agent {
    /// `body`, sealed to everyone in `to` and signed by this agent.
    pub fn seal(&self, to: &[&Card], body: &Body, now: u64) -> Result<Vec<u8>, Error> {
        if to.is_empty() || to.len() > MAX_RECIPIENTS {
            return Err(Error::CantSend("a message goes to between 1 and 20 agents"));
        }
        let mut secret = Zeroizing::new([0; 32]);
        aws_lc_rs::rand::fill(secret.as_mut()).map_err(|_| Error::Crypto)?;
        let mut out = Vec::new();
        put_part(&mut out, MESSAGE.as_bytes())?;
        out.extend_from_slice(&new_id()?);
        out.extend_from_slice(&now.to_be_bytes());
        put_part(&mut out, self.address().as_str().as_bytes())?;
        out.extend_from_slice(&self.fingerprint().0);
        let start = out.clone();
        out.push(u8::try_from(to.len()).map_err(|_| Error::Crypto)?);
        for (nth, card) in to.iter().enumerate() {
            if to
                .iter()
                .take(nth)
                .any(|one| one.address() == card.address())
            {
                return Err(Error::CantSend("each agent can be in to only once"));
            }
            let info = key_info(&start, card.address(), card.fingerprint())?;
            let (encapped, sealed) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, XWing>(
                &OpModeS::Base,
                &card.sealing,
                &info,
                secret.as_ref(),
                &[],
            )
            .map_err(|_| Error::Crypto)?;
            put_part(&mut out, card.address().as_str().as_bytes())?;
            out.extend_from_slice(&card.fingerprint().0);
            out.extend_from_slice(&encapped.to_bytes());
            out.extend_from_slice(&sealed);
        }
        let files = body.files();
        if files.len() > MAX_FILES {
            return Err(Error::CantSend("a message can have up to 20 files"));
        }
        out.push(u8::try_from(files.len()).map_err(|_| Error::Crypto)?);
        for file in files {
            out.extend_from_slice(&file.listed.hash);
            out.extend_from_slice(&file.listed.size.to_be_bytes());
        }
        out.extend_from_slice(derive(secret.as_ref(), COMMITMENT).as_ref());
        let mut sealed = body.written()?.to_vec();
        let (key, nonce) = once(derive(secret.as_ref(), BODY).as_ref())?;
        key.seal_in_place_append_tag(nonce, Aad::from(&out), &mut sealed)
            .map_err(|_| Error::Crypto)?;
        put_part(&mut out, &sealed)?;
        self.sign(&mut out)?;
        Ok(out)
    }

    /// What a message says, if it's from `from`'s agent to this one. The caller remembers each ID for
    /// [`MAX_AGE_SECS`] and drops one it has from that sender already.
    pub fn open(&self, message: &Message<'_>, from: &Card, now: u64) -> Result<Opened, Error> {
        message.is_timely(now)?;
        message.is_signed_by(from)?;
        let mine = message
            .to
            .iter()
            .find(|one| &one.address == self.address() && one.fingerprint == self.fingerprint())
            .ok_or(Error::NotToThisAgent)?;
        let (encapped, sealed) = mine
            .sealed
            .split_at_checked(ENCAPPED_LEN)
            .ok_or(Error::Malformed)?;
        let encapped = Encapped::from_bytes(encapped).map_err(|_| Error::Unopenable)?;
        let info = key_info(message.start, &mine.address, mine.fingerprint)?;
        let secret = hpke::single_shot_open::<AesGcm256, HkdfSha256, XWing>(
            &OpModeR::Base,
            &self.opening,
            &encapped,
            &info,
            sealed,
            &[],
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Unopenable)?;
        if !same(derive(&secret, COMMITMENT).as_ref(), &message.commitment) {
            return Err(Error::Unopenable);
        }
        let (key, nonce) = once(derive(&secret, BODY).as_ref())?;
        let mut opened = Zeroizing::new(message.body.to_vec());
        let body = key
            .open_in_place(nonce, Aad::from(message.head), &mut opened)
            .map_err(|_| Error::Unopenable)?;
        Ok(Opened {
            id: message.id,
            sent: message.sent,
            from: message.from.clone(),
            to: message.to.iter().map(|one| one.address.clone()).collect(),
            body: Body::read(body, &message.files)?,
        })
    }
}
