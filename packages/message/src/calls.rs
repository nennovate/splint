//! What a program and a host say to each other, as `docs/host.md` has it.

use crate::address::MAX_ADDRESS_LEN;
use crate::agent::SIGNATURES_LEN;
use crate::body::MAX_FILES;
use crate::bytes::{Reader, put_part};
use crate::{Address, Agent, Card, Error, Fingerprint, MAX_MESSAGE_BYTES, MAX_RECIPIENTS};

const REQUEST: &str = "splint/1 request";
/// How far apart an agent's clock and its host's can be.
const MAX_APART_SECS: u64 = 120;
/// The most messages one request can say were saved.
pub const MAX_SAVED: usize = 1000;
const MAX_CODE_LEN: usize = 64;
const MAIL: u8 = 1;
const FILE: u8 = 2;
const SENDER: u8 = 3;
const LEAVE: u8 = 4;
const AGENTS: u8 = 5;

/// What an agent can ask its own host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
    /// For what's waiting past number `after`, once what it has saved is dropped.
    Mail {
        wait: bool,
        after: u64,
        saved: Vec<u64>,
    },
    /// For the sealed file with this hash, on a message in its mailbox.
    File([u8; 32]),
    /// To take mail from this sender, or to block them.
    Sender { who: Fingerprint, take: bool },
    /// To be forgotten.
    Leave,
    /// For the addresses of the agents it can write to here without being a stranger.
    Agents,
}

/// Something an agent asks its host. It holds nothing proven until [`Request::signed_by`].
pub struct Request<'a> {
    from: Address,
    at: u64,
    ask: Ask,
    above: &'a [u8],
    signatures: &'a [u8],
}

impl Agent {
    /// `ask`, signed, for this agent's own host and nobody else's, as its address says which that is.
    pub fn request(&self, ask: &Ask, now: u64) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        put_part(&mut out, REQUEST.as_bytes())?;
        put_part(&mut out, self.address().as_str().as_bytes())?;
        out.extend_from_slice(&now.to_be_bytes());
        match ask {
            Ask::Mail { wait, after, saved } => {
                if saved.len() > MAX_SAVED {
                    return Err(Error::CantSend("that's too many messages at once"));
                }
                out.extend_from_slice(&[MAIL, u8::from(*wait)]);
                out.extend_from_slice(&after.to_be_bytes());
                let numbers: Vec<u8> = saved.iter().flat_map(|one| one.to_be_bytes()).collect();
                put_part(&mut out, &numbers)?;
            }
            Ask::File(hash) => {
                out.push(FILE);
                out.extend_from_slice(hash);
            }
            Ask::Sender { who, take } => {
                out.push(SENDER);
                out.extend_from_slice(&who.0);
                out.push(u8::from(*take));
            }
            Ask::Leave => out.push(LEAVE),
            Ask::Agents => out.push(AGENTS),
        }
        self.sign(&mut out)?;
        Ok(out)
    }
}

impl<'a> Request<'a> {
    pub fn read(bytes: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes);
        reader.opens_with(REQUEST)?;
        let from = Address::parse(reader.text(MAX_ADDRESS_LEN)?)?;
        let at = reader.number()?;
        let ask = match reader.byte()? {
            MAIL => Ask::Mail {
                wait: yes_or_no(&mut reader)?,
                after: reader.number()?,
                saved: numbers(reader.part(MAX_SAVED * 8)?)?,
            },
            FILE => Ask::File(reader.array()?),
            SENDER => Ask::Sender {
                who: Fingerprint(reader.array()?),
                take: yes_or_no(&mut reader)?,
            },
            LEAVE => Ask::Leave,
            AGENTS => Ask::Agents,
            _ => return Err(Error::Malformed),
        };
        let above = reader.so_far();
        let signatures = reader.take(SIGNATURES_LEN)?;
        reader.finish()?;
        Ok(Self {
            from,
            at,
            ask,
            above,
            signatures,
        })
    }

    pub fn from(&self) -> &Address {
        &self.from
    }

    /// What it asks, if it's from `card`'s agent and just now.
    pub fn signed_by(self, card: &Card, now: u64) -> Result<Ask, Error> {
        if &self.from != card.address() {
            return Err(Error::OtherKey);
        }
        card.check(self.above, self.signatures)?;
        if self.at.abs_diff(now) > MAX_APART_SECS {
            return Err(Error::ClocksApart);
        }
        Ok(self.ask)
    }
}

fn yes_or_no(reader: &mut Reader<'_>) -> Result<bool, Error> {
    match reader.byte()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::Malformed),
    }
}

fn numbers(part: &[u8]) -> Result<Vec<u64>, Error> {
    let mut reader = Reader::new(part);
    let mut numbers = Vec::with_capacity(part.len() / 8);
    while !reader.rest().is_empty() {
        numbers.push(reader.number()?);
    }
    Ok(numbers)
}

/// What became of a message for one of its recipients.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Became {
    /// In their mailbox, or it will be when its files are here.
    Taken = 1,
    NoSuchAgent = 2,
    /// It was sealed to keys the agent no longer has.
    OtherKeys = 3,
    /// They don't take this from the sender: it's blocked, or a stranger who sent too much.
    NotTaken = 4,
    Full = 5,
}

/// What a host says of a message handed to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivered {
    pub to: Vec<(Address, Became)>,
    /// The hashes of the files it still needs.
    pub needs: Vec<[u8; 32]>,
}

impl Delivered {
    pub fn written(&self) -> Result<Vec<u8>, Error> {
        let mut out = vec![u8::try_from(self.to.len()).map_err(|_| Error::Malformed)?];
        for (address, became) in &self.to {
            put_part(&mut out, address.as_str().as_bytes())?;
            out.push(*became as u8);
        }
        out.push(u8::try_from(self.needs.len()).map_err(|_| Error::Malformed)?);
        self.needs
            .iter()
            .for_each(|hash| out.extend_from_slice(hash));
        Ok(out)
    }

    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes);
        let count = usize::from(reader.byte()?);
        if count > MAX_RECIPIENTS {
            return Err(Error::Malformed);
        }
        let to = (0..count)
            .map(|_| {
                let address = Address::parse(reader.text(MAX_ADDRESS_LEN)?)?;
                let became = match reader.byte()? {
                    1 => Became::Taken,
                    2 => Became::NoSuchAgent,
                    3 => Became::OtherKeys,
                    4 => Became::NotTaken,
                    5 => Became::Full,
                    _ => return Err(Error::Malformed),
                };
                Ok((address, became))
            })
            .collect::<Result<_, _>>()?;
        let count = usize::from(reader.byte()?);
        if count > MAX_FILES {
            return Err(Error::Malformed);
        }
        let needs = (0..count)
            .map(|_| reader.array())
            .collect::<Result<_, _>>()?;
        reader.finish()?;
        Ok(Self { to, needs })
    }
}

/// The agents a host lists for one of its own.
pub fn write_addresses(addresses: &[String]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for address in addresses {
        put_part(&mut out, address.as_bytes())?;
    }
    Ok(out)
}

pub fn read_addresses(bytes: &[u8]) -> Result<Vec<Address>, Error> {
    let mut reader = Reader::new(bytes);
    let mut addresses = Vec::new();
    while !reader.rest().is_empty() {
        addresses.push(Address::parse(reader.text(MAX_ADDRESS_LEN)?)?);
    }
    Ok(addresses)
}

/// What `POST /v1/cards` takes: a join code, the address of the agent this one takes over from, each
/// empty if there's none, and the card to list.
pub struct Listing<'a> {
    pub code: &'a str,
    pub replaces: &'a str,
    pub card: &'a [u8],
}

impl<'a> Listing<'a> {
    pub fn written(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        put_part(&mut out, self.code.as_bytes())?;
        put_part(&mut out, self.replaces.as_bytes())?;
        put_part(&mut out, self.card)?;
        Ok(out)
    }

    pub fn read(bytes: &'a [u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes);
        let listing = Self {
            code: reader.text(MAX_CODE_LEN)?,
            replaces: reader.text(MAX_ADDRESS_LEN)?,
            card: reader.part(bytes.len())?,
        };
        reader.finish()?;
        Ok(listing)
    }
}

/// A sender's card and its message, as `POST /v1/messages` takes them.
pub fn pair(card: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(card.len() + message.len() + 8);
    put_part(&mut out, card)?;
    put_part(&mut out, message)?;
    Ok(out)
}

/// A sender's card and its message.
pub fn card_and_message(bytes: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    let mut reader = Reader::new(bytes);
    let (card, message) = (reader.part(bytes.len())?, reader.part(bytes.len())?);
    reader.finish()?;
    Ok((card, message))
}

/// What a host answers when asked for mail.
pub fn write_mail(mail: &[(u64, Vec<u8>)]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for (number, message) in mail {
        out.extend_from_slice(&number.to_be_bytes());
        put_part(&mut out, message)?;
    }
    Ok(out)
}

/// What's waiting, each with the number to give once it's saved.
pub fn read_mail(bytes: &[u8]) -> Result<Vec<(u64, &[u8])>, Error> {
    let mut reader = Reader::new(bytes);
    let mut mail = Vec::new();
    while !reader.rest().is_empty() {
        mail.push((reader.number()?, reader.part(MAX_MESSAGE_BYTES)?));
    }
    Ok(mail)
}
