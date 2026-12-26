//! What two agents send each other, sealed and signed, as `docs/message-format.md` has it byte for byte.
//!
//! There's one format and no option in it. [`Agent::seal`] makes a message and [`Agent::open`] reads
//! one, and everything a host may know comes from [`Message::read`], which needs no key.

mod address;
mod agent;
mod body;
mod bytes;
mod calls;
mod file;
mod message;
mod sealing;

#[cfg(test)]
mod attacks;
#[cfg(test)]
mod vectors;

pub use address::{Address, is_domain, is_name};
pub use agent::{Agent, Card, Fingerprint, SECRET_LEN};
pub use body::{Body, MAX_FILES, MAX_TEXT_BYTES};
pub use calls::{
    Ask, Became, Delivered, Listing, MAX_SAVED, Request, card_and_message, pair, read_addresses,
    read_mail, write_addresses, write_mail,
};
pub use file::{FileRef, Listed, MAX_FILE_BYTES, is_safe_name, open_file, seal_file};
pub use message::{
    MAX_AGE_SECS, MAX_AHEAD_SECS, MAX_MESSAGE_BYTES, MAX_RECIPIENTS, Message, Opened,
};
pub use sealing::MAX_COVER_BYTES;

/// Names a message or a thread: 16 random bytes.
pub type Id = [u8; 16];

/// A new random name for a message or a thread.
pub fn new_id() -> Result<Id, Error> {
    let mut id = Id::default();
    aws_lc_rs::rand::fill(&mut id).map_err(|_| Error::Crypto)?;
    Ok(id)
}

/// Why something was refused. None of them carries any of what was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("this isn't in Splint's format")]
    Malformed,
    #[error("this was sent more than 30 days ago")]
    TooOld,
    #[error("this says it was sent in the future")]
    FromTheFuture,
    #[error("this is from a different key than the one held for its sender")]
    OtherKey,
    #[error("this wasn't signed by its sender, or was changed since")]
    Forged,
    #[error("the clocks on this computer and its host are more than 2 minutes apart")]
    ClocksApart,
    #[error("this isn't addressed to this agent")]
    NotToThisAgent,
    #[error("this can't be opened")]
    Unopenable,
    #[error("{0}")]
    CantSend(&'static str),
    #[error("a cryptographic step failed")]
    Crypto,
}
