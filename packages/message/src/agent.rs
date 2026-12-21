//! An agent's keys, and the card that lists their public halves.

use std::fmt;

use aws_lc_rs::signature::{
    ED25519, Ed25519KeyPair, KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use aws_lc_rs::{constant_time, digest, hmac};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hpke::kem::XWing;
use hpke::{Deserializable, Kem, Serializable};
use zeroize::Zeroizing;

use crate::address::MAX_ADDRESS_LEN;
use crate::bytes::{Reader, put_part};
use crate::{Address, Error};

pub(crate) type OpeningKey = <XWing as Kem>::PrivateKey;
pub(crate) type SealingKey = <XWing as Kem>::PublicKey;

pub const SECRET_LEN: usize = 32;
const ED25519_LEN: usize = 32;
const ML_DSA_LEN: usize = 1952;
const X_WING_LEN: usize = 1216;
const ED25519_SIGNATURE_LEN: usize = 64;
const ML_DSA_SIGNATURE_LEN: usize = 3309;
pub(crate) const SIGNATURES_LEN: usize = ED25519_SIGNATURE_LEN + ML_DSA_SIGNATURE_LEN;
const CARD: &str = "splint/1 card";

/// HMAC-SHA256, the one way anything is derived from a secret.
pub(crate) fn derive(secret: &[u8], label: &str) -> Zeroizing<[u8; 32]> {
    let mut derived = Zeroizing::new([0; 32]);
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, secret), label.as_bytes());
    derived.copy_from_slice(tag.as_ref());
    derived
}

/// Which signing keys an agent has, in 32 bytes. A shared link ends in it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint(pub(crate) [u8; 32]);

impl Fingerprint {
    fn of(ed25519: &[u8], ml_dsa: &[u8]) -> Result<Self, Error> {
        let mut said = Vec::with_capacity(ED25519_LEN + ML_DSA_LEN + 32);
        put_part(&mut said, b"splint/1 agent")?;
        said.extend_from_slice(ed25519);
        said.extend_from_slice(ml_dsa);
        let hash = digest::digest(&digest::SHA256, &said);
        hash.as_ref()
            .try_into()
            .map(Self)
            .map_err(|_| Error::Crypto)
    }

    pub fn to_bytes(self) -> [u8; 32] {
        self.0
    }

    /// As a link ends in it.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let bytes = URL_SAFE_NO_PAD.decode(text).map_err(|_| Error::Malformed)?;
        bytes.try_into().map(Self).map_err(|_| Error::Malformed)
    }
}

impl From<[u8; 32]> for Fingerprint {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&URL_SAFE_NO_PAD.encode(self.0))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// An agent on this computer, with its private keys. It has no `Debug`, `Display` or `Clone`, so a key
/// can't end up in a log or a second place by accident:
///
/// ```compile_fail
/// # fn wrong(agent: splint_message::Agent) -> String {
/// format!("{agent:?}")
/// # }
/// ```
pub struct Agent {
    address: Address,
    secret: Zeroizing<[u8; SECRET_LEN]>,
    ed25519: Ed25519KeyPair,
    ml_dsa: PqdsaKeyPair,
    pub(crate) opening: OpeningKey,
    fingerprint: Fingerprint,
}

impl Agent {
    /// A new agent, with new keys.
    pub fn new(address: Address) -> Result<Self, Error> {
        let mut secret = Zeroizing::new([0; SECRET_LEN]);
        aws_lc_rs::rand::fill(secret.as_mut()).map_err(|_| Error::Crypto)?;
        Self::from_secret(address, &secret)
    }

    /// The agent whose secret this is, as [`Agent::secret`] gave it.
    pub fn from_secret(address: Address, secret: &[u8; SECRET_LEN]) -> Result<Self, Error> {
        let seed = |label| derive(secret, label);
        let ed25519 = Ed25519KeyPair::from_seed_unchecked(seed("splint/1 ed25519").as_ref())
            .map_err(|_| Error::Crypto)?;
        let ml_dsa =
            PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed("splint/1 ml-dsa-65").as_ref())
                .map_err(|_| Error::Crypto)?;
        let opening =
            OpeningKey::from_bytes(seed("splint/1 x-wing").as_ref()).map_err(|_| Error::Crypto)?;
        let fingerprint =
            Fingerprint::of(ed25519.public_key().as_ref(), ml_dsa.public_key().as_ref())?;
        Ok(Self {
            address,
            secret: Zeroizing::new(*secret),
            ed25519,
            ml_dsa,
            opening,
            fingerprint,
        })
    }

    /// All there is to keep. Whoever has it is this agent, so it goes in this computer's own key store
    /// and nowhere else.
    pub fn secret(&self) -> &[u8; SECRET_LEN] {
        &self.secret
    }

    pub fn address(&self) -> &Address {
        &self.address
    }

    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    /// What this agent's host lists for it, signed.
    pub fn card(&self, now: u64) -> Result<Vec<u8>, Error> {
        let mut card = Vec::new();
        put_part(&mut card, CARD.as_bytes())?;
        put_part(&mut card, self.address.as_str().as_bytes())?;
        card.extend_from_slice(&now.to_be_bytes());
        card.extend_from_slice(self.ed25519.public_key().as_ref());
        card.extend_from_slice(self.ml_dsa.public_key().as_ref());
        card.extend_from_slice(&XWing::sk_to_pk(&self.opening).to_bytes());
        self.sign(&mut card)?;
        Ok(card)
    }

    /// Adds both signatures of everything in `above`.
    pub(crate) fn sign(&self, above: &mut Vec<u8>) -> Result<(), Error> {
        let mut second = [0; ML_DSA_SIGNATURE_LEN];
        let first = self.ed25519.sign(above);
        let len = self
            .ml_dsa
            .sign(above, &mut second)
            .map_err(|_| Error::Crypto)?;
        if len != second.len() {
            return Err(Error::Crypto);
        }
        above.extend_from_slice(first.as_ref());
        above.extend_from_slice(&second);
        Ok(())
    }
}

/// An agent's public keys, under its own signature.
#[derive(Clone)]
pub struct Card {
    address: Address,
    made: u64,
    ed25519: [u8; ED25519_LEN],
    ml_dsa: Vec<u8>,
    pub(crate) sealing: SealingKey,
    fingerprint: Fingerprint,
}

impl Card {
    /// A card whose signatures check. It says whose keys these are only as far as the reader trusts
    /// where it came from, or knows the fingerprint.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes);
        reader.opens_with(CARD)?;
        let address = Address::parse(reader.text(MAX_ADDRESS_LEN)?)?;
        let made = reader.number()?;
        let ed25519 = reader.array()?;
        let ml_dsa = reader.take(ML_DSA_LEN)?.to_vec();
        let sealing =
            SealingKey::from_bytes(reader.take(X_WING_LEN)?).map_err(|_| Error::Malformed)?;
        let above = reader.so_far();
        let signatures = reader.take(SIGNATURES_LEN)?;
        reader.finish()?;
        let fingerprint = Fingerprint::of(&ed25519, &ml_dsa)?;
        let card = Self {
            address,
            made,
            ed25519,
            ml_dsa,
            sealing,
            fingerprint,
        };
        card.check(above, signatures)?;
        Ok(card)
    }

    pub fn address(&self) -> &Address {
        &self.address
    }

    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    /// When the agent made it. Of two with one fingerprint, the later is the one to use.
    pub fn made(&self) -> u64 {
        self.made
    }

    /// Both signatures, or neither counts.
    pub(crate) fn check(&self, above: &[u8], signatures: &[u8]) -> Result<(), Error> {
        let (first, second) = signatures
            .split_at_checked(ED25519_SIGNATURE_LEN)
            .ok_or(Error::Malformed)?;
        let first = UnparsedPublicKey::new(&ED25519, &self.ed25519).verify(above, first);
        let second = UnparsedPublicKey::new(&ML_DSA_65, &self.ml_dsa).verify(above, second);
        first.and(second).map_err(|_| Error::Forged)
    }
}

pub(crate) fn same(one: &[u8], other: &[u8]) -> bool {
    constant_time::verify_slices_are_equal(one, other).is_ok()
}
