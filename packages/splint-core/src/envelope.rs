use std::fmt;

use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::identity::hex;
use crate::{
    CLOCK_TOLERANCE_SECS, Error, Identity, MAX_MESSAGE_LIFETIME_SECS, SigningKey, SplintId, jws,
};

pub(crate) const ENVELOPE_TYPE: &str = "splint-envelope";
const ENVELOPE_VERSION: u8 = 1;
const NONCE_LEN: usize = 16;
/// In no compact form, as it's neither base64url nor the dot between parts. One that holds it is
/// refused before its signer is looked at, so it's refused the same way whoever signed it.
const NEVER_IN_A_COMPACT_FORM: char = '~';

/// One envelope's ID, its copy ID: the hash of the signed payload. A message has one envelope for each
/// recipient, so each copy has its own, unlike the message ID its body carries. It never covers the
/// signature, because ECDSA signatures are randomized and can be altered, while the ID has to stay the
/// same across retries.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CopyId(String);

impl fmt::Display for CopyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl CopyId {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn of(payload: &[u8]) -> Self {
        Self(hex(digest::digest(&digest::SHA256, payload).as_ref()))
    }

    /// A hash in lowercase hex. An ID in a signed field that nothing else reads could hold anything,
    /// so it's checked wherever one comes from a counterparty, as in a receipt.
    pub fn is_well_formed(&self) -> bool {
        crate::identity::is_sha256_hex(&self.0)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    v: u8,
    sender: SplintId,
    recipient: SplintId,
    body: String,
    created_at: u64,
    expires_at: u64,
    nonce: String,
}

impl Payload {
    /// Spare bytes or another field order would be a channel past a host's checks, and would give
    /// one message many IDs. Only what this code would have written itself is accepted.
    fn has_one_encoding(&self, bytes: &[u8]) -> bool {
        serde_json::to_vec(self).is_ok_and(|encoded| encoded == bytes)
    }

    fn dates_fit(&self, now: u64) -> Result<(), Error> {
        if now >= self.expires_at {
            return Err(Error::Expired);
        }
        if self.created_at > now.saturating_add(CLOCK_TOLERANCE_SECS) {
            return Err(Error::FromTheFuture);
        }
        Ok(())
    }

    /// Nothing else reads these two fields' contents, so an unchecked one could hold anything.
    fn fields_fit(&self) -> bool {
        let nonce_fits = self.nonce.is_empty()
            || jws::decode(&self.nonce).is_ok_and(|nonce| nonce.len() == NONCE_LEN);
        nonce_fits && self.recipient.is_well_formed()
    }
}

/// A signed envelope. `compact` is what goes over the wire.
pub struct SignedEnvelope {
    pub compact: String,
    pub id: CopyId,
    pub expires_at: u64,
}

/// Signs an envelope, which both hosts can read.
pub fn sign_envelope(
    key: &SigningKey,
    sender: &Identity,
    recipient: &SplintId,
    body: String,
    now: u64,
    lifetime_secs: u64,
) -> Result<SignedEnvelope, Error> {
    sign_with_nonce(key, sender, recipient, body, now, lifetime_secs, None)
}

/// With no nonce given, this makes a random one. Anything holding a key can sign anything with it, so
/// this is public for tests that act as a stolen key, and what a reader checks is all that counts.
pub fn sign_with_nonce(
    key: &SigningKey,
    sender: &Identity,
    recipient: &SplintId,
    body: String,
    now: u64,
    lifetime_secs: u64,
    nonce: Option<String>,
) -> Result<SignedEnvelope, Error> {
    let nonce = match nonce {
        Some(nonce) => nonce,
        None => random_nonce()?,
    };
    let expires_at = now.saturating_add(lifetime_secs);
    let payload = serde_json::to_vec(&Payload {
        v: ENVELOPE_VERSION,
        sender: sender.id().clone(),
        recipient: recipient.clone(),
        body,
        created_at: now,
        expires_at,
        nonce,
    })
    .map_err(|_| Error::Malformed)?;
    let compact = jws::sign(key, ENVELOPE_TYPE, &payload)?;
    Ok(SignedEnvelope {
        compact,
        id: CopyId::of(&payload),
        expires_at,
    })
}

/// A fresh nonce, 16 random bytes in base64url.
pub fn random_nonce() -> Result<String, Error> {
    let mut nonce = [0_u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| Error::Crypto)?;
    Ok(jws::encode(&nonce))
}

/// What the claimed readers go by: the text before any `~`, which is in no compact form, so nothing
/// after one changes what they say. [`VerifiedEnvelope::verify`] refuses any text that holds one.
fn compact_part(text: &str) -> &str {
    text.split_once(NEVER_IN_A_COMPACT_FORM)
        .map_or(text, |(compact, _)| compact)
}

/// Who an envelope says sent it, before any verification. Use this only to look up the
/// identity to pass to [`VerifiedEnvelope::verify`], and never trust it otherwise.
pub fn claimed_sender(compact: &str) -> Result<SplintId, Error> {
    let payload = jws::unverified_payload(compact_part(compact), ENVELOPE_TYPE)?;
    let payload: Payload = serde_json::from_slice(&payload).map_err(|_| Error::Malformed)?;
    Ok(payload.sender)
}

/// Whether an envelope's dates fit this clock, by what it says of them, before any verification:
/// [`Error::Expired`] and [`Error::FromTheFuture`] as [`VerifiedEnvelope::verify`] would give them. Only
/// for giving up on a row, which whoever handed it over could have left out anyway, and never for
/// accepting one.
pub fn claimed_dates_fit(compact: &str, now: u64) -> Result<(), Error> {
    let payload = jws::unverified_payload(compact_part(compact), ENVELOPE_TYPE)?;
    let payload: Payload = serde_json::from_slice(&payload).map_err(|_| Error::Malformed)?;
    payload.dates_fit(now)
}

/// An envelope's copy ID, before any verification. A sending host's proof names it, so that proof
/// can be checked before the envelope is. [`VerifiedEnvelope::verify`] gives this same ID for anything
/// it accepts.
pub fn claimed_copy_id(compact: &str) -> Result<CopyId, Error> {
    Ok(CopyId::of(&jws::unverified_payload(
        compact_part(compact),
        ENVELOPE_TYPE,
    )?))
}

/// An envelope whose signature, sender and dates have been checked. The only way to get one
/// is to pass verification, so code that takes this type can't receive unverified bytes. The repo's
/// rules check keeps the ways to make one to [`Self::verify`]:
///
/// ```compile_fail
/// # use splint_core::{CopyId, VerifiedEnvelope};
/// # fn made_up(id: CopyId) -> VerifiedEnvelope {
/// VerifiedEnvelope { id, compact: String::new(), payload: todo!() }
/// # }
/// ```
pub struct VerifiedEnvelope {
    id: CopyId,
    compact: String,
    payload: Payload,
}

impl VerifiedEnvelope {
    /// For anything arriving now, so it has to be signed by the key this ID holds now. A key given
    /// up in a recovery signs nothing new.
    pub fn verify(compact: &str, sender: &Identity, now: u64) -> Result<Self, Error> {
        if compact.contains(NEVER_IN_A_COMPACT_FORM) {
            return Err(Error::Malformed);
        }
        let bytes = sender.verify(compact, ENVELOPE_TYPE)?;
        let envelope = Self::checked(compact, &bytes, sender)?;
        envelope.payload.dates_fit(now)?;
        Ok(envelope)
    }

    fn checked(compact: &str, bytes: &[u8], sender: &Identity) -> Result<Self, Error> {
        let payload: Payload = serde_json::from_slice(bytes).map_err(|_| Error::Malformed)?;
        if payload.v != ENVELOPE_VERSION {
            return Err(Error::Malformed);
        }
        if &payload.sender != sender.id() {
            return Err(Error::WrongSigner);
        }
        if !payload.has_one_encoding(bytes) || !payload.fields_fit() {
            return Err(Error::Malformed);
        }
        if payload.expires_at <= payload.created_at
            || payload.expires_at.saturating_sub(payload.created_at) > MAX_MESSAGE_LIFETIME_SECS
        {
            return Err(Error::Malformed);
        }
        Ok(Self {
            id: CopyId::of(bytes),
            compact: compact.to_owned(),
            payload,
        })
    }

    pub fn id(&self) -> &CopyId {
        &self.id
    }

    pub fn compact(&self) -> &str {
        &self.compact
    }

    pub fn sender(&self) -> &SplintId {
        &self.payload.sender
    }

    pub fn recipient(&self) -> &SplintId {
        &self.payload.recipient
    }

    pub fn body(&self) -> &str {
        &self.payload.body
    }

    pub fn created_at(&self) -> u64 {
        self.payload.created_at
    }

    pub fn expires_at(&self) -> u64 {
        self.payload.expires_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000_000;
    const LIFETIME: u64 = 3_600;

    fn agent() -> (SigningKey, Identity) {
        let key = SigningKey::generate().unwrap();
        let identity = crate::test_identity(&key);
        (key, identity)
    }

    fn signed(key: &SigningKey, sender: &Identity, recipient: &Identity) -> SignedEnvelope {
        sign_envelope(
            key,
            sender,
            recipient.id(),
            "hello".to_owned(),
            NOW,
            LIFETIME,
        )
        .unwrap()
    }

    /// A genuine, correctly signed envelope over 3 MiB is refused and one at it is read, so a sender
    /// can't make a reader decode and verify an object of any size, and a cap that drifts is noticed.
    #[test]
    fn a_genuine_envelope_over_the_size_cap_is_refused() {
        const CAP: usize = 3 * 1024 * 1024;
        let (key, ana) = agent();
        let (_, ben) = agent();
        let signed = |body_len: usize| {
            sign_envelope(&key, &ana, ben.id(), "a".repeat(body_len), NOW, LIFETIME)
                .unwrap()
                .compact
        };
        // The longest body whose envelope fits, found by halving; base64 skips some lengths.
        let (mut fits, mut over) = (0, CAP);
        while over - fits > 1 {
            let middle = fits + (over - fits) / 2;
            if signed(middle).len() <= CAP {
                fits = middle;
            } else {
                over = middle;
            }
        }
        let (largest, smallest_over) = (signed(fits), signed(over));
        assert!(largest.len() > CAP - 3 && smallest_over.len() <= CAP + 3);
        assert!(VerifiedEnvelope::verify(&largest, &ana, NOW).is_ok());
        assert_eq!(
            VerifiedEnvelope::verify(&smallest_over, &ana, NOW).err(),
            Some(Error::Malformed)
        );
    }

    /// A sending host's proof is checked against this before the envelope is, so it has to be the ID
    /// verifying gives.
    #[test]
    fn the_id_an_envelope_claims_is_the_one_it_verifies_with() {
        let (key, ana) = agent();
        let (_, ben) = agent();
        let signed = signed(&key, &ana, &ben);
        let verified = VerifiedEnvelope::verify(&signed.compact, &ana, NOW).unwrap();
        assert_eq!(&claimed_copy_id(&signed.compact).unwrap(), verified.id());
        assert_eq!(verified.id(), &signed.id);
    }

    /// Bug caught: text holding a `~`, which no compact form does, refused one way or another depending
    /// on whose ID it's checked under, or a claim made from it naming another message or sender than
    /// the compact form before the `~`, which a sending host's proof is checked against.
    #[test]
    fn text_after_a_tilde_is_refused_alike_and_claims_read_the_compact_form_before_it() {
        let (key, ana) = agent();
        let (_, ben) = agent();
        let signed = signed(&key, &ana, &ben);
        let with_tilde = format!("{}~more", signed.compact);
        assert_eq!(claimed_copy_id(&with_tilde).unwrap(), signed.id);
        assert_eq!(&claimed_sender(&with_tilde).unwrap(), ana.id());
        // Under an ID that added a key, anything else would be WrongSigner before the text is read.
        let added = ana
            .add_key(&key, &SigningKey::generate().unwrap(), NOW)
            .unwrap();
        for sender in [&ana, &added] {
            assert_eq!(
                VerifiedEnvelope::verify(&with_tilde, sender, NOW).err(),
                Some(Error::Malformed)
            );
        }
    }
}
