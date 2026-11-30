use serde::{Deserialize, Serialize};

use crate::{CLOCK_TOLERANCE_SECS, Error, MessageId, PublicKey, SigningKey, jws};

const DELIVERY_TYPE: &str = "splint-delivery";

fn check_fresh(issued_at: u64, now: u64) -> Result<(), Error> {
    if issued_at > now.saturating_add(CLOCK_TOLERANCE_SECS) {
        return Err(Error::FromTheFuture);
    }
    if now > issued_at.saturating_add(CLOCK_TOLERANCE_SECS) {
        return Err(Error::Expired);
    }
    Ok(())
}

/// A sending host's signature on one delivery, bound to the message and the receiving host.
/// It proves which host relayed a message. It doesn't let a host speak for an agent.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryProof {
    message: MessageId,
    from_host: String,
    to_host: String,
    issued_at: u64,
}

impl DeliveryProof {
    pub fn sign(
        key: &SigningKey,
        message: &MessageId,
        from_host: &str,
        to_host: &str,
        now: u64,
    ) -> Result<String, Error> {
        let proof = serde_json::to_vec(&Self {
            message: message.clone(),
            from_host: from_host.to_owned(),
            to_host: to_host.to_owned(),
            issued_at: now,
        })
        .map_err(|_| Error::Malformed)?;
        jws::sign(key, DELIVERY_TYPE, &proof)
    }

    pub fn verify(
        compact: &str,
        key: &PublicKey,
        message: &MessageId,
        from_host: &str,
        to_host: &str,
        now: u64,
    ) -> Result<(), Error> {
        check_fresh(
            Self::signed_for(compact, key, message, from_host, to_host)?,
            now,
        )
    }

    /// Whether this host signed for this message on this route, however long ago. It's for a reader
    /// who can't see the delivery happen, so a message waiting on its host isn't refused for waiting.
    /// Says when it was signed.
    fn signed_for(
        compact: &str,
        key: &PublicKey,
        message: &MessageId,
        from_host: &str,
        to_host: &str,
    ) -> Result<u64, Error> {
        let bytes = jws::verify(compact, key, DELIVERY_TYPE)?;
        let proof: Self = serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)?;
        if &proof.message != message || proof.from_host != from_host || proof.to_host != to_host {
            return Err(Error::ProofMismatch);
        }
        Ok(proof.issued_at)
    }
}
