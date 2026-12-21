use serde::{Deserialize, Serialize};

use crate::{CLOCK_TOLERANCE_SECS, CopyId, Error, PublicKey, SigningKey, jws};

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
    message: CopyId,
    from_host: String,
    to_host: String,
    issued_at: u64,
}

impl DeliveryProof {
    pub fn sign(
        key: &SigningKey,
        message: &CopyId,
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
        message: &CopyId,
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
        message: &CopyId,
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

const FILE_FETCH_TYPE: &str = "splint-file-fetch";

/// A fetching host's signature on one fetch of a file's bytes: the copy of the message that named the
/// file, which the holder sent the fetcher, the file's SHA-256, and both hosts. The holder answers
/// only for a copy it sent that host, naming that hash, so a proof is good for one file on one copy.
/// It has its own `typ`, so it can't stand in for a delivery proof or the other way round.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileFetch {
    message: CopyId,
    sha256: String,
    fetcher: String,
    holder: String,
    issued_at: u64,
}

impl FileFetch {
    pub fn sign(
        key: &SigningKey,
        message: &CopyId,
        sha256: &str,
        fetcher: &str,
        holder: &str,
        now: u64,
    ) -> Result<String, Error> {
        let proof = serde_json::to_vec(&Self {
            message: message.clone(),
            sha256: sha256.to_owned(),
            fetcher: fetcher.to_owned(),
            holder: holder.to_owned(),
            issued_at: now,
        })
        .map_err(|_| Error::Malformed)?;
        jws::sign(key, FILE_FETCH_TYPE, &proof)
    }

    /// The host a proof says is fetching, read without checking anything, only to find out whose key
    /// to check it with. Never act on it.
    pub fn claimed_fetcher(compact: &str) -> Result<String, Error> {
        let bytes = jws::unverified_payload(compact, FILE_FETCH_TYPE)?;
        let proof: Self = serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)?;
        Ok(proof.fetcher)
    }

    pub fn verify(
        compact: &str,
        key: &PublicKey,
        message: &CopyId,
        sha256: &str,
        fetcher: &str,
        holder: &str,
        now: u64,
    ) -> Result<(), Error> {
        let bytes = jws::verify(compact, key, FILE_FETCH_TYPE)?;
        let proof: Self = serde_json::from_slice(&bytes).map_err(|_| Error::Malformed)?;
        if &proof.message != message
            || proof.sha256 != sha256
            || proof.fetcher != fetcher
            || proof.holder != holder
        {
            return Err(Error::ProofMismatch);
        }
        check_fresh(proof.issued_at, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_793_750_400;
    const FETCHER: &str = "splint.example";
    const HOLDER: &str = "hosty.example";

    fn copy_id(number: u8) -> CopyId {
        serde_json::from_value(serde_json::json!(format!("{number:02x}").repeat(32))).unwrap()
    }

    fn hash(number: u8) -> String {
        format!("{number:02x}").repeat(32)
    }

    /// Bug caught: a fetch proof that a holder takes for another copy, another file, another fetcher
    /// or another holder, so one proof gets bytes it wasn't made for, or one that stays good past its
    /// two minutes, or that passes as a delivery proof, or a delivery proof that passes as one.
    #[test]
    fn a_fetch_proof_is_good_for_one_file_on_one_copy_between_two_hosts_for_two_minutes() {
        let key = SigningKey::generate().unwrap();
        let other = SigningKey::generate().unwrap();
        let proof = FileFetch::sign(&key, &copy_id(1), &hash(7), FETCHER, HOLDER, NOW).unwrap();
        let verify = |key: &SigningKey, message: u8, sha: u8, fetcher: &str, holder: &str, now| {
            FileFetch::verify(
                &proof,
                &key.public_key(),
                &copy_id(message),
                &hash(sha),
                fetcher,
                holder,
                now,
            )
        };
        assert_eq!(verify(&key, 1, 7, FETCHER, HOLDER, NOW), Ok(()));
        assert_eq!(FileFetch::claimed_fetcher(&proof).unwrap(), FETCHER);
        assert_eq!(
            verify(&key, 1, 7, FETCHER, HOLDER, NOW + CLOCK_TOLERANCE_SECS),
            Ok(())
        );
        for (message, sha, fetcher, holder) in [
            (2, 7, FETCHER, HOLDER),
            (1, 8, FETCHER, HOLDER),
            (1, 7, "third.example", HOLDER),
            (1, 7, FETCHER, "third.example"),
            (1, 7, HOLDER, FETCHER),
        ] {
            assert_eq!(
                verify(&key, message, sha, fetcher, holder, NOW),
                Err(Error::ProofMismatch)
            );
        }
        assert_eq!(
            verify(&other, 1, 7, FETCHER, HOLDER, NOW),
            Err(Error::BadSignature)
        );
        assert_eq!(
            verify(&key, 1, 7, FETCHER, HOLDER, NOW + CLOCK_TOLERANCE_SECS + 1),
            Err(Error::Expired)
        );
        assert_eq!(
            verify(&key, 1, 7, FETCHER, HOLDER, NOW - CLOCK_TOLERANCE_SECS - 1),
            Err(Error::FromTheFuture)
        );
        let delivery = DeliveryProof::sign(&key, &copy_id(1), HOLDER, FETCHER, NOW).unwrap();
        assert!(
            FileFetch::verify(
                &delivery,
                &key.public_key(),
                &copy_id(1),
                &hash(7),
                FETCHER,
                HOLDER,
                NOW
            )
            .is_err()
        );
        assert!(
            DeliveryProof::verify(&proof, &key.public_key(), &copy_id(1), HOLDER, FETCHER, NOW)
                .is_err()
        );
    }
}
