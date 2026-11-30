//! A deliberately small JWS profile: compact form, ES256 and an exact `typ`.
//!
//! The header can't choose the algorithm: it's spelled one way. `typ` stops one kind of signed object
//! being replayed as another.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;

use crate::envelope::ENVELOPE_TYPE;
use crate::{Error, PublicKey, SigningKey};

const ES256: &str = "ES256";
const P256_SIGNATURE_LEN: usize = 64;
/// The most a signed object can be, apart from an envelope.
pub(crate) const MAX_COMPACT_LEN: usize = 256 * 1024;
/// The most an envelope can be, so that it can carry a thread body of up to a mebibyte. A `const`
/// assertion beside `thread::MAX_BODY_BYTES` shows one fits.
pub(crate) const MAX_ENVELOPE_LEN: usize = 3 * 1024 * 1024;

/// The longest compact form read as `typ`, the type the caller expects, whatever the header claims.
/// Only an envelope gets more than 256 KiB, so every other signed object, such as a host ID or a
/// delivery proof, stays as small as it was.
fn max_len(typ: &str) -> usize {
    if typ == ENVELOPE_TYPE {
        MAX_ENVELOPE_LEN
    } else {
        MAX_COMPACT_LEN
    }
}

#[derive(Serialize)]
struct Header<'a> {
    alg: &'a str,
    typ: &'a str,
}

/// The one header a signed object can have. It's compared as bytes, so its spacing and field order
/// can't vary, which would otherwise leave a free channel outside the signed payload.
fn header_bytes(typ: &str) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(&Header { alg: ES256, typ }).map_err(|_| Error::Malformed)
}

pub(crate) fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn decode(text: &str) -> Result<Vec<u8>, Error> {
    URL_SAFE_NO_PAD.decode(text).map_err(|_| Error::Malformed)
}

pub(crate) fn sign(key: &SigningKey, typ: &str, payload: &[u8]) -> Result<String, Error> {
    let input = format!("{}.{}", encode(&header_bytes(typ)?), encode(payload));
    Ok(format!("{input}.{}", signature(key, &input)?))
}

/// The ES256 signature segment alone, over a signing input made elsewhere, such as the one an
/// addition's added key signs beside the key that counts. An agent's key, as its host holds it,
/// signs only through [`sign`], by type, so it signs no input made elsewhere.
pub(crate) fn signature_over(key: &SigningKey, signing_input: &str) -> Result<String, Error> {
    if key.is_agents() {
        return Err(Error::WrongSigner);
    }
    signature(key, signing_input)
}

fn signature(key: &SigningKey, signing_input: &str) -> Result<String, Error> {
    Ok(encode(&key.sign(signing_input.as_bytes())?))
}

pub(crate) struct Parts<'a> {
    pub(crate) signing_input: &'a str,
    pub(crate) payload: Vec<u8>,
    /// `r` then `s`, 64 bytes.
    pub(crate) signature: Vec<u8>,
}

pub(crate) fn parse<'a>(compact: &'a str, typ: &str) -> Result<Parts<'a>, Error> {
    if compact.len() > max_len(typ) {
        return Err(Error::Malformed);
    }
    let (signing_input, signature) = compact.rsplit_once('.').ok_or(Error::Malformed)?;
    let (header, payload) = signing_input.split_once('.').ok_or(Error::Malformed)?;
    if payload.contains('.') {
        return Err(Error::Malformed);
    }
    if decode(header)? != header_bytes(typ)? {
        return Err(Error::Malformed);
    }
    let signature = signature_segment(signature)?;
    Ok(Parts {
        signing_input,
        payload: decode(payload)?,
        signature,
    })
}

/// A signature segment read as ES256 signs: 64 bytes. Otherwise it's malformed.
pub(crate) fn signature_segment(segment: &str) -> Result<Vec<u8>, Error> {
    let raw = decode(segment)?;
    if raw.len() != P256_SIGNATURE_LEN {
        return Err(Error::Malformed);
    }
    Ok(raw)
}

/// Reads a payload without checking its signature. Only use this to find out which key to
/// verify with, and never act on the result.
pub(crate) fn unverified_payload(compact: &str, typ: &str) -> Result<Vec<u8>, Error> {
    Ok(parse(compact, typ)?.payload)
}

/// Checks an ES256 signature by a key that isn't an ID's: a backup's or a host's. What an ID signs is
/// checked by [`crate::Identity`], under the keys that count for it.
pub(crate) fn verify(compact: &str, key: &PublicKey, typ: &str) -> Result<Vec<u8>, Error> {
    let parts = parse(compact, typ)?;
    key.verify(parts.signing_input.as_bytes(), &parts.signature)?;
    Ok(parts.payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bug caught: a cap that drifts, or the envelope's room spreading to other types, so a signed
    /// object could make a reader decode and check more than it should, or a reader refuse one the
    /// protocol allows. For each type, the longest genuine object of at most 256 KiB is read and the
    /// shortest past it is refused, while an envelope past it is still read.
    #[test]
    fn only_an_envelope_may_be_over_256_kib() {
        // The protocol's number, written out rather than read from the code under test.
        const CAP: usize = 256 * 1024;
        let key = SigningKey::generate().unwrap();
        let signer = crate::test_identity(&key);
        let signed =
            |typ: &str, payload_len: usize| sign(&key, typ, &vec![b'a'; payload_len]).unwrap();
        let mut lengths = Vec::new();
        for typ in [
            "splint-delivery",
            "splint-host-id",
            "splint-key-add",
            "splint-key-remove",
            "splint-recovery",
        ] {
            // The longest payload whose object fits, found by halving; base64 skips some lengths.
            let (mut fits, mut over) = (0, CAP);
            while over - fits > 1 {
                let middle = fits + (over - fits) / 2;
                if signed(typ, middle).len() <= CAP {
                    fits = middle;
                } else {
                    over = middle;
                }
            }
            let (largest, smallest_over) = (signed(typ, fits), signed(typ, over));
            assert!(signer.verify(&largest, typ).is_ok(), "{typ}");
            assert_eq!(
                signer.verify(&smallest_over, typ).err(),
                Some(Error::Malformed),
                "{typ}"
            );
            lengths.extend([largest.len(), smallest_over.len()]);
        }
        // Control: across the types, the edge is met exactly, at the cap and one past it.
        assert!(lengths.contains(&CAP) && lengths.contains(&(CAP + 1)));
        let envelope = signed(ENVELOPE_TYPE, CAP);
        assert!(envelope.len() > CAP && signer.verify(&envelope, ENVELOPE_TYPE).is_ok());
    }
}
