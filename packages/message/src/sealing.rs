//! Sealing bytes to one agent. It's done one way, for a message's secret and for the cover around a
//! message that goes straight to its recipient's computer.

use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

use crate::address::MAX_ADDRESS_LEN;
use crate::bytes::put_part;
use crate::{Address, Agent, Card, Error, Fingerprint, MAX_MESSAGE_BYTES};

type Encapped = <XWing as Kem>::EncappedKey;

const ENCAPPED_LEN: usize = 1120;
/// How much longer something is once it's sealed.
pub(crate) const SEALING_ADDS: usize = ENCAPPED_LEN + 16;
/// No cover is longer, so a reader needs to read no further.
pub const MAX_COVER_BYTES: usize = MAX_MESSAGE_BYTES + SEALING_ADDS;
pub(crate) const COVER: &str = "splint/1 direct";

/// Binds what's sealed to what it's for, what came before it and who reads it, so it opens nowhere else.
pub(crate) fn binding(
    label: &str,
    before: &[u8],
    address: &Address,
    fingerprint: Fingerprint,
) -> Result<Vec<u8>, Error> {
    let mut info = Vec::with_capacity(before.len() + MAX_ADDRESS_LEN + 64);
    put_part(&mut info, label.as_bytes())?;
    info.extend_from_slice(before);
    put_part(&mut info, address.as_str().as_bytes())?;
    info.extend_from_slice(&fingerprint.0);
    Ok(info)
}

impl Card {
    pub(crate) fn seal_to(
        &self,
        label: &str,
        before: &[u8],
        bytes: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let info = binding(label, before, self.address(), self.fingerprint())?;
        let (encapped, sealed) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, XWing>(
            &OpModeS::Base,
            &self.sealing,
            &info,
            bytes,
            &[],
        )
        .map_err(|_| Error::Crypto)?;
        Ok([encapped.to_bytes().as_slice(), &sealed].concat())
    }

    /// `message` as it goes straight to this agent's computer. It's sealed whole once more, so the
    /// network sees nothing of it but how long it is.
    pub fn cover(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.seal_to(COVER, &[], message)
    }
}

impl Agent {
    pub(crate) fn unseal(
        &self,
        label: &str,
        before: &[u8],
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let info = binding(label, before, self.address(), self.fingerprint())?;
        let (encapped, sealed) = sealed
            .split_at_checked(ENCAPPED_LEN)
            .ok_or(Error::Malformed)?;
        let encapped = Encapped::from_bytes(encapped).map_err(|_| Error::Unopenable)?;
        hpke::single_shot_open::<AesGcm256, HkdfSha256, XWing>(
            &OpModeR::Base,
            &self.opening,
            &encapped,
            &info,
            sealed,
            &[],
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Unopenable)
    }

    /// The message in a cover. Anyone can make a cover, so this proves nothing of who sent it, and the
    /// message is still to be read and opened as any other.
    pub fn uncover(&self, cover: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.unseal(COVER, &[], cover)?.to_vec())
    }
}
