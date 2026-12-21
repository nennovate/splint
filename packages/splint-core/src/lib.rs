//! Splint's core objects: keys, identities, signed envelopes, delivery proofs, and the messages and
//! receipts envelopes carry.
//!
//! Wire formats here are working versions and can change until the owner freezes them.

use std::time::{SystemTime, UNIX_EPOCH};

mod address;
mod delivery;
mod envelope;
mod error;
pub mod host_id;
mod identity;
mod jws;
mod keys;
pub mod private_files;
mod proof;
pub mod recovery_code;
pub mod release;
#[cfg(test)]
mod spec_vectors;
pub mod thread;
pub mod transport;
#[cfg(test)]
mod wycheproof;

pub use address::{
    ADDRESS_SEPARATOR, LINK_SCHEME, OWNER_SEPARATOR, RESERVED_HANDLES, RESERVED_PREFIX,
    TYPED_SEPARATOR, canonical_address, canonical_domain, email_form, from_link, in_link,
    is_valid_handle, is_valid_name, link_form, name_fits, name_parts, parse_address,
};
pub use delivery::DeliveryFailure;
pub use envelope::{
    CopyId, SignedEnvelope, VerifiedEnvelope, claimed_copy_id, claimed_dates_fit, claimed_sender,
    random_nonce, sign_envelope, sign_with_nonce,
};
pub use error::Error;
pub use identity::{
    Identity, MAX_ADDITIONS, MAX_KEYS, MAX_RECOVERIES, OwnerKey, RecoveryRule, SealPublicKey,
    SplintId, is_sha256_hex,
};
pub use keys::{KeepingKey, PublicKey, SigningKey};
pub use proof::{DeliveryProof, FileFetch};

/// The longest a message can stay valid. Hosts remember a message until it expires, to refuse
/// replays, so this also bounds how long they keep that record.
pub const MAX_MESSAGE_LIFETIME_SECS: u64 = 30 * 24 * 60 * 60;

/// How far a sender's clock can run ahead, and how long a proof stays valid.
pub const CLOCK_TOLERANCE_SECS: u64 = 120;

/// The current time in seconds. A clock set before 1970 reads as 0, which fails freshness checks.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// An identity whose backup nobody kept, for tests that aren't about recovery.
#[cfg(test)]
pub(crate) fn test_identity(key: &SigningKey) -> Identity {
    let backup = SigningKey::generate().unwrap();
    Identity::create(
        key,
        &test_seal(),
        RecoveryRule::backup_key(&backup.public_key()),
    )
    .unwrap()
}

/// A seal key whose private half nobody kept.
#[cfg(test)]
pub(crate) fn test_seal() -> SealPublicKey {
    SealPublicKey::fresh().unwrap()
}
