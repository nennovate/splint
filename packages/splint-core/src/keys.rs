use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::hkdf;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{self, EcdsaKeyPair, KeyPair, UnparsedPublicKey};

use crate::{Error, jws, private_files};

/// A P-256 private key. It deliberately has no `Debug`, `Display` or `Serialize`,
/// so it can't end up in a log, an error or a response by accident. None of these compile:
///
/// ```compile_fail
/// # fn wrong(key: splint_core::SigningKey) -> String {
/// format!("{key:?}")
/// # }
/// ```
///
/// ```compile_fail
/// # fn wrong(key: splint_core::SigningKey) -> String {
/// format!("{key}")
/// # }
/// ```
///
/// ```compile_fail
/// # fn wrong(key: splint_core::SigningKey) -> Vec<u8> {
/// serde_json::to_vec(&key).unwrap()
/// # }
/// ```
pub struct SigningKey {
    pair: EcdsaKeyPair,
    pkcs8: Vec<u8>,
    /// An agent's key as its host holds it, which signs no key statement and no input made
    /// elsewhere. See [`Self::generate_for_agent`].
    agents: bool,
}

impl SigningKey {
    pub fn generate() -> Result<Self, Error> {
        let document = EcdsaKeyPair::generate_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &SystemRandom::new(),
        )
        .map_err(|_| Error::Crypto)?;
        Self::from_pkcs8(document.as_ref())
    }

    pub fn from_pkcs8(bytes: &[u8]) -> Result<Self, Error> {
        let pair = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, bytes)
            .map_err(|_| Error::Malformed)?;
        Ok(Self {
            pair,
            pkcs8: bytes.to_vec(),
            agents: false,
        })
    }

    /// The key whose private scalar is `scalar`, which [`derived_scalar`] makes.
    pub(crate) fn from_scalar(scalar: &[u8; SCALAR_LEN]) -> Result<Self, Error> {
        // RFC 5915's ECPrivateKey with no public key, which aws-lc works out from the scalar.
        let mut sec1 = SEC1_BEFORE_SCALAR.to_vec();
        sec1.extend_from_slice(scalar);
        sec1.extend_from_slice(&SEC1_AFTER_SCALAR);
        let pair =
            EcdsaKeyPair::from_private_key_der(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &sec1)
                .map_err(|_| Error::Malformed)?;
        let pkcs8 = pair.to_pkcs8v1().map_err(|_| Error::Crypto)?;
        Self::from_pkcs8(pkcs8.as_ref())
    }

    /// Loads the key at `path`, or creates it readable only by this user. This is the software
    /// storage level: the file can be copied if the machine is breached.
    pub fn load_or_create(path: &Path) -> Result<Self, Error> {
        match read_secret(path)? {
            Some(bytes) => Self::from_pkcs8(&bytes),
            None => {
                let key = Self::generate()?;
                write_new(path, &key.pkcs8).map_err(|_| Error::KeyStorage)?;
                Ok(key)
            }
        }
    }

    pub(crate) fn is_agents(&self) -> bool {
        self.agents
    }

    /// A new key for an agent whose host keeps its keys. It signs only what an agent signs, by type:
    /// no key statement, and no signing input made elsewhere, such as the added key's half of an
    /// addition. So nothing that asks the host to sign as the agent can change the agent's ID, or add
    /// the agent's key to another ID.
    pub fn generate_for_agent() -> Result<Self, Error> {
        let mut key = Self::generate()?;
        key.agents = true;
        Ok(key)
    }

    /// This key sealed under `keeping` for the place it's kept, as [`KeepingKey`] says.
    pub fn kept_under(&self, keeping: &KeepingKey, place: &str) -> Result<String, Error> {
        keeping.seal(&self.pkcs8, place)
    }

    /// A key [`Self::kept_under`] sealed, opened only for the same place.
    pub fn from_kept(keeping: &KeepingKey, kept: &str, place: &str) -> Result<Self, Error> {
        Self::from_pkcs8(&keeping.open(kept, place)?)
    }

    /// The same for an agent's key, held as [`Self::generate_for_agent`] holds it.
    pub fn agents_from_kept(keeping: &KeepingKey, kept: &str, place: &str) -> Result<Self, Error> {
        let mut key = Self::from_kept(keeping, kept, place)?;
        key.agents = true;
        Ok(key)
    }

    /// Loads the key at `path`, which must exist and be readable only by this user.
    pub fn load(path: &Path) -> Result<Self, Error> {
        Self::from_pkcs8(&read_secret(path)?.ok_or(Error::KeyStorage)?)
    }

    /// Makes a key at `path`, and refuses if there's one there already: replacing a host's key would
    /// lose its ID, and everything that pinned it.
    pub fn create_new(path: &Path) -> Result<Self, Error> {
        let key = Self::generate()?;
        create_new(path, &key.pkcs8)?;
        Ok(key)
    }

    /// Keeps this key at `path`, which mustn't hold one already, readable only by this user.
    pub fn save_new(&self, path: &Path) -> Result<(), Error> {
        create_new(path, &self.pkcs8)
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.pair.public_key().as_ref().to_vec())
    }

    /// `r` then `s`, 64 bytes.
    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let signature = self
            .pair
            .sign(&SystemRandom::new(), message)
            .map_err(|_| Error::Crypto)?;
        Ok(signature.as_ref().to_vec())
    }
}

pub(crate) const SCALAR_LEN: usize = 32;
/// `SEQUENCE { INTEGER 1, OCTET STRING (32 bytes) ...`
const SEC1_BEFORE_SCALAR: [u8; 7] = [0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
/// `... [0] OID prime256v1 }`
const SEC1_AFTER_SCALAR: [u8; 12] = [
    0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
];
const DERIVED_INFO: &[u8] = b"p256 scalar";
const DERIVED_LEN: usize = 48;
/// The order of P-256, less one, as four 64-bit words, least significant first.
const ORDER_LESS_ONE: [u64; 4] = [
    0xF3B9_CAC2_FC63_2550,
    0xBCE6_FAAD_A717_9E84,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
];

struct DerivedLen;

impl hkdf::KeyType for DerivedLen {
    fn len(&self) -> usize {
        DERIVED_LEN
    }
}

/// A P-256 private scalar from a secret, as "IDs" in `docs/protocol.md` has it for a recovery code:
/// 48 bytes of HKDF-SHA256 under `salt` with the info `p256 scalar`, read as a big-endian number,
/// then that modulo the curve's order less one, plus one. So it's never zero or past the order, and
/// the 128 extra bits leave no bias anyone could see.
pub(crate) fn derived_scalar(secret: &[u8], salt: &[u8]) -> Result<[u8; SCALAR_LEN], Error> {
    let mut okm = [0_u8; DERIVED_LEN];
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
        .extract(secret)
        .expand(&[DERIVED_INFO], DerivedLen)
        .and_then(|expanded| expanded.fill(&mut okm))
        .map_err(|_| Error::Crypto)?;
    let mut remainder = [0_u64; 5];
    for byte in okm {
        for shift in (0..8).rev() {
            let bit = u64::from((byte >> shift) & 1);
            shift_in(&mut remainder, bit);
            take_order_if_over(&mut remainder);
        }
    }
    let mut plus_one = 1_u64;
    let mut scalar = [0_u8; SCALAR_LEN];
    for (index, word) in remainder.iter().take(4).enumerate() {
        let (sum, carry) = word.overflowing_add(plus_one);
        plus_one = u64::from(carry);
        let at = SCALAR_LEN - 8 * (index + 1);
        if let Some(place) = scalar.get_mut(at..at + 8) {
            place.copy_from_slice(&sum.to_be_bytes());
        }
    }
    Ok(scalar)
}

fn shift_in(words: &mut [u64; 5], bit: u64) {
    let mut carry = bit;
    for word in words.iter_mut() {
        let next = *word >> 63;
        *word = (*word << 1) | carry;
        carry = next;
    }
}

/// Subtracts the order less one when the number is at least that, choosing by a mask rather than a
/// branch, so how long this takes says nothing about the secret.
fn take_order_if_over(words: &mut [u64; 5]) {
    let mut less = [0_u64; 5];
    let mut borrow = 0_u64;
    for (index, word) in words.iter().enumerate() {
        let order = ORDER_LESS_ONE.get(index).copied().unwrap_or(0);
        let (step, under_one) = word.overflowing_sub(order);
        let (step, under_two) = step.overflowing_sub(borrow);
        if let Some(place) = less.get_mut(index) {
            *place = step;
        }
        borrow = u64::from(under_one | under_two);
    }
    // No borrow means it was at least the order less one, so the subtraction stands.
    let keep_less = borrow.wrapping_sub(1);
    for (word, smaller) in words.iter_mut().zip(less) {
        *word = (smaller & keep_less) | (*word & !keep_less);
    }
}

/// A secret file's bytes, or `None` if there's no file. One others can read is refused.
pub(crate) fn read_secret(path: &Path) -> Result<Option<Vec<u8>>, Error> {
    match private_files::others_can_open(path) {
        Ok(true) => Err(Error::KeyStorage),
        Ok(false) => fs::read(path).map(Some).map_err(|_| Error::KeyStorage),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Error::KeyStorage),
    }
}

pub(crate) fn write_new(path: &Path, secret: &[u8]) -> std::io::Result<()> {
    fs::rename(write_temporary(path, secret)?, path)
}

/// Refuses if there's a file there already.
pub(crate) fn create_new(path: &Path, secret: &[u8]) -> Result<(), Error> {
    let temporary = write_temporary(path, secret).map_err(|_| Error::KeyStorage)?;
    let placed = fs::hard_link(&temporary, path);
    let removed = fs::remove_file(&temporary);
    placed.and(removed).map_err(|_| Error::KeyStorage)
}

/// Writes to a temporary file first, so a crash can't leave an empty key behind.
fn write_temporary(path: &Path, secret: &[u8]) -> std::io::Result<PathBuf> {
    let temporary = path.with_extension("tmp");
    match fs::remove_file(&temporary) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut file = private_files::open(
        fs::OpenOptions::new().write(true).create_new(true),
        &temporary,
    )?;
    file.write_all(secret)?;
    file.sync_all()?;
    Ok(temporary)
}

/// What a host keeps the keys of its accounts under: 32 random bytes in a file only the host's user can
/// read, made once, as the host's own key is. Each key kept under it is sealed with AES-256-GCM, with a
/// fresh random nonce, and with the place it's kept bound to it as associated data, so a sealed key
/// copied to another row or column doesn't open there. Like the keys it keeps, it has no `Debug`,
/// `Display` or `Serialize`:
///
/// ```compile_fail
/// # fn wrong(key: splint_core::KeepingKey) -> String {
/// format!("{key:?}")
/// # }
/// ```
pub struct KeepingKey(LessSafeKey);

const KEEPING_KEY_LEN: usize = 32;
const KEPT_VERSION: u8 = 1;
const KEPT_CONTEXT: &[u8] = b"splint kept key v1\0";

impl KeepingKey {
    /// A new one held only in memory, which a host writes with [`Self::create_new`] instead. For tests.
    pub fn generate() -> Result<Self, Error> {
        Self::from_bytes(&Self::random_bytes()?)
    }

    fn random_bytes() -> Result<[u8; KEEPING_KEY_LEN], Error> {
        let mut bytes = [0_u8; KEEPING_KEY_LEN];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| Error::Crypto)?;
        Ok(bytes)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != KEEPING_KEY_LEN {
            return Err(Error::Malformed);
        }
        let key = UnboundKey::new(&AES_256_GCM, bytes).map_err(|_| Error::Crypto)?;
        Ok(Self(LessSafeKey::new(key)))
    }

    /// The one at `path`, or `None` if there's no file. One others can read, or of another length,
    /// is refused.
    pub fn load(path: &Path) -> Result<Option<Self>, Error> {
        read_secret(path)?
            .map(|bytes| Self::from_bytes(&bytes))
            .transpose()
    }

    /// Makes one at `path`, readable only by this user, and refuses if there's a file there already:
    /// replacing it would lose every key kept under it.
    pub fn create_new(path: &Path) -> Result<Self, Error> {
        let bytes = Self::random_bytes()?;
        create_new(path, &bytes)?;
        Self::from_bytes(&bytes)
    }

    fn bound_to(place: &str) -> Vec<u8> {
        [KEPT_CONTEXT, place.as_bytes()].concat()
    }

    /// The version, the nonce, and the secret sealed with its tag, as one base64url string.
    pub(crate) fn seal(&self, secret: &[u8], place: &str) -> Result<String, Error> {
        let mut nonce = [0_u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Error::Crypto)?;
        let mut sealed = secret.to_vec();
        self.0
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(Self::bound_to(place).as_slice()),
                &mut sealed,
            )
            .map_err(|_| Error::Crypto)?;
        Ok(jws::encode(
            &[[KEPT_VERSION].as_slice(), nonce.as_slice(), &sealed].concat(),
        ))
    }

    /// What [`Self::seal`] sealed for this place. Anything else, a change to it included, is
    /// [`Error::CantOpen`].
    pub(crate) fn open(&self, kept: &str, place: &str) -> Result<Vec<u8>, Error> {
        let raw = jws::decode(kept)?;
        let (version, rest) = raw.split_first().ok_or(Error::Malformed)?;
        if *version != KEPT_VERSION {
            return Err(Error::Malformed);
        }
        let (nonce, sealed) = rest.split_at_checked(NONCE_LEN).ok_or(Error::Malformed)?;
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| Error::Malformed)?;
        let mut sealed = sealed.to_vec();
        let opened = self
            .0
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(Self::bound_to(place).as_slice()),
                &mut sealed,
            )
            .map_err(|_| Error::CantOpen)?;
        Ok(opened.to_vec())
    }
}

/// A P-256 public key, as an uncompressed point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey(Vec<u8>);

const UNCOMPRESSED_POINT_LEN: usize = 65;
const UNCOMPRESSED_POINT_TAG: u8 = 4;

impl PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let tag = bytes.first().copied();
        if bytes.len() != UNCOMPRESSED_POINT_LEN || tag != Some(UNCOMPRESSED_POINT_TAG) {
            return Err(Error::Malformed);
        }
        Ok(Self(bytes.to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn encoded(&self) -> String {
        jws::encode(&self.0)
    }

    pub fn from_encoded(text: &str) -> Result<Self, Error> {
        Self::from_bytes(&jws::decode(text)?)
    }

    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, &self.0)
            .verify(message, signature)
            .map_err(|_| Error::BadSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_key_file_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let directory = std::env::temp_dir().join(format!("splint-key-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("agent.key");
        let created = SigningKey::load_or_create(&path).unwrap();
        let loaded = SigningKey::load_or_create(&path).unwrap();
        assert_eq!(created.public_key(), loaded.public_key());

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            SigningKey::load_or_create(&path).err(),
            Some(Error::KeyStorage)
        );
        assert_eq!(SigningKey::load(&path).err(), Some(Error::KeyStorage));
        fs::remove_dir_all(&directory).unwrap();
    }

    /// Bug caught: a key a host keeps opening somewhere it wasn't kept, as a sealed key copied to
    /// another account's row, or to another column of its own, or opening after a change to it.
    #[test]
    fn a_kept_key_opens_only_where_it_was_kept() {
        let keeping = KeepingKey::generate().unwrap();
        let agent = SigningKey::generate_for_agent().unwrap();
        let kept = agent.kept_under(&keeping, "agent-1/signing").unwrap();
        let opened = SigningKey::agents_from_kept(&keeping, &kept, "agent-1/signing").unwrap();
        assert_eq!(opened.public_key(), agent.public_key());
        assert!(opened.is_agents());
        assert_ne!(kept, agent.kept_under(&keeping, "agent-1/signing").unwrap());

        for place in ["agent-2/signing", "agent-1/backup", ""] {
            assert_eq!(
                SigningKey::from_kept(&keeping, &kept, place).err(),
                Some(Error::CantOpen),
                "{place}"
            );
        }
        let other = KeepingKey::generate().unwrap();
        assert_eq!(
            SigningKey::from_kept(&other, &kept, "agent-1/signing").err(),
            Some(Error::CantOpen)
        );
        let mut changed = jws::decode(&kept).unwrap();
        if let Some(last) = changed.last_mut() {
            *last ^= 1;
        }
        assert_eq!(
            SigningKey::from_kept(&keeping, &jws::encode(&changed), "agent-1/signing").err(),
            Some(Error::CantOpen)
        );
    }

    /// Bug caught: a host's keeping key replaced by a new one, which would leave every key kept under
    /// the old one closed for good, or one others can read taken as private.
    #[test]
    fn a_keeping_key_is_made_once_and_kept_private() {
        let directory = std::env::temp_dir().join(format!("splint-keeping-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("host.key.accounts");
        assert!(KeepingKey::load(&path).unwrap().is_none());
        let made = KeepingKey::create_new(&path).unwrap();
        let kept = SigningKey::generate()
            .unwrap()
            .kept_under(&made, "here")
            .unwrap();
        assert_eq!(KeepingKey::create_new(&path).err(), Some(Error::KeyStorage));
        let loaded = KeepingKey::load(&path).unwrap().unwrap();
        assert!(SigningKey::from_kept(&loaded, &kept, "here").is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(KeepingKey::load(&path).err(), Some(Error::KeyStorage));
        }
        fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_new_key_never_replaces_one_already_there() {
        let directory = std::env::temp_dir().join(format!("splint-new-key-{}", std::process::id()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("owner.key");
        let created = SigningKey::create_new(&path).unwrap();
        assert_eq!(SigningKey::create_new(&path).err(), Some(Error::KeyStorage));
        assert_eq!(
            SigningKey::load(&path).unwrap().public_key(),
            created.public_key()
        );
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        fs::remove_dir_all(&directory).unwrap();
    }
}
