//! A file, sealed apart from the message that names it.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest;
use zeroize::Zeroizing;

use crate::Error;
use crate::agent::same;

pub const MAX_FILE_BYTES: usize = 25 * 1024 * 1024;
pub(crate) const MAX_NAME_BYTES: usize = 255;
const TAG_LEN: u64 = 16;
const FILE: &[u8] = b"splint/1 file";

/// What anyone carrying a message can see of a file on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Listed {
    /// SHA-256 of the sealed bytes, which is also what a host stores them under.
    pub hash: [u8; 32],
    /// Before sealing.
    pub size: u64,
}

impl Listed {
    /// Whether these are the bytes it lists.
    pub fn is(&self, sealed: &[u8]) -> bool {
        u64::try_from(sealed.len()).is_ok_and(|len| Some(len) == self.sealed_len())
            && hash_of(sealed).is_ok_and(|hash| same(&hash, &self.hash))
    }

    pub fn sealed_len(&self) -> Option<u64> {
        self.size.checked_add(TAG_LEN)
    }
}

/// What a message says of a file to those who can open it.
#[derive(Clone, PartialEq, Eq)]
pub struct FileRef {
    pub name: String,
    pub key: Zeroizing<[u8; 32]>,
    pub listed: Listed,
}

/// The AES key, used for one thing once, so its nonce is always zero.
pub(crate) fn once(key: &[u8]) -> Result<(LessSafeKey, Nonce), Error> {
    let key = UnboundKey::new(&AES_256_GCM, key).map_err(|_| Error::Crypto)?;
    Ok((LessSafeKey::new(key), Nonce::assume_unique_for_key([0; 12])))
}

/// The bytes to store, and what the message says of them.
pub fn seal_file(name: &str, mut bytes: Vec<u8>) -> Result<(Vec<u8>, FileRef), Error> {
    if !is_safe_name(name) {
        return Err(Error::CantSend(
            "a file's name can't have a slash, a hidden character or a dot at the start",
        ));
    }
    if bytes.len() > MAX_FILE_BYTES {
        return Err(Error::CantSend("a file can be up to 25 MiB"));
    }
    let size = u64::try_from(bytes.len()).map_err(|_| Error::Crypto)?;
    let mut key = Zeroizing::new([0; 32]);
    aws_lc_rs::rand::fill(key.as_mut()).map_err(|_| Error::Crypto)?;
    let (sealing, nonce) = once(key.as_ref())?;
    sealing
        .seal_in_place_append_tag(nonce, Aad::from(FILE), &mut bytes)
        .map_err(|_| Error::Crypto)?;
    let hash = hash_of(&bytes)?;
    let name = name.to_owned();
    Ok((
        bytes,
        FileRef {
            name,
            key,
            listed: Listed { hash, size },
        },
    ))
}

/// The file a message named, from the bytes a host gave.
pub fn open_file(file: &FileRef, mut sealed: Vec<u8>) -> Result<Vec<u8>, Error> {
    let len = usize::try_from(file.listed.size).map_err(|_| Error::Unopenable)?;
    if !file.listed.is(&sealed) {
        return Err(Error::Unopenable);
    }
    let (opening, nonce) = once(file.key.as_ref())?;
    opening
        .open_in_place(nonce, Aad::from(FILE), &mut sealed)
        .map_err(|_| Error::Unopenable)?;
    sealed.truncate(len);
    Ok(sealed)
}

fn hash_of(bytes: &[u8]) -> Result<[u8; 32], Error> {
    let hash = digest::digest(&digest::SHA256, bytes);
    hash.as_ref().try_into().map_err(|_| Error::Crypto)
}

/// A name that lands in the folder it's saved to, and reads as what it is.
pub fn is_safe_name(name: &str) -> bool {
    (1..=MAX_NAME_BYTES).contains(&name.len())
        && !name.starts_with('.')
        && !name.chars().any(|c| {
            matches!(c, '/' | '\\' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}')
                || c.is_control()
        })
}
