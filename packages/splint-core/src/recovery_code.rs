//! A recovery code, shown once in place of a backup file. An ID's backup key is derived from it, so the
//! code, kept on paper or in a password manager, recovers the ID when its key is lost or stolen. A
//! host's operator keeps one for the host's ID. See "IDs" in `docs/protocol.md`.

use crate::keys::derived_scalar;
use crate::{Error, SigningKey};

const CODE_LEN: usize = 16;
/// RFC 4648's base32 alphabet in lower case. 16 bytes are 26 characters, the last carrying 3 bits.
pub(crate) const BASE32_LETTERS: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const CODE_CHARS: usize = 26;
const BACKUP_SALT: &[u8] = b"splint backup v1";
/// How the page groups the 26 characters, so a person can copy them by hand.
const GROUP_CHARS: usize = 4;

/// 128 random bits. Like a key, it has no `Debug`, `Display` or `Serialize`, so it can't reach a log,
/// an error or a response by accident:
///
/// ```compile_fail
/// # fn wrong(code: splint_core::recovery_code::RecoveryCode) -> String {
/// format!("{code:?}")
/// # }
/// ```
pub struct RecoveryCode([u8; CODE_LEN]);

impl RecoveryCode {
    /// 128 fresh random bits, for an operator setting a code from a terminal.
    pub fn generate() -> Result<Self, Error> {
        use aws_lc_rs::rand::{SecureRandom, SystemRandom};
        let mut bytes = [0_u8; CODE_LEN];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| Error::Crypto)?;
        Ok(Self(bytes))
    }

    /// As a person may type it: in either case, with spaces, dashes or line breaks anywhere. What's left
    /// has to be the code's one spelling, 26 characters whose last 2 spare bits are zero.
    pub fn parse(typed: &str) -> Result<Self, Error> {
        let plain: String = typed
            .chars()
            .filter(|character| !character.is_whitespace() && *character != '-')
            .map(|character| character.to_ascii_lowercase())
            .collect();
        from_base32(&plain).map(Self)
    }

    /// The backup key this code makes, which an ID's rule commits to.
    pub fn backup_key(&self) -> Result<SigningKey, Error> {
        SigningKey::from_scalar(&derived_scalar(&self.0, BACKUP_SALT)?)
    }

    /// How a page shows it: groups of 4, joined by dashes.
    pub fn spelled(&self) -> String {
        let plain = to_base32(&self.0);
        let groups: Vec<String> = plain
            .chars()
            .collect::<Vec<char>>()
            .chunks(GROUP_CHARS)
            .map(|group| group.iter().collect())
            .collect();
        groups.join("-")
    }
}

fn to_base32(bytes: &[u8; CODE_LEN]) -> String {
    let mut out = String::with_capacity(CODE_CHARS);
    let (mut buffer, mut bits) = (0_u32, 0_u32);
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(base32_char(buffer >> bits));
        }
    }
    if bits > 0 {
        out.push(base32_char(buffer << (5 - bits)));
    }
    out
}

fn base32_char(value: u32) -> char {
    let index = usize::try_from(value & 0x1f).unwrap_or_default();
    BASE32_LETTERS
        .get(index)
        .map_or('a', |byte| char::from(*byte))
}

/// Lower case, no padding, and the 2 bits left over in the last character zero, so a code has one
/// spelling.
fn from_base32(text: &str) -> Result<[u8; CODE_LEN], Error> {
    if text.len() != CODE_CHARS {
        return Err(Error::Malformed);
    }
    let mut out = Vec::with_capacity(CODE_LEN);
    let (mut buffer, mut bits) = (0_u32, 0_u32);
    for character in text.bytes() {
        let value = BASE32_LETTERS
            .iter()
            .position(|known| *known == character)
            .ok_or(Error::Malformed)?;
        buffer = (buffer << 5) | u32::try_from(value).map_err(|_| Error::Malformed)?;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).map_err(|_| Error::Malformed)?);
        }
    }
    if buffer & ((1 << bits) - 1) != 0 {
        return Err(Error::Malformed);
    }
    out.try_into().map_err(|_| Error::Malformed)
}
