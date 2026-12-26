//! Reading and writing the format's fields. A reader never goes past the end, holds nothing larger than
//! what it was given, and refuses a byte left over.

use crate::Error;

pub(crate) struct Reader<'a> {
    whole: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub fn new(whole: &'a [u8]) -> Self {
        Self { whole, at: 0 }
    }

    pub fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(len).ok_or(Error::Malformed)?;
        let taken = self.whole.get(self.at..end).ok_or(Error::Malformed)?;
        self.at = end;
        Ok(taken)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::Malformed)
    }

    pub fn byte(&mut self) -> Result<u8, Error> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    pub fn number(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    pub fn part(&mut self, max: usize) -> Result<&'a [u8], Error> {
        let len =
            usize::try_from(u32::from_be_bytes(self.array()?)).map_err(|_| Error::Malformed)?;
        if len > max {
            return Err(Error::Malformed);
        }
        self.take(len)
    }

    pub fn text(&mut self, max: usize) -> Result<&'a str, Error> {
        std::str::from_utf8(self.part(max)?).map_err(|_| Error::Malformed)
    }

    /// The part every card and message opens with, which says which one it is and which version.
    pub fn opens_with(&mut self, title: &str) -> Result<(), Error> {
        if self.part(title.len())? == title.as_bytes() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }

    /// Every byte read so far.
    pub fn so_far(&self) -> &'a [u8] {
        self.whole.get(..self.at).unwrap_or_default()
    }

    pub fn rest(&self) -> &'a [u8] {
        self.whole.get(self.at..).unwrap_or_default()
    }

    pub fn finish(self) -> Result<(), Error> {
        if self.at == self.whole.len() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

/// `part` as the format writes one.
pub(crate) fn put_part(out: &mut Vec<u8>, part: &[u8]) -> Result<(), Error> {
    let len = u32::try_from(part.len()).map_err(|_| Error::CantSend("this is too long"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(part);
    Ok(())
}
