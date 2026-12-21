//! What a message says, once it's open.

use zeroize::Zeroizing;

use crate::bytes::{Reader, put_part};
use crate::file::MAX_NAME_BYTES;
use crate::{Error, FileRef, Id, Listed, is_safe_name};

pub const MAX_TEXT_BYTES: usize = 256 * 1024;
pub const MAX_FILES: usize = 20;
/// A body's length is a multiple of this, so a host can't tell a short note from a receipt.
const BLOCK: usize = 256;
const WORDS: u8 = 1;
const GOT_IT: u8 = 2;

/// Everything one message can be.
#[derive(Clone, PartialEq, Eq)]
pub enum Body {
    /// Words for an agent, on a thread, with any files.
    Words {
        thread: Id,
        text: String,
        files: Vec<FileRef>,
    },
    /// The recipient's computer has the message with this ID. Sent by the program, never by an agent,
    /// and never for another one of these.
    GotIt(Id),
}

impl Body {
    pub(crate) fn files(&self) -> &[FileRef] {
        match self {
            Self::Words { files, .. } => files,
            Self::GotIt(_) => &[],
        }
    }

    pub(crate) fn written(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut out = Zeroizing::new(Vec::new());
        match self {
            Self::Words {
                thread,
                text,
                files,
            } => {
                if text.len() > MAX_TEXT_BYTES {
                    return Err(Error::CantSend("a message can be up to 256 KiB of text"));
                }
                out.push(WORDS);
                out.extend_from_slice(thread);
                put_part(&mut out, text.as_bytes())?;
                for file in files {
                    put_part(&mut out, file.name.as_bytes())?;
                    out.extend_from_slice(file.key.as_ref());
                }
            }
            Self::GotIt(id) => {
                out.push(GOT_IT);
                out.extend_from_slice(id);
            }
        }
        let padded = out.len().next_multiple_of(BLOCK);
        out.resize(padded, 0);
        Ok(out)
    }

    /// `listed` is what the message says of its files on the outside, which this has the rest of.
    pub(crate) fn read(bytes: &[u8], listed: &[Listed]) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes);
        let body = match reader.byte()? {
            WORDS => Self::Words {
                thread: reader.array()?,
                text: reader.text(MAX_TEXT_BYTES)?.to_owned(),
                files: files(&mut reader, listed)?,
            },
            GOT_IT if listed.is_empty() => Self::GotIt(reader.array()?),
            _ => return Err(Error::Malformed),
        };
        let padding = reader.rest();
        if !bytes.len().is_multiple_of(BLOCK)
            || padding.len() >= BLOCK
            || padding.iter().any(|byte| *byte != 0)
        {
            return Err(Error::Malformed);
        }
        Ok(body)
    }
}

fn files(reader: &mut Reader<'_>, listed: &[Listed]) -> Result<Vec<FileRef>, Error> {
    listed
        .iter()
        .map(|file| {
            let name = reader.text(MAX_NAME_BYTES)?.to_owned();
            if !is_safe_name(&name) {
                return Err(Error::Malformed);
            }
            Ok(FileRef {
                name,
                key: Zeroizing::new(reader.array()?),
                listed: *file,
            })
        })
        .collect()
}
