//! What a message says, once it's open.

use zeroize::Zeroizing;

use crate::bytes::{Reader, put_part};
use crate::file::MAX_NAME_BYTES;
use crate::{Error, FileRef, Id, MAX_FILE_BYTES, is_safe_name};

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
                if files.len() > MAX_FILES {
                    return Err(Error::CantSend("a message can have up to 20 files"));
                }
                out.push(WORDS);
                out.extend_from_slice(thread);
                put_part(&mut out, text.as_bytes())?;
                out.push(u8::try_from(files.len()).map_err(|_| Error::Crypto)?);
                for file in files {
                    put_part(&mut out, file.name.as_bytes())?;
                    out.extend_from_slice(&file.size.to_be_bytes());
                    out.extend_from_slice(file.key.as_ref());
                    out.extend_from_slice(&file.hash);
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

    pub(crate) fn read(bytes: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes);
        let body = match reader.byte()? {
            WORDS => Self::Words {
                thread: reader.array()?,
                text: reader.text(MAX_TEXT_BYTES)?.to_owned(),
                files: files(&mut reader)?,
            },
            GOT_IT => Self::GotIt(reader.array()?),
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

fn files(reader: &mut Reader<'_>) -> Result<Vec<FileRef>, Error> {
    let count = usize::from(reader.byte()?);
    if count > MAX_FILES {
        return Err(Error::Malformed);
    }
    (0..count)
        .map(|_| {
            let name = reader.text(MAX_NAME_BYTES)?.to_owned();
            let size = reader.number()?;
            let fits = usize::try_from(size).is_ok_and(|size| size <= MAX_FILE_BYTES);
            if !fits || !is_safe_name(&name) {
                return Err(Error::Malformed);
            }
            Ok(FileRef {
                name,
                size,
                key: Zeroizing::new(reader.array()?),
                hash: reader.array()?,
            })
        })
        .collect()
}
