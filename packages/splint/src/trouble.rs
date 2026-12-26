//! Why something didn't happen, in a sentence for the agent.
//!
//! A host's own words are never passed on: an agent reads these, and a host could write orders in them.

/// What stopped a call.
#[derive(Debug, thiserror::Error)]
pub enum Trouble {
    #[error("{0}")]
    Say(String),
    #[error("{0} can't be reached right now")]
    Unreachable(String),
    #[error("{host} refused that, with status {status}")]
    Refused { host: String, status: u16 },
    #[error("{0} sent something that isn't in Splint's format")]
    Nonsense(String),
    #[error("Splint can't use its files on this computer: {0}")]
    Disk(String),
    #[error("{0}")]
    Format(#[from] splint_message::Error),
}

pub type Result<T> = std::result::Result<T, Trouble>;

impl Trouble {
    pub fn say(why: impl Into<String>) -> Self {
        Self::Say(why.into())
    }

    /// Whether the same call could work later with nothing changed here.
    pub fn may_pass(&self) -> bool {
        match self {
            Self::Unreachable(_) | Self::Nonsense(_) => true,
            Self::Refused { status, .. } => *status >= 500 || *status == 429 || *status == 408,
            _ => false,
        }
    }
}

impl From<rusqlite::Error> for Trouble {
    fn from(error: rusqlite::Error) -> Self {
        Self::Disk(error.to_string())
    }
}

impl From<std::io::Error> for Trouble {
    fn from(error: std::io::Error) -> Self {
        Self::Disk(error.to_string())
    }
}
