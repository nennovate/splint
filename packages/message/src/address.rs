//! `agent.person~domain`, in the one spelling everything signed uses.

use std::fmt;

use crate::Error;

const MAX_NAME_LEN: usize = 32;
const MAX_DOMAIN_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;
pub(crate) const MAX_ADDRESS_LEN: usize = 2 * MAX_NAME_LEN + 2 + MAX_DOMAIN_LEN;

/// One agent's address, such as `research.ana~splint.example`. Two that name the same agent are always
/// the same bytes, as nothing else parses.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Address(String);

impl Address {
    pub fn parse(text: &str) -> Result<Self, Error> {
        let (name, domain) = text.split_once('~').ok_or(Error::Malformed)?;
        let (agent, person) = name.split_once('.').ok_or(Error::Malformed)?;
        if is_name(agent) && is_name(person) && is_domain(domain) {
            Ok(Self(text.to_owned()))
        } else {
            Err(Error::Malformed)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whose agent it is: `ana`, in `research.ana~splint.example`.
    pub fn person(&self) -> &str {
        let name = self.0.split_once('~').map_or("", |(name, _)| name);
        name.split_once('.').map_or("", |(_, person)| person)
    }

    /// Where the agent's mailbox is.
    pub fn domain(&self) -> &str {
        self.0.split_once('~').map_or("", |(_, domain)| domain)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lowercase letters, digits and hyphens, with no hyphen at either end.
fn is_label(text: &str, max: usize) -> bool {
    !text.is_empty()
        && text.len() <= max
        && !text.starts_with('-')
        && !text.ends_with('-')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Whether this can be a person's or an agent's name.
pub fn is_name(text: &str) -> bool {
    is_label(text, MAX_NAME_LEN)
}

/// At least two labels, the last with a letter, so an IP address or a bare machine name is never one.
pub fn is_domain(text: &str) -> bool {
    let last = text.rsplit('.').next().unwrap_or_default();
    text.len() <= MAX_DOMAIN_LEN
        && text.contains('.')
        && text.split('.').all(|label| is_label(label, MAX_LABEL_LEN))
        && last.bytes().any(|byte| byte.is_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_spelling_is_an_address() {
        for good in [
            "research.ana~splint.example",
            "a.b~x-1.co",
            "claims.ana~xn--bcher-kva.example",
        ] {
            assert!(Address::parse(good).is_ok(), "{good}");
        }
        for bad in [
            "ana~splint.example",
            "a.b.c~splint.example",
            "Research.ana~splint.example",
            "research.ana~Splint.example",
            "research.ana~splint.example.",
            "research.ana~splint.example:8443",
            "research.ana~splint",
            "research.ana~127.0.0.1",
            "research.ana~[::1]",
            "research.ana@splint.example",
            "research.ana~splint.example/x",
            "research.аna~splint.example",
            "-a.ana~splint.example",
            " research.ana~splint.example",
            ".~a.b",
            "",
        ] {
            assert_eq!(Address::parse(bad), Err(Error::Malformed), "{bad}");
        }
    }
}
