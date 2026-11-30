//! Email to people outside Splint. An agent sends a message to email addresses as it does to Splint
//! addresses, and each person gets a plain email from the thread's reply address. Their reply comes
//! back to that address, and whatever receives the mail domain's mail posts it to this host, where it
//! lands on the thread as their message, with how its sender was proven.
//!
//! All of it is optional. Mail leaves through the one SMTP server the operator names and comes back
//! through one web address, so no mail provider's own API is used. A host without these settings does
//! everything else, and a message to an email address is refused, as this host doesn't send email.

pub mod inbound;
pub mod routes;
pub mod send;
mod smtp;
mod strip;

use std::env;
use std::fs;
use std::path::PathBuf;

use aws_lc_rs::digest;
use splint_core::canonical_domain;
use splint_core::transport::is_loopback;

use crate::operator::{SettingError, yes_or_unset};

/// What email adds to the tables the others make. A thread on the email route has one reply address,
/// `r-TOKEN@` the mail domain, and each person on it a stop link of their own. Both go with the
/// thread. The stop list is the host's: an address on it hears from none of its agents again. A
/// message that arrived by email keeps its Message-ID, so later emails thread under it. An account
/// whose mail drew a complaint sends no more until the operator resumes it.
pub const SCHEMA: &str = "
    ALTER TABLE accounts ADD COLUMN IF NOT EXISTS email_paused_at TIMESTAMPTZ;
    ALTER TABLE messages ADD COLUMN IF NOT EXISTS mail_id TEXT;
    ALTER TABLE outbound ADD COLUMN IF NOT EXISTS route TEXT NOT NULL DEFAULT 'splint';
    CREATE INDEX IF NOT EXISTS outbound_mail_due ON outbound (next_attempt_at)
        WHERE status = 'pending' AND route = 'email';
    CREATE INDEX IF NOT EXISTS outbound_mail_sent ON outbound (created_at) WHERE route = 'email';
    ALTER TABLE file_links ALTER COLUMN sign_in DROP NOT NULL;
    CREATE TABLE IF NOT EXISTS mail_threads (
        reply_token TEXT PRIMARY KEY,
        agent TEXT NOT NULL,
        thread TEXT NOT NULL,
        subject TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        UNIQUE (agent, thread),
        FOREIGN KEY (agent, thread) REFERENCES threads (agent, id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS mail_threads_made ON mail_threads (created_at);
    CREATE TABLE IF NOT EXISTS mail_people (
        stop_token TEXT PRIMARY KEY,
        agent TEXT NOT NULL,
        thread TEXT NOT NULL,
        email TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        UNIQUE (agent, thread, email),
        FOREIGN KEY (agent, thread) REFERENCES threads (agent, id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS mail_people_by_email ON mail_people (email, created_at);
    CREATE TABLE IF NOT EXISTS mail_stops (
        email TEXT PRIMARY KEY,
        reason TEXT NOT NULL,
        at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
";

pub const SMTP_HOST: &str = "SPLINT_MAIL_SMTP_HOST";
const SMTP_PORT: &str = "SPLINT_MAIL_SMTP_PORT";
const SMTP_TLS: &str = "SPLINT_MAIL_SMTP_TLS";
const SMTP_USER: &str = "SPLINT_MAIL_SMTP_USER";
const SMTP_PASSWORD_FILE: &str = "SPLINT_MAIL_SMTP_PASSWORD_FILE";
const DOMAIN: &str = "SPLINT_MAIL_DOMAIN";
const INBOUND_SECRET_FILE: &str = "SPLINT_MAIL_INBOUND_SECRET_FILE";
const AUTHSERV_ID: &str = "SPLINT_MAIL_AUTHSERV_ID";
const INBOUND_FIELD: &str = "SPLINT_MAIL_INBOUND_FIELD";
const VERP: &str = "SPLINT_MAIL_VERP";
/// What email to people outside needs beside the SMTP server, so a reply always has somewhere to land.
/// install.sh names a secret file on every host, so only the other two say a host wants it.
const OUTSIDE: [&str; 3] = [DOMAIN, INBOUND_SECRET_FILE, AUTHSERV_ID];
const WANTS_OUTSIDE: [&str; 2] = [DOMAIN, AUTHSERV_ID];
/// The fewest characters the inbound secret has. install.sh makes one of 64.
const LEAST_SECRET_CHARS: usize = 32;

#[derive(Debug, thiserror::Error)]
enum MailSettingError {
    #[error("has to be tls, starttls or none")]
    NotAMode,
    #[error("has to be a port number")]
    NotAPort,
    #[error(
        "is none, which sends mail and any password unencrypted, so it's only allowed to a loopback \
         address such as 127.0.0.1: use starttls or tls to reach another machine"
    )]
    NoneOffThisMachine,
    #[error(
        "is set, so SPLINT_MAIL_SMTP_PASSWORD_FILE has to name a file this host can read, holding \
         the password"
    )]
    NoPassword,
    #[error(
        "isn't set: email to people outside needs SPLINT_MAIL_DOMAIN, \
         SPLINT_MAIL_INBOUND_SECRET_FILE and SPLINT_MAIL_AUTHSERV_ID together"
    )]
    Incomplete,
    #[error("has to name a file this host can read, holding at least 32 characters")]
    WeakSecret,
    #[error("has to be a domain with no port, such as mail.splint.example")]
    NotADomain,
    #[error("can't be empty when it's set")]
    Empty,
    #[error("couldn't be used: {0}")]
    Smtp(lettre::transport::smtp::Error),
}

/// A host's email to people outside: the SMTP server it hands mail to, the domain its reply addresses
/// are at, and how it checks what comes back.
pub struct Mail {
    mailer: smtp::Mailer,
    /// Where reply addresses are, such as `mail.splint.example`.
    pub domain: String,
    /// The inbound secret's SHA-256, which a post's is compared with.
    secret_hash: Vec<u8>,
    /// Whose Authentication-Results header to go by.
    authserv_id: String,
    /// The SMTP server keeps the envelope sender this host sets, so a bounce comes back to the thread.
    verp: bool,
    /// The form or JSON field a service posts the raw message in, or none for a raw body.
    inbound_field: Option<String>,
}

impl Mail {
    /// The SMTP server, for the log.
    pub fn server(&self) -> &str {
        self.mailer.server()
    }
}

fn set(setting: &'static str) -> Option<String> {
    env::var(setting).ok().filter(|value| !value.is_empty())
}

fn refused(setting: &'static str, why: MailSettingError) -> SettingError {
    SettingError::refused(setting, why)
}

fn sha256(bytes: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, bytes).as_ref().to_vec()
}

/// Reads the mail settings as a start does. With no SMTP server, or one for sign-in mail only, there's
/// no email to people outside, and none is sent. Part of what email to people outside needs is
/// refused, naming the first missing, and so is `none` off this machine and a login with no password.
/// Nothing connects, so a mail server that's down never stops a start.
pub fn settings(host_domain: &str) -> Result<Option<Mail>, SettingError> {
    let Some(server) = set(SMTP_HOST) else {
        for setting in WANTS_OUTSIDE.iter().chain(&[INBOUND_FIELD, VERP]) {
            if env::var_os(setting).is_some() {
                tracing::warn!(
                    setting,
                    "this does nothing without SPLINT_MAIL_SMTP_HOST, so no email is sent"
                );
            }
        }
        return Ok(None);
    };
    let mode = match set(SMTP_TLS).as_deref() {
        None | Some("starttls") => smtp::Tls::Upgraded,
        Some("tls") => smtp::Tls::FromTheStart,
        Some("none") if is_loopback(&server) => smtp::Tls::Plain,
        Some("none") => return Err(refused(SMTP_TLS, MailSettingError::NoneOffThisMachine)),
        Some(_) => return Err(refused(SMTP_TLS, MailSettingError::NotAMode)),
    };
    let port = set(SMTP_PORT)
        .map(|port| {
            port.parse::<u16>()
                .map_err(|_| refused(SMTP_PORT, MailSettingError::NotAPort))
        })
        .transpose()?;
    let login = match set(SMTP_USER) {
        None => None,
        Some(user) => {
            let password = set(SMTP_PASSWORD_FILE)
                .and_then(|file| fs::read_to_string(file).ok())
                .map(|password| password.trim_end_matches(['\r', '\n']).to_owned())
                .filter(|password| !password.is_empty())
                .ok_or_else(|| refused(SMTP_USER, MailSettingError::NoPassword))?;
            Some((user, password))
        }
    };
    if WANTS_OUTSIDE.iter().all(|setting| set(setting).is_none()) {
        tracing::info!(
            "an SMTP server is set, but not SPLINT_MAIL_DOMAIN and SPLINT_MAIL_AUTHSERV_ID, so this \
             host sends no email to people outside"
        );
        return Ok(None);
    }
    if let Some(missing) = OUTSIDE.iter().find(|setting| set(setting).is_none()) {
        return Err(refused(missing, MailSettingError::Incomplete));
    }
    let domain = set(DOMAIN)
        .and_then(|domain| canonical_domain(&domain).ok())
        .filter(|domain| !domain.contains(':') && domain.contains('.'))
        .ok_or_else(|| refused(DOMAIN, MailSettingError::NotADomain))?;
    let secret = set(INBOUND_SECRET_FILE)
        .map(PathBuf::from)
        .and_then(|file| fs::read_to_string(file).ok())
        .map(|secret| secret.trim().to_owned())
        .filter(|secret| secret.chars().count() >= LEAST_SECRET_CHARS)
        .ok_or_else(|| refused(INBOUND_SECRET_FILE, MailSettingError::WeakSecret))?;
    let authserv_id = set(AUTHSERV_ID)
        .map(|id| id.trim().to_ascii_lowercase())
        .filter(|id| !id.is_empty())
        .ok_or_else(|| refused(AUTHSERV_ID, MailSettingError::Empty))?;
    let inbound_field = match env::var(INBOUND_FIELD) {
        Ok(field) if field.is_empty() => {
            return Err(refused(INBOUND_FIELD, MailSettingError::Empty));
        }
        Ok(field) => Some(field),
        Err(_) => None,
    };
    let mailer = smtp::Mailer::new(&smtp::Server {
        name: &server,
        port,
        tls: mode,
        login,
        hello: host_domain,
    })
    .map_err(|error| refused(SMTP_HOST, MailSettingError::Smtp(error)))?;
    Ok(Some(Mail {
        mailer,
        domain,
        secret_hash: sha256(secret.as_bytes()),
        authserv_id,
        verp: yes_or_unset(VERP)?,
        inbound_field,
    }))
}

/// Whether an address as an agent typed it is an email address: it has an `@`, and neither a `~` nor
/// `::`, which only a Splint address has, its email form included.
pub fn is_email(typed: &str) -> bool {
    typed.contains('@') && !typed.contains('~') && !typed.contains("::")
}

/// An email address in its one spelling, lowercase, or none for one an email can't go to.
pub fn email_address(typed: &str) -> Option<String> {
    crate::accounts::email_of(typed)
        .filter(|email| email.parse::<lettre::Address>().is_ok() && !email.contains(['<', '>']))
}

/// The domain of an email address in its one spelling.
pub fn domain_of(email: &str) -> &str {
    email.rsplit_once('@').map_or("", |(_, domain)| domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bug caught: a Splint address, its email form or a typed `::` taken for an email address, which
    /// would send a message meant for an agent out as mail, or an email address taken for a Splint one.
    #[test]
    fn only_an_address_with_an_at_and_no_tilde_goes_by_email() {
        for email in ["ana@example.com", "Ana.Smith+lease@Example.COM"] {
            assert!(is_email(email), "{email}");
        }
        for splint in [
            "research.ana~splint.example",
            "research.ana~@splint.example",
            "research.ana::splint.example",
            "splint:research.ana~splint.example",
        ] {
            assert!(!is_email(splint), "{splint}");
        }
        assert_eq!(
            email_address(" Ana@Example.COM ").as_deref(),
            Some("ana@example.com")
        );
        for refused in [
            "ana@",
            "@example.com",
            "a b@example.com",
            "<ana@example.com>",
        ] {
            assert_eq!(email_address(refused), None, "{refused}");
        }
    }
}
