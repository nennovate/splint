//! The one SMTP server a host hands its mail to. TLS is from the first byte, or STARTTLS that has to
//! succeed, or none, which only a server on this machine may have. No mode carries on without TLS
//! when the server drops it, so such a server gets no password and no mail. A certificate is checked
//! against the system's trust store for the server's name. Each email opens its own connection, and
//! the host greets the server by its own domain.

use std::time::Duration;

use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::extension::ClientId;
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};

/// How long one command to the SMTP server may take, so one that hangs can't hold an email for good.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// How the connection to the server is protected.
#[derive(Clone, Copy)]
pub enum Tls {
    /// TLS from the first byte, `tls`.
    FromTheStart,
    /// STARTTLS that has to succeed, `starttls`.
    Upgraded,
    /// None, `none`, to a server on this machine only.
    Plain,
}

/// The server, as its settings name it.
pub struct Server<'a> {
    pub name: &'a str,
    pub port: Option<u16>,
    pub tls: Tls,
    pub login: Option<(String, String)>,
    /// What the host greets it as: its own domain.
    pub hello: &'a str,
}

pub struct Mailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    server: String,
}

/// What the server said to one email.
#[derive(Debug, PartialEq, Eq)]
pub enum Handed {
    /// It took it, with a 2xx.
    Taken,
    /// It refused it for good, with a 5xx about the email.
    Refused,
    /// It refused it for now, with a 4xx, or couldn't be reached, or refused this host's login.
    TryAgain,
}

impl Mailer {
    pub fn new(server: &Server<'_>) -> Result<Self, lettre::transport::smtp::Error> {
        let builder = match server.tls {
            Tls::FromTheStart => AsyncSmtpTransport::<Tokio1Executor>::relay(server.name)?,
            Tls::Upgraded => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(server.name)?,
            Tls::Plain => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(server.name),
        };
        let mut builder = builder
            .hello_name(ClientId::Domain(server.hello.to_owned()))
            .timeout(Some(COMMAND_TIMEOUT));
        if let Some(port) = server.port {
            builder = builder.port(port);
        }
        if let Some((user, password)) = &server.login {
            builder = builder.credentials(Credentials::new(user.clone(), password.clone()));
        }
        Ok(Self {
            transport: builder.build(),
            server: server.name.to_owned(),
        })
    }

    pub fn server(&self) -> &str {
        &self.server
    }

    /// Hands one email to the server, for the recipient its envelope names. The server's answer is
    /// logged when it's anything but a 2xx, so an operator can see why mail doesn't go.
    pub async fn hand(&self, email: lettre::Message) -> Handed {
        let error = match self.transport.send(email).await {
            Ok(_) => return Handed::Taken,
            Err(error) => error,
        };
        let code = error.status().map(u16::from);
        let handed = handed(code, error.is_permanent());
        tracing::warn!(
            server = %self.server,
            code = code.unwrap_or(0),
            answer = %error,
            "the SMTP server didn't take an email"
        );
        handed
    }
}

/// A permanent refusal is about the email, apart from one of the 53x refusals of this host's login,
/// which is the operator's to fix and is tried again meanwhile.
fn handed(code: Option<u16>, permanent: bool) -> Handed {
    match code {
        Some(530..=539) => Handed::TryAgain,
        _ if permanent => Handed::Refused,
        _ => Handed::TryAgain,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bug caught: a server that refuses this host's login bouncing every email for good, when the
    /// operator only has to fix the password, or a recipient's 550 retried for a week.
    #[test]
    fn only_a_permanent_refusal_of_the_email_bounces_it() {
        assert_eq!(handed(Some(550), true), Handed::Refused);
        assert_eq!(handed(Some(554), true), Handed::Refused);
        assert_eq!(handed(Some(535), true), Handed::TryAgain);
        assert_eq!(handed(Some(530), true), Handed::TryAgain);
        assert_eq!(handed(Some(451), false), Handed::TryAgain);
        assert_eq!(handed(None, false), Handed::TryAgain);
    }
}
