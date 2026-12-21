//! Calls to hosts, as `docs/host.md` has them. Only ever HTTPS, and a redirect is never followed.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use splint_message::{
    Address, Agent, Ask, Card, Delivered, MAX_FILE_BYTES, MAX_MESSAGE_BYTES, pair,
};
use ureq::http::{Request, Response};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

use crate::now;
use crate::trouble::{Result, Trouble};

const CARD_BYTES: usize = 16 * 1024;
/// Mail comes 4 MiB at a time, and one message can be bigger than what was left of that.
const MAIL_BYTES: usize = 4 * 1024 * 1024 + MAX_MESSAGE_BYTES;
/// A host answers a waiting call within 50 seconds.
pub const ANSWERED: Duration = Duration::from_secs(75);
/// Long enough for a 25 MiB file on a slow line.
const FILE_SENT: Duration = Duration::from_secs(9 * 60);

pub struct Web(ureq::Agent);

impl Web {
    /// Calls that give up after `patience`.
    pub fn new(patience: Duration) -> Self {
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            // The computer's own list, so a company's own certificates work as in its browser.
            .root_certs(RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .build();
        Self(
            ureq::Agent::config_builder()
                .https_only(!cfg!(feature = "local-hosts"))
                .http_status_as_error(false)
                .max_redirects(0)
                .tls_config(tls)
                .user_agent("splint")
                .timeout_connect(Some(patience.min(Duration::from_secs(10))))
                .timeout_global(Some(patience))
                .build()
                .into(),
        )
    }

    /// The card a host lists for one of its agents, if it lists one.
    pub fn card(&self, address: &Address) -> Result<Option<(Card, Vec<u8>)>> {
        let host = address.domain();
        let asked = Request::get(url(host, &format!("/v1/cards/{address}"))).body(());
        let answer = self.0.run(asked.map_err(|_| unreachable(host))?);
        let bytes = match read(host, answer, CARD_BYTES) {
            Err(Trouble::Refused { status: 404, .. }) => return Ok(None),
            bytes => bytes?,
        };
        let card = Card::read(&bytes).map_err(|_| Trouble::Nonsense(host.into()))?;
        if card.address() == address {
            Ok(Some((card, bytes)))
        } else {
            Err(Trouble::Nonsense(host.into()))
        }
    }

    pub fn publish(&self, me: &Agent, code: &str) -> Result<()> {
        let body = pair(code.as_bytes(), &me.card(now())?)?;
        self.post(me.address().domain(), "/v1/cards", &body, 0)?;
        Ok(())
    }

    pub fn deliver(&self, host: &str, card: &[u8], message: &[u8]) -> Result<Delivered> {
        let answer = self.post(host, "/v1/messages", &pair(card, message)?, CARD_BYTES)?;
        Delivered::read(&answer).map_err(|_| Trouble::Nonsense(host.into()))
    }

    /// Sends a file a host asked for. One it no longer waits for has come some other way.
    pub fn put_file(&self, host: &str, hash: &[u8; 32], sealed: &[u8]) -> Result<()> {
        let to = url(host, &format!("/v1/files/{}", URL_SAFE_NO_PAD.encode(hash)));
        let sent = self.0.put(to).config().timeout_global(Some(FILE_SENT));
        match read(host, sent.build().send(sealed), 0) {
            Err(Trouble::Refused { status: 404, .. }) => Ok(()),
            answer => answer.map(|_| ()),
        }
    }

    /// Asks this agent's own host for something.
    pub fn ask(&self, me: &Agent, ask: &Ask) -> Result<Vec<u8>> {
        let most = match ask {
            Ask::File(_) => MAX_FILE_BYTES + 16,
            _ => MAIL_BYTES,
        };
        let request = me.request(ask, now())?;
        match self.post(me.address().domain(), "/v1/requests", &request, most) {
            Err(Trouble::Refused { status: 401, .. }) => Err(Trouble::say(format!(
                "{} doesn't take this agent's word: either this computer's clock is more than 2 \
                 minutes off, or {} has moved to another computer",
                me.address().domain(),
                me.address()
            ))),
            answer => answer,
        }
    }

    fn post(&self, host: &str, path: &str, body: &[u8], most: usize) -> Result<Vec<u8>> {
        read(host, self.0.post(url(host, path)).send(body), most)
    }
}

fn unreachable(host: &str) -> Trouble {
    Trouble::Unreachable(host.into())
}

/// A host that says no to something it was asked properly is only worth its status.
fn read(
    host: &str,
    answer: std::result::Result<Response<ureq::Body>, ureq::Error>,
    most: usize,
) -> Result<Vec<u8>> {
    let mut answer = answer.map_err(|_| unreachable(host))?;
    let status = answer.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(Trouble::Refused {
            host: host.into(),
            status,
        });
    }
    let body = answer.body_mut().with_config().limit(most as u64 + 1);
    let bytes = body.read_to_vec().map_err(|_| unreachable(host))?;
    if bytes.len() > most {
        return Err(Trouble::Nonsense(host.into()));
    }
    Ok(bytes)
}

#[cfg(not(feature = "local-hosts"))]
fn url(host: &str, path: &str) -> String {
    format!("https://{host}{path}")
}

/// `SPLINT_LOCAL_HOSTS` says where each test host is, as in `a.example=127.0.0.1:7701`.
#[cfg(feature = "local-hosts")]
fn url(host: &str, path: &str) -> String {
    let hosts = std::env::var("SPLINT_LOCAL_HOSTS").unwrap_or_default();
    let at = hosts
        .split(',')
        .filter_map(|one| one.split_once('='))
        .find(|(name, _)| *name == host)
        .map_or("127.0.0.1:1", |(_, at)| at);
    format!("http://{at}{path}")
}
