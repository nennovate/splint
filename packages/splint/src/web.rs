//! Calls to hosts, as `docs/host.md` has them. Only ever HTTPS, and a redirect is never followed.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use splint_message::{
    Address, Agent, Ask, Card, Delivered, Listing, MAX_FILE_BYTES, MAX_MESSAGE_BYTES, is_name, pair,
};
use ureq::http::Response;
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

use crate::mail::unlisted;
use crate::now;
use crate::trouble::{Result, Trouble};

const CARD_BYTES: usize = 16 * 1024;
/// Mail comes 4 MiB at a time, and one message can be bigger than what was left of that.
const MAIL_BYTES: usize = 4 * 1024 * 1024 + MAX_MESSAGE_BYTES;
/// An agent's own host answers a waiting call within 50 seconds.
const ANSWERED: Duration = Duration::from_secs(75);
/// Someone else's host has less time than that to answer something small.
const LOOKED_UP: Duration = Duration::from_secs(5);

/// How long someone else's host has to take `len` bytes: enough for a slow line, and not for ever.
fn taken(len: usize) -> Duration {
    Duration::from_secs(20 + len as u64 / 50_000)
}

pub struct Web(ureq::Agent);

impl Web {
    pub fn new() -> Self {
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
                .timeout_connect(Some(Duration::from_secs(10)))
                .timeout_global(Some(ANSWERED))
                .build()
                .into(),
        )
    }

    /// The card a host lists for one of its agents, if it lists one.
    pub fn card(&self, address: &Address) -> Result<Option<(Card, Vec<u8>)>> {
        let host = address.domain();
        let asked = self.0.get(url(host, &format!("/v1/cards/{address}")));
        let asked = asked.config().timeout_global(Some(LOOKED_UP)).build();
        let bytes = match read(host, asked.call(), CARD_BYTES) {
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

    pub fn publish(&self, me: &Agent, code: &str, replaces: &str) -> Result<()> {
        let card = &me.card(now())?;
        let body = Listing {
            code,
            replaces,
            card,
        }
        .written()?;
        self.post(me.address().domain(), "/v1/cards", &body, 0)?;
        Ok(())
    }

    /// Who let in the agent that made this code, if its person has signed in yet.
    pub fn who_let_in(&self, host: &str, code: &str) -> Result<Option<String>> {
        match self.post(host, "/v1/codes", code.as_bytes(), 64) {
            Err(Trouble::Refused { status: 404, .. }) => Ok(None),
            person => String::from_utf8(person?)
                .ok()
                .filter(|person| is_name(person))
                .map(Some)
                .ok_or_else(|| Trouble::Nonsense(host.into())),
        }
    }

    pub fn deliver(&self, host: &str, card: &[u8], message: &[u8]) -> Result<Delivered> {
        let body = pair(card, message)?;
        let to = self.0.post(url(host, "/v1/messages"));
        let sent = to.config().timeout_global(Some(taken(body.len())));
        let answer = read(host, sent.build().send(&body), CARD_BYTES)?;
        Delivered::read(&answer).map_err(|_| Trouble::Nonsense(host.into()))
    }

    /// Sends a file a host asked for. One it no longer waits for has come some other way.
    pub fn put_file(&self, host: &str, hash: &[u8; 32], sealed: &[u8]) -> Result<()> {
        let to = url(host, &format!("/v1/files/{}", URL_SAFE_NO_PAD.encode(hash)));
        let patience = Some(taken(sealed.len()));
        let sent = self.0.put(to).config().timeout_global(patience);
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
                "{} doesn't take this agent's word. This computer's clock may be more than 2 minutes \
                 off",
                me.address().domain()
            ))),
            Err(Trouble::Refused { status: 410, .. }) => Err(Trouble::say(unlisted(me.address()))),
            answer => answer,
        }
    }

    /// Whether GitHub names a release newer than this. It's asked for nothing else, and what it says
    /// only ever counts as a number.
    pub fn has_newer_release(&self) -> bool {
        let newest = "/nennovate/splint/releases/latest";
        let Ok(answer) = self.0.head(url("github.com", newest)).call() else {
            return false;
        };
        // It sends a browser on to that release's own page, which ends in its tag.
        let page = answer
            .headers()
            .get("location")
            .and_then(|page| page.to_str().ok());
        let tag = page.and_then(|page| page.rsplit_once("/tag/v"));
        tag.and_then(|(_, tag)| version(tag)) > version(env!("CARGO_PKG_VERSION"))
    }

    fn post(&self, host: &str, path: &str, body: &[u8], most: usize) -> Result<Vec<u8>> {
        read(host, self.0.post(url(host, path)).send(body), most)
    }
}

fn version(text: &str) -> Option<Vec<u32>> {
    let numbers = text.split('-').next()?.split('.');
    numbers.map(|number| number.parse().ok()).collect()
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
