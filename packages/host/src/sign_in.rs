//! Signing in, which gives a person the same join code an invite does.
//!
//! It's the code flow of OAuth 2 with PKCE and a state, and a nonce where there's a token to hold it.
//! All three come from a cookie only that browser has, so one that's begun and never finished takes up
//! nothing here. Each provider sends people back to an address of its own, so a code from one is never
//! taken to another (RFC 9700 4.4.2.2).

use std::collections::HashMap;
use std::fs;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use aws_lc_rs::digest;
use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use splint_message::is_name;
use tokio::task::spawn_blocking;

use crate::pages;
use crate::providers::{self, Provider, Who};
use crate::server::{Host, Refused, now};
use crate::store::Person;

/// Browsers take a cookie with this start only over HTTPS, and only from this very host.
const COOKIE: &str = "__Host-splint-join";
const LASTS: Duration = Duration::from_secs(15 * 60);
/// People picking a name at once, so they can't fill memory.
const AT_ONCE: usize = 20_000;

/// Who people can sign in with. By default nobody, and they need a code from whoever runs the host.
#[derive(Default)]
pub struct SignIn {
    providers: Vec<Arc<Provider>>,
    /// Whether everyone here is on one team, so nobody here is a stranger to anyone else here.
    pub team: bool,
    /// Who signed in and has no name yet, each under the hash of their browser's cookie.
    nameless: Mutex<HashMap<String, Nameless>>,
}

struct Nameless {
    since: Instant,
    who: Who,
}

/// What a provider was asked with, which it has to be asked with again to say who signed in.
pub struct Asked {
    pub redirect: String,
    pub state: String,
    pub nonce: String,
    pub verifier: String,
}

impl Asked {
    /// The same each time for one browser and one provider, and nobody else can work it out.
    fn new(domain: &str, at: &str, cookie: &str) -> Self {
        let part = |what: &str| hash(&format!("{what} {at} {cookie}"));
        Self {
            redirect: format!("https://{domain}/join/{at}/done"),
            state: part("state"),
            nonce: part("nonce"),
            verifier: part("verifier"),
        }
    }
}

impl SignIn {
    pub fn open(file: &str) -> Result<Self, String> {
        let text = fs::read_to_string(file).map_err(|error| error.to_string());
        let read = text.and_then(|text| providers::read(&text));
        let (providers, team) = read.map_err(|why| format!("SPLINT_SIGN_IN: {why}"))?;
        Ok(Self {
            providers,
            team,
            nameless: Mutex::default(),
        })
    }

    /// Keeps who signed in until they've picked a name. Says whether there was room.
    fn put(&self, cookie: &str, one: Nameless) -> bool {
        let mut nameless = self.nameless.lock().unwrap_or_else(PoisonError::into_inner);
        nameless.retain(|_, one| one.since.elapsed() < LASTS);
        let room = nameless.len() < AT_ONCE;
        if room {
            nameless.insert(hash(cookie), one);
        }
        room
    }

    /// Takes who signed in with this cookie, so that nothing can use it twice.
    fn take(&self, cookie: &str) -> Option<Nameless> {
        let mut nameless = self.nameless.lock().unwrap_or_else(PoisonError::into_inner);
        nameless
            .remove(&hash(cookie))
            .filter(|one| one.since.elapsed() < LASTS)
    }
}

fn random() -> Option<String> {
    let mut bytes = [0; 32];
    aws_lc_rs::rand::fill(&mut bytes).ok()?;
    Some(URL_SAFE_NO_PAD.encode(bytes))
}

pub fn hash(text: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, text.as_bytes()))
}

/// This browser's cookie, if it has one. Without one there's no secret to go by.
fn cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(';'))
        .find_map(|one| one.trim().strip_prefix(COOKIE)?.strip_prefix('='))
        .filter(|cookie| !cookie.is_empty())
        .map(str::to_owned)
}

fn stopped(why: &str) -> Response {
    pages::stopped(StatusCode::FORBIDDEN, why)
}

const NOT_THIS_BROWSER: &str = "This sign-in ran out, or it didn't start in this browser.";

/// Where joining starts: straight at the provider if there's one, and with a choice if there are more.
pub async fn join(State(host): State<Arc<Host>>) -> Result<Response, Refused> {
    match host.sign_in.providers.as_slice() {
        [] => Ok(pages::ask_for_a_code()),
        [only] => begin(host.clone(), only.clone()).await,
        several => {
            let names = several.iter().map(|one| (&*one.at, &*one.name));
            Ok(pages::choose(&host.domain, names))
        }
    }
}

pub async fn start(
    State(host): State<Arc<Host>>,
    Path(with): Path<String>,
) -> Result<Response, Refused> {
    match host.sign_in.providers.iter().find(|one| one.at == with) {
        Some(with) => begin(host.clone(), with.clone()).await,
        None => Ok(pages::stopped(
            StatusCode::NOT_FOUND,
            "There's no such sign-in here.",
        )),
    }
}

async fn begin(host: Arc<Host>, with: Arc<Provider>) -> Result<Response, Refused> {
    asking(with.clone(), move || {
        let cookie = random().ok_or_else(|| Refused::Broken("no randomness".into()))?;
        let to = match with.link(&Asked::new(&host.domain, &with.at, &cookie)) {
            Ok(to) => to,
            Err(why) => return Ok(stopped(&why)),
        };
        let lasts = LASTS.as_secs();
        let set =
            format!("{COOKIE}={cookie}; Path=/; Max-Age={lasts}; Secure; HttpOnly; SameSite=Lax");
        let headers = [
            (header::SET_COOKIE, set),
            (header::CACHE_CONTROL, "no-store".into()),
        ];
        Ok((headers, Redirect::to(&to)).into_response())
    })
    .await
}

/// Does what calls a provider, holding one of its turns until it's done, whoever is still waiting.
async fn asking(
    with: Arc<Provider>,
    ask: impl FnOnce() -> Result<Response, Refused> + Send + 'static,
) -> Result<Response, Refused> {
    let turn = with.calls.clone().acquire_owned().await;
    let turn = turn.map_err(|error| Refused::Broken(error.to_string()))?;
    spawn_blocking(move || {
        let _turn = turn;
        ask()
    })
    .await?
}

pub async fn done(
    State(host): State<Arc<Host>>,
    Path(at): Path<String>,
    Query(said): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Result<Response, Refused> {
    let with = host.sign_in.providers.iter().find(|one| one.at == at);
    let (Some(with), Some(cookie)) = (with.cloned(), cookie(&headers)) else {
        return Ok(stopped(NOT_THIS_BROWSER));
    };
    let asked = Asked::new(&host.domain, &at, &cookie);
    if said.get("state") != Some(&asked.state) {
        return Ok(stopped(NOT_THIS_BROWSER));
    }
    asking(with.clone(), move || {
        let Some(code) = said.get("code") else {
            return Ok(stopped(&format!("{} didn't sign you in.", with.name)));
        };
        let who = match with.redeem(&asked, code) {
            Ok(who) => who,
            Err(why) => return Ok(stopped(&why)),
        };
        if let Some(person) = host.store().person(&who.issuer, &who.subject)? {
            return give_code(&host, &person);
        }
        let page = pages::pick_name(&host.domain, &who.suggested, None);
        let since = Instant::now();
        if !host.sign_in.put(&cookie, Nameless { since, who }) {
            return Ok(stopped("Too many people are joining right now."));
        }
        Ok(page)
    })
    .await
}

pub async fn name(
    State(host): State<Arc<Host>>,
    headers: HeaderMap,
    Form(said): Form<HashMap<String, String>>,
) -> Result<Response, Refused> {
    let cookie = cookie(&headers).unwrap_or_default();
    spawn_blocking(move || {
        let Some(one) = host.sign_in.take(&cookie) else {
            return Ok(stopped(NOT_THIS_BROWSER));
        };
        let who = &one.who;
        let name = said.get("name").map(|name| name.trim()).unwrap_or_default();
        let (suggested, wrong) = if is_name(name) {
            match host.store().name_person(&who.issuer, &who.subject, name)? {
                Person::Named => return give_code(&host, name),
                Person::Taken => (name, "That name is taken."),
            }
        } else {
            let wrong = "A name is up to 32 lowercase letters, digits and hyphens.";
            (who.suggested.as_str(), wrong)
        };
        let page = pages::pick_name(&host.domain, suggested, Some(wrong));
        host.sign_in.put(&cookie, one);
        Ok(page)
    })
    .await?
}

fn give_code(host: &Host, person: &str) -> Result<Response, Refused> {
    let code = host.store().invite(person, now())?;
    Ok(pages::code(&format!("{person}~{}/{code}", host.domain)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sign_in_runs_out() {
        let here = SignIn::default();
        let kept = |cookie: &str, ago: Duration| {
            let since = Instant::now().checked_sub(ago).unwrap();
            let who = Who::default();
            here.put(cookie, Nameless { since, who });
            here.take(cookie).is_some()
        };
        assert!(kept("new", Duration::ZERO));
        assert!(!kept("old", LASTS));
    }
}
