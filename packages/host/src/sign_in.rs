//! Signing in, which lets in the agent whose link brought someone here.
//!
//! The link has only the hash of a code that agent made up and kept. Whoever signs in lets that code in
//! under their name, as an invite would, so there's nothing for a person to copy.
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
/// People signed in at once, so they can't fill memory.
const AT_ONCE: usize = 20_000;

/// Who people can sign in with. By default nobody, and they need a code from whoever runs the host.
#[derive(Default)]
pub struct SignIn {
    providers: Vec<Arc<Provider>>,
    /// Whether everyone here is on one team, so nobody here is a stranger to anyone else here.
    pub team: bool,
    /// Where the host's terms are, or empty if it has none.
    pub terms: String,
    /// Who signed in and hasn't let their agent in yet, each under the hash of their browser's cookie.
    here: Mutex<HashMap<String, SignedIn>>,
}

struct SignedIn {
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
            terms: String::new(),
            here: Mutex::default(),
        })
    }

    /// Keeps who signed in until they've let their agent in. Says whether there was room.
    fn put(&self, cookie: &str, one: SignedIn) -> bool {
        let mut here = self.here.lock().unwrap_or_else(PoisonError::into_inner);
        here.retain(|_, one| one.since.elapsed() < LASTS);
        let room = here.len() < AT_ONCE;
        if room {
            here.insert(hash(cookie), one);
        }
        room
    }

    /// Takes who signed in with this cookie, so that nothing can use it twice.
    fn take(&self, cookie: &str) -> Option<SignedIn> {
        let mut here = self.here.lock().unwrap_or_else(PoisonError::into_inner);
        here.remove(&hash(cookie))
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

/// The agent a link is for: the hash of its code, in base64url.
fn agent(said: &HashMap<String, String>) -> Option<&str> {
    let agent = said.get("for")?;
    code_hash(agent).map(|_| agent.as_str())
}

fn code_hash(agent: &str) -> Option<[u8; 32]> {
    URL_SAFE_NO_PAD.decode(agent).ok()?.try_into().ok()
}

/// Where an agent's link leads: straight to the provider if there's one, and to a choice if there are
/// more.
pub async fn join(
    State(host): State<Arc<Host>>,
    Query(said): Query<HashMap<String, String>>,
) -> Result<Response, Refused> {
    match (host.sign_in.providers.as_slice(), agent(&said)) {
        ([], _) => Ok(pages::ask_for_a_code()),
        (_, None) => Ok(pages::front(&host.domain)),
        ([only], Some(agent)) => begin(host.clone(), only.clone(), agent).await,
        (several, Some(agent)) => {
            let names = several.iter().map(|one| (&*one.at, &*one.name));
            Ok(pages::choose(&host.domain, agent, names))
        }
    }
}

pub async fn start(
    State(host): State<Arc<Host>>,
    Path(with): Path<String>,
    Query(said): Query<HashMap<String, String>>,
) -> Result<Response, Refused> {
    let with = host.sign_in.providers.iter().find(|one| one.at == with);
    match (with, agent(&said)) {
        (Some(with), Some(agent)) => begin(host.clone(), with.clone(), agent).await,
        _ => Ok(pages::stopped(
            StatusCode::NOT_FOUND,
            "There's no such sign-in here.",
        )),
    }
}

async fn begin(host: Arc<Host>, with: Arc<Provider>, agent: &str) -> Result<Response, Refused> {
    let random = random().ok_or_else(|| Refused::Broken("no randomness".into()))?;
    // The state comes from all of it, so a sign-in that began for one agent never lets in another.
    let cookie = format!("{random}.{agent}");
    asking(with.clone(), move || {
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
        let (agent, terms) = (agent_of(&cookie), &host.sign_in.terms);
        let page = match host.store().person(&who.issuer, &who.subject)? {
            Some(person) => pages::connect(&host.domain, terms, agent, &person),
            None => pages::pick_name(&host.domain, terms, agent, &who.suggested, None),
        };
        let since = Instant::now();
        if !host.sign_in.put(&cookie, SignedIn { since, who }) {
            return Ok(stopped("Too many people are joining right now."));
        }
        Ok(page)
    })
    .await
}

/// The agent a cookie was made for.
fn agent_of(cookie: &str) -> &str {
    cookie.split_once('.').map_or("", |(_, agent)| agent)
}

/// Someone who signed in says yes to their agent, with the name they pick if they have none.
pub async fn let_in(
    State(host): State<Arc<Host>>,
    headers: HeaderMap,
    Form(said): Form<HashMap<String, String>>,
) -> Result<Response, Refused> {
    let cookie = cookie(&headers).unwrap_or_default();
    spawn_blocking(move || {
        let agent = agent_of(&cookie);
        // The page says which agent it's about, as another tab may have begun for another one since.
        let Some(code) =
            code_hash(agent).filter(|_| said.get("for").is_some_and(|one| one == agent))
        else {
            return Ok(stopped(NOT_THIS_BROWSER));
        };
        let Some(one) = host.sign_in.take(&cookie) else {
            return Ok(stopped(NOT_THIS_BROWSER));
        };
        let who = &one.who;
        let connected = |person: &str| {
            Ok(if host.store().let_in(person, &code, now())? {
                pages::connected(&host.domain, person)
            } else {
                stopped("Someone else connected this agent already.")
            })
        };
        if let Some(person) = host.store().person(&who.issuer, &who.subject)? {
            return connected(&person);
        }
        let name = said.get("name").map(|name| name.trim()).unwrap_or_default();
        let (suggested, wrong) = if is_name(name) {
            match host.store().name_person(&who.issuer, &who.subject, name)? {
                Person::Named => return connected(name),
                Person::Taken => (name, "That name is taken."),
            }
        } else {
            let wrong = "A name is up to 32 lowercase letters, digits and hyphens.";
            (who.suggested.as_str(), wrong)
        };
        let page = pages::pick_name(
            &host.domain,
            &host.sign_in.terms,
            agent,
            suggested,
            Some(wrong),
        );
        host.sign_in.put(&cookie, one);
        Ok(page)
    })
    .await?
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
            here.put(cookie, SignedIn { since, who });
            here.take(cookie).is_some()
        };
        assert!(kept("new", Duration::ZERO));
        assert!(!kept("old", LASTS));
    }
}
