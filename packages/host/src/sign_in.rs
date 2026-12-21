//! Signing in, which gives a person the same join code an invite does.
//!
//! It's the code flow of OAuth 2 with PKCE and a state, and a nonce where there's a token to hold it.
//! Everything about a sign-in is in this host's memory for a quarter of an hour, under a cookie only
//! that browser has. Each provider sends people back to an address of its own, so a code from one is
//! never taken to another (RFC 9700 4.4.2.2).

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
/// Sign-ins going on at once, so they can't fill memory.
const AT_ONCE: usize = 20_000;

/// Who people can sign in with. By default nobody, and they need a code from whoever runs the host.
#[derive(Default)]
pub struct SignIn {
    providers: Vec<Arc<Provider>>,
    /// Whether everyone here is on one team, so nobody here is a stranger to anyone else here.
    pub team: bool,
    going_on: Mutex<HashMap<String, GoingOn>>,
}

struct GoingOn {
    since: Instant,
    with: Arc<Provider>,
    asked: Asked,
    who: Option<Who>,
}

/// What a provider was asked with, which it has to be asked with again to say who signed in.
pub struct Asked {
    pub redirect: String,
    pub nonce: String,
    pub verifier: String,
}

impl SignIn {
    pub fn open(file: &str) -> Result<Self, String> {
        let text = fs::read_to_string(file).map_err(|error| error.to_string());
        let read = text.and_then(|text| providers::read(&text));
        let (providers, team) = read.map_err(|why| format!("SPLINT_SIGN_IN: {why}"))?;
        Ok(Self {
            providers,
            team,
            going_on: Mutex::default(),
        })
    }

    /// Keeps a sign-in under its cookie's hash, which is what `state` says. Says whether there was room.
    fn put(&self, cookie: &str, one: GoingOn) -> bool {
        let mut going_on = self.going_on.lock().unwrap_or_else(PoisonError::into_inner);
        going_on.retain(|_, one| one.since.elapsed() < LASTS);
        let room = going_on.len() < AT_ONCE;
        if room {
            going_on.insert(hash(cookie), one);
        }
        room
    }

    /// Takes the sign-in a browser's cookie is for, so that nothing can use it twice.
    fn take(&self, cookie: &str) -> Option<GoingOn> {
        let mut going_on = self.going_on.lock().unwrap_or_else(PoisonError::into_inner);
        going_on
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

fn cookie(headers: &HeaderMap) -> &str {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(';'))
        .find_map(|one| one.trim().strip_prefix(COOKIE)?.strip_prefix('='))
        .unwrap_or_default()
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
        let (Some(cookie), Some(nonce), Some(verifier)) = (random(), random(), random()) else {
            return Err(Refused::Broken("no randomness".into()));
        };
        let asked = Asked {
            redirect: format!("https://{}/join/{}/done", host.domain, with.at),
            nonce,
            verifier,
        };
        let to = match with.link(&asked, &hash(&cookie)) {
            Ok(to) => to,
            Err(why) => return Ok(stopped(&why)),
        };
        let one = GoingOn {
            since: Instant::now(),
            with,
            asked,
            who: None,
        };
        if !host.sign_in.put(&cookie, one) {
            return Ok(stopped("Too many people are joining right now."));
        }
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
    let cookie = cookie(&headers).to_owned();
    if said.get("state") != Some(&hash(&cookie)) {
        return Ok(stopped(NOT_THIS_BROWSER));
    }
    let Some(mut one) = host.sign_in.take(&cookie).filter(|one| one.with.at == at) else {
        return Ok(stopped(NOT_THIS_BROWSER));
    };
    let with = one.with.clone();
    asking(with.clone(), move || {
        let Some(code) = said.get("code").filter(|_| one.who.is_none()) else {
            return Ok(stopped(&format!("{} didn't sign you in.", with.name)));
        };
        let who = match with.redeem(&one.asked, code) {
            Ok(who) => who,
            Err(why) => return Ok(stopped(&why)),
        };
        if let Some(person) = host.store().person(&who.issuer, &who.subject)? {
            return give_code(&host, &person);
        }
        let page = pages::pick_name(&host.domain, &who.suggested, None);
        one.who = Some(who);
        host.sign_in.put(&cookie, one);
        Ok(page)
    })
    .await
}

pub async fn name(
    State(host): State<Arc<Host>>,
    headers: HeaderMap,
    Form(said): Form<HashMap<String, String>>,
) -> Result<Response, Refused> {
    let cookie = cookie(&headers).to_owned();
    spawn_blocking(move || {
        let one = host.sign_in.take(&cookie);
        let Some((who, one)) = one.and_then(|one| Some((one.who.clone()?, one))) else {
            return Ok(stopped(NOT_THIS_BROWSER));
        };
        let name = said.get("name").map(|name| name.trim()).unwrap_or_default();
        let (suggested, wrong) = if is_name(name) {
            match host
                .store()
                .name_person(&who.issuer, &who.subject, name, now())?
            {
                Person::Named => return give_code(&host, name),
                Person::Taken => (name, "That name is taken."),
            }
        } else {
            let wrong = "A name is up to 32 lowercase letters, digits and hyphens.";
            (who.suggested.as_str(), wrong)
        };
        host.sign_in.put(&cookie, one);
        Ok(pages::pick_name(&host.domain, suggested, Some(wrong)))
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
        let entry = r#"[{"with": "google", "id": "us", "secret": "s"}]"#;
        let (providers, _) = providers::read(entry).unwrap();
        let here = SignIn::default();
        let kept = |cookie: &str, ago: Duration| {
            let (redirect, nonce, verifier) = Default::default();
            here.put(
                cookie,
                GoingOn {
                    since: Instant::now().checked_sub(ago).unwrap(),
                    with: providers[0].clone(),
                    asked: Asked {
                        redirect,
                        nonce,
                        verifier,
                    },
                    who: None,
                },
            );
            here.take(cookie).is_some()
        };
        assert!(kept("new", Duration::ZERO));
        assert!(!kept("old", LASTS));
    }
}
