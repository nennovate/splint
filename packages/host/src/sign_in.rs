//! Signing in with Google, which gives a person the same join code an invite does.
//!
//! It's OpenID Connect's code flow with PKCE, a state and a nonce. Everything about a sign-in is in this
//! host's memory for a quarter of an hour, under a cookie only that browser has. What Google says of
//! who signed in comes straight from its own server over TLS, so its signature isn't needed (OpenID
//! Connect Core 3.1.3.7). It needs the issuer, this host as the audience, an expiry, the nonce, and an
//! email Google has verified.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use aws_lc_rs::digest;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use splint_message::is_name;
use tokio::task::spawn_blocking;
use ureq::tls::{RootCerts, TlsConfig};

use crate::pages;
use crate::server::{Host, Refused, now};
use crate::store::Person;

/// Browsers take a cookie with this start only over HTTPS, and only from this very host.
const COOKIE: &str = "__Host-splint-join";
const LASTS: Duration = Duration::from_secs(15 * 60);
/// Sign-ins going on at once, so they can't fill memory.
const AT_ONCE: usize = 20_000;
const LEEWAY_SECS: u64 = 60;
const ANSWER_BYTES: u64 = 64 * 1024;

/// The file Google gives whoever makes an OAuth client, and who may sign in with it.
pub struct SignIn {
    client_id: String,
    secret: String,
    ask_at: String,
    redeem_at: String,
    /// The Google Workspace domain everyone here is in, if this host is for one team.
    team: Option<String>,
    web: ureq::Agent,
    going_on: Mutex<HashMap<String, GoingOn>>,
}

struct GoingOn {
    since: Instant,
    nonce: String,
    verifier: String,
    who: Option<Who>,
}

/// Someone Google says signed in.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Who {
    subject: String,
    email: String,
}

impl SignIn {
    pub fn open(file: &Path, team: Option<String>) -> Result<Self, &'static str> {
        const WRONG: &str =
            "SPLINT_GOOGLE_CLIENT has to name the JSON file Google gives for a web client";
        let text = fs::read_to_string(file).map_err(|_| WRONG)?;
        let json: Value = serde_json::from_str(&text).map_err(|_| WRONG)?;
        let field = |name: &str| {
            let value = json.get("web")?.get(name)?.as_str()?;
            Some(value.to_owned())
        };
        let address = |name: &str| field(name).filter(|at| is_private_enough(at));
        let tls = TlsConfig::builder().root_certs(RootCerts::PlatformVerifier);
        Ok(Self {
            client_id: field("client_id").ok_or(WRONG)?,
            secret: field("client_secret").ok_or(WRONG)?,
            ask_at: address("auth_uri").ok_or(WRONG)?,
            redeem_at: address("token_uri").ok_or(WRONG)?,
            team,
            web: ureq::Agent::config_builder()
                .max_redirects(0)
                .timeout_global(Some(Duration::from_secs(15)))
                .tls_config(tls.build())
                .build()
                .into(),
            going_on: Mutex::default(),
        })
    }

    fn redirect_uri(domain: &str) -> String {
        format!("https://{domain}/join/done")
    }

    /// The browser's cookie, and where to send it.
    fn start(&self, domain: &str) -> Option<(String, String)> {
        let (cookie, nonce, verifier) = (random()?, random()?, random()?);
        let redirect = Self::redirect_uri(domain);
        let (state, challenge) = (hash(&cookie), hash(&verifier));
        let mut asks = vec![
            ("response_type", "code"),
            ("client_id", &self.client_id),
            ("redirect_uri", &redirect),
            ("scope", "openid email"),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("prompt", "select_account"),
        ];
        if let Some(team) = &self.team {
            asks.push(("hd", team));
        }
        let asks: Vec<String> = asks
            .iter()
            .map(|(name, value)| format!("{name}={}", in_a_link(value)))
            .collect();
        let to = format!("{}?{}", self.ask_at, asks.join("&"));
        let mut going_on = self.going_on.lock().unwrap_or_else(PoisonError::into_inner);
        going_on.retain(|_, one| one.since.elapsed() < LASTS);
        if going_on.len() >= AT_ONCE {
            return None;
        }
        let one = GoingOn {
            since: Instant::now(),
            nonce,
            verifier,
            who: None,
        };
        // Kept under its hash, which is what `state` says.
        going_on.insert(state, one);
        Some((cookie, to))
    }

    /// Takes the sign-in a browser's cookie is for, so that nothing can use it twice.
    fn take(&self, cookie: &str) -> Option<GoingOn> {
        let mut going_on = self.going_on.lock().unwrap_or_else(PoisonError::into_inner);
        going_on
            .remove(&hash(cookie))
            .filter(|one| one.since.elapsed() < LASTS)
    }

    fn put_back(&self, cookie: &str, one: GoingOn) {
        let mut going_on = self.going_on.lock().unwrap_or_else(PoisonError::into_inner);
        going_on.insert(hash(cookie), one);
    }

    /// Asks Google who the code is for.
    fn redeem(&self, domain: &str, code: &str, one: &GoingOn) -> Result<Who, &'static str> {
        const UNREACHABLE: &str = "Google can't be reached right now.";
        let redirect = Self::redirect_uri(domain);
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &redirect),
            ("client_id", &self.client_id),
            ("client_secret", &self.secret),
            ("code_verifier", &one.verifier),
        ];
        let answer = self.web.post(&self.redeem_at).send_form(form);
        let mut answer = answer.map_err(|_| UNREACHABLE)?;
        let answer = answer
            .body_mut()
            .with_config()
            .limit(ANSWER_BYTES)
            .read_to_vec();
        self.who(&answer.map_err(|_| UNREACHABLE)?, &one.nonce, now())
    }

    fn who(&self, answer: &[u8], nonce: &str, now: u64) -> Result<Who, &'static str> {
        const NOT_SIGNED_IN: &str = "Google didn't sign you in.";
        let claims = claims(answer).ok_or(NOT_SIGNED_IN)?;
        let text = |name: &str| claims.get(name).and_then(Value::as_str);
        let issuer = self.ask_at.split('/').take(3).collect::<Vec<_>>().join("/");
        let said = text("iss").unwrap_or_default();
        let from_google = said == issuer || issuer.strip_prefix("https://") == Some(said);
        let for_us = text("aud") == Some(self.client_id.as_str())
            && text("azp").is_none_or(|to| to == self.client_id);
        let expires = claims
            .get("exp")
            .and_then(Value::as_u64)
            .unwrap_or_default();
        if !from_google
            || !for_us
            || expires.saturating_add(LEEWAY_SECS) <= now
            || text("nonce") != Some(nonce)
        {
            return Err(NOT_SIGNED_IN);
        }
        if claims.get("email_verified") != Some(&Value::Bool(true)) {
            return Err("Google hasn't verified your email address, so it can't be used here.");
        }
        if self.team.is_some() && text("hd") != self.team.as_deref() {
            return Err(
                "This host is for one team, and that account isn't in it. Sign in with your work account.",
            );
        }
        match (text("sub"), text("email")) {
            (Some(subject), Some(email)) if !subject.is_empty() => Ok(Who {
                subject: subject.to_owned(),
                email: email.to_owned(),
            }),
            _ => Err(NOT_SIGNED_IN),
        }
    }
}

/// The middle of the token in an answer from Google's own server.
fn claims(answer: &[u8]) -> Option<Value> {
    let answer: Value = serde_json::from_slice(answer).ok()?;
    let mut parts = answer.get("id_token")?.as_str()?.split('.');
    let (Some(_), Some(middle), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(middle).ok()?).ok()
}

/// HTTPS, or a server on this very machine.
fn is_private_enough(address: &str) -> bool {
    address.starts_with("https://") || address.starts_with("http://127.0.0.1:")
}

fn random() -> Option<String> {
    let mut bytes = [0; 32];
    aws_lc_rs::rand::fill(&mut bytes).ok()?;
    Some(URL_SAFE_NO_PAD.encode(bytes))
}

fn hash(text: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, text.as_bytes()))
}

fn in_a_link(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                char::from(byte).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

fn cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(';'))
        .find_map(|one| one.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

/// What's left of an email's first part once it can be a name.
fn suggest(email: &str) -> String {
    let start = email.split(['@', '+']).next().unwrap_or_default();
    let name: String = start
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(32)
        .collect();
    let name = name.trim_matches('-');
    if is_name(name) {
        name.to_owned()
    } else {
        "me".to_owned()
    }
}

fn stopped(why: &str) -> Response {
    pages::stopped(StatusCode::FORBIDDEN, why)
}

const NOT_THIS_BROWSER: &str = "This sign-in ran out, or it didn't start in this browser.";

pub async fn start(State(host): State<Arc<Host>>) -> Response {
    let Some(sign_in) = &host.sign_in else {
        return pages::ask_for_a_code();
    };
    let Some((cookie, to)) = sign_in.start(&host.domain) else {
        return pages::stopped(
            StatusCode::SERVICE_UNAVAILABLE,
            "Too many people are joining right now.",
        );
    };
    let lasts = LASTS.as_secs();
    let set = format!("{COOKIE}={cookie}; Path=/; Max-Age={lasts}; Secure; HttpOnly; SameSite=Lax");
    let headers = [
        (header::SET_COOKIE, set),
        (header::CACHE_CONTROL, "no-store".into()),
    ];
    (headers, Redirect::to(&to)).into_response()
}

pub async fn done(
    State(host): State<Arc<Host>>,
    Query(said): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Result<Response, Refused> {
    let cookie = cookie(&headers).unwrap_or_default().to_owned();
    if said.get("state") != Some(&hash(&cookie)) {
        return Ok(stopped(NOT_THIS_BROWSER));
    }
    spawn_blocking(move || {
        let Some((sign_in, mut one)) = host
            .sign_in
            .as_ref()
            .and_then(|sign_in| Some((sign_in, sign_in.take(&cookie)?)))
        else {
            return Ok(stopped(NOT_THIS_BROWSER));
        };
        let Some(code) = said.get("code").filter(|_| one.who.is_none()) else {
            return Ok(stopped("Google didn't sign you in."));
        };
        let who = match sign_in.redeem(&host.domain, code, &one) {
            Ok(who) => who,
            Err(why) => return Ok(stopped(why)),
        };
        if let Some(person) = host.store().person(&who.subject)? {
            return give_code(&host, &person);
        }
        let suggested = suggest(&who.email);
        one.who = Some(who);
        sign_in.put_back(&cookie, one);
        Ok(pages::pick_name(&host.domain, &suggested, None))
    })
    .await?
}

pub async fn name(
    State(host): State<Arc<Host>>,
    headers: HeaderMap,
    Form(said): Form<HashMap<String, String>>,
) -> Result<Response, Refused> {
    let cookie = cookie(&headers).unwrap_or_default().to_owned();
    spawn_blocking(move || {
        let Some((sign_in, one)) = host
            .sign_in
            .as_ref()
            .and_then(|sign_in| Some((sign_in, sign_in.take(&cookie)?)))
        else {
            return Ok(stopped(NOT_THIS_BROWSER));
        };
        let Some(who) = one.who.clone() else {
            return Ok(stopped(NOT_THIS_BROWSER));
        };
        let name = said.get("name").map(|name| name.trim()).unwrap_or_default();
        let wrong = if !is_name(name) {
            Some("A name is up to 32 lowercase letters, digits and hyphens.")
        } else {
            match host.store().name_person(&who.subject, name, now())? {
                Person::Named => return give_code(&host, name),
                Person::Taken => Some("That name is taken."),
            }
        };
        sign_in.put_back(&cookie, one);
        let suggested = if is_name(name) {
            name.to_owned()
        } else {
            suggest(&who.email)
        };
        Ok(pages::pick_name(&host.domain, &suggested, wrong))
    })
    .await?
}

fn give_code(host: &Host, person: &str) -> Result<Response, Refused> {
    let code = host.store().invite(person, now())?;
    Ok(pages::code(&format!("{person}~{}/{code}", host.domain)))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn sign_in(team: Option<&str>) -> SignIn {
        SignIn {
            client_id: "client-1".into(),
            secret: "s".into(),
            ask_at: "https://id.example/o/oauth2/auth".into(),
            redeem_at: "https://id.example/token".into(),
            team: team.map(str::to_owned),
            web: ureq::Agent::new_with_defaults(),
            going_on: Mutex::default(),
        }
    }

    fn said(change: &[(&str, Value)]) -> Vec<u8> {
        let mut claims = json!({
            "iss": "https://id.example", "aud": "client-1", "azp": "client-1", "exp": NOW + 60, "nonce": "n",
            "sub": "7", "email": "Ana.Diaz@example.com", "email_verified": true, "hd": "example.com"
        });
        let claims = claims.as_object_mut().unwrap();
        for (name, value) in change {
            claims.insert((*name).into(), value.clone());
        }
        let middle = URL_SAFE_NO_PAD.encode(Value::Object(claims.clone()).to_string());
        json!({ "id_token": format!("a.{middle}.c") })
            .to_string()
            .into_bytes()
    }

    #[test]
    fn only_what_google_says_of_this_sign_in_counts() {
        let (anyone, team) = (sign_in(None), sign_in(Some("example.com")));
        let ana = Who {
            subject: "7".into(),
            email: "Ana.Diaz@example.com".into(),
        };
        assert_eq!(anyone.who(&said(&[]), "n", NOW), Ok(ana.clone()));
        assert_eq!(team.who(&said(&[]), "n", NOW), Ok(ana));
        assert!(
            anyone
                .who(&said(&[("iss", json!("id.example"))]), "n", NOW)
                .is_ok()
        );
        for (name, wrong) in [
            ("iss", json!("https://evil.example")),
            ("iss", Value::Null),
            ("aud", json!("client-2")),
            ("aud", json!(["client-1", "client-2"])),
            ("azp", json!("client-2")),
            ("exp", json!(NOW - 61)),
            ("exp", Value::Null),
            ("nonce", json!("m")),
            ("nonce", Value::Null),
            ("email_verified", json!(false)),
            ("email_verified", json!("true")),
            ("sub", json!("")),
            ("email", Value::Null),
        ] {
            assert!(
                anyone
                    .who(&said(&[(name, wrong.clone())]), "n", NOW)
                    .is_err(),
                "{name} {wrong}"
            );
        }
        for wrong in [json!("other.example"), Value::Null] {
            let answer = said(&[("hd", wrong)]);
            assert!(anyone.who(&answer, "n", NOW).is_ok());
            assert!(team.who(&answer, "n", NOW).is_err());
        }
        assert!(anyone.who(b"{}", "n", NOW).is_err());
    }

    #[test]
    fn a_name_comes_from_an_email() {
        for (email, name) in [
            ("ana@example.com", "ana"),
            ("Ana.Diaz+x@example.com", "ana-diaz"),
            ("<b>@example.com", "b"),
            ("...@example.com", "me"),
        ] {
            assert_eq!(suggest(email), name);
        }
    }
}
