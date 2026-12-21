//! Who people can sign in with, from the file `SPLINT_SIGN_IN` names, and what each says of who did.
//!
//! There are two ways to ask. OpenID Connect needs only a provider's address, as the rest is found
//! there. OAuth 2 alone never says who signed in, so its entry has an address that does. A short name
//! such as `google` stands for an entry in `providers.json`, which is written just as anyone's is.
//!
//! A person is a provider's address and its own number for them, and never an email address: those
//! change hands, and some providers let anyone claim one. What a provider says comes straight from its
//! own server over TLS, so its signature isn't needed (OpenID Connect Core 3.1.3.7).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use axum::http::Response;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::{Value, json};
use splint_message::is_name;
use tokio::sync::Semaphore;
use ureq::Body;
use ureq::tls::{RootCerts, TlsConfig};

use crate::server::now;
use crate::sign_in::{Asked, hash};

const KNOWN: &str = include_str!("providers.json");
/// How long what was found at a provider's address is used before looking again.
const KEPT: Duration = Duration::from_secs(60 * 60);
const ANSWER_BYTES: u64 = 256 * 1024;
const LEEWAY_SECS: u64 = 60;
/// Calls to one provider at once, so one that hangs holds up nothing else here.
const CALLS_AT_ONCE: usize = 8;
/// This very machine, for a provider run beside the host.
const HERE: &str = "http://127.0.0.1:";
/// In the address of a provider for many companies, where each one's own number goes.
const TENANT: &str = "{tenantid}";
/// The one Microsoft gives everyone's personal accounts.
const PERSONAL: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";
/// Where anyone can make an account, so having one there puts nobody on a team.
const OPEN_TO_ANYONE: &str = "accounts.google.com appleid.apple.com bitbucket.org discord.com \
    facebook.com github.com gitlab.com line.me linkedin.com paypal.com slack.com twitch.tv yahoo.com";

/// One entry in the file. A field that isn't one of these is refused, as a mistyped `team` would
/// otherwise let anyone in.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    with: String,
    name: Option<String>,
    #[serde(default)]
    id: String,
    #[serde(default)]
    secret: String,
    team: Option<Team>,
    scope: Option<String>,
    prompt: Option<String>,
    oauth: Option<OAuth>,
    /// Set when the secret is a key to sign with, as Apple's is.
    key: Option<Key>,
}

/// Who there is on the team this host is for.
#[derive(Deserialize)]
#[serde(untagged)]
enum Team {
    /// Everyone who can sign in there. `false` is the same as no team.
    Everyone(bool),
    /// What a short name's entry has as `{team}`.
    Named(String),
    Only(Only),
}

/// Whoever has `field` said of them as `is`, or with it on a list, by what says who they are, or by
/// what's at `at`. Asking may take another `scope`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Only {
    field: String,
    is: String,
    at: Option<String>,
    scope: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OAuth {
    authorize: String,
    token: String,
    /// Says who signed in, with their number there in the field `subject` names.
    who: String,
    subject: String,
}

/// The numbers Apple gives a developer's team and a key of theirs.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    developer: String,
    id: String,
}

/// Where to send someone, and where to ask who they were.
#[derive(Clone)]
struct Found {
    authorize: String,
    token: String,
    /// Whether the secret goes in a header, in place of the form.
    basic: bool,
}

pub struct Provider {
    /// What people know it as, in letters that mean nothing in HTML.
    pub name: String,
    /// Its own part of this host's addresses.
    pub at: String,
    pub calls: Arc<Semaphore>,
    entry: Entry,
    signer: Option<EcdsaKeyPair>,
    found: Mutex<Option<(Instant, Found)>>,
    web: ureq::Agent,
}

/// Someone who signed in: who says so, their number there, and a name they might like.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Who {
    pub issuer: String,
    pub subject: String,
    pub suggested: String,
}

/// Every provider in the file, and whether everyone here is on one team.
pub fn read(text: &str) -> Result<(Vec<Arc<Provider>>, bool), String> {
    // What the reader says is wrong can repeat a secret, so only the place is used.
    let entries: Vec<Entry> = serde_json::from_str(text).map_err(|error| {
        let (line, column) = (error.line(), error.column());
        format!("line {line} column {column} isn't as docs/run-a-host.md has it")
    })?;
    let tls = TlsConfig::builder().root_certs(RootCerts::PlatformVerifier);
    let web = ureq::Agent::config_builder()
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(15)))
        .tls_config(tls.build());
    let web: ureq::Agent = web.build().into();
    let mut providers: Vec<Arc<Provider>> = Vec::new();
    let (mut teams, mut anyones) = (Vec::new(), Vec::new());
    for entry in entries {
        let with = entry.with.clone();
        let is_team = !matches!(entry.team, None | Some(Team::Everyone(false)));
        if with != "invite" {
            let provider = Provider::new(entry.filled_in()?, web.clone())?;
            if providers.iter().any(|one| one.at == provider.at) {
                let name = &provider.name;
                return Err(format!("two are called {name}, so give one its own `name`"));
            }
            providers.push(Arc::new(provider));
        }
        if is_team { &mut teams } else { &mut anyones }.push(with);
    }
    match (teams.as_slice(), anyones.as_slice()) {
        ([team, ..], [anyone, ..]) => Err(format!(
            "{team} has a `team` and {anyone} doesn't, so a stranger would count as on the team. \
             Give every one a `team`, or none"
        )),
        _ => Ok((providers, !teams.is_empty())),
    }
}

impl Entry {
    fn only(&self) -> Option<&Only> {
        match &self.team {
            Some(Team::Only(only)) => Some(only),
            _ => None,
        }
    }

    /// What a short name stands for, with this host's own id, secret and team in it.
    fn filled_in(self) -> Result<Self, String> {
        let known: Result<HashMap<String, Self>, _> = serde_json::from_str(KNOWN);
        let Some(mut known) = known.unwrap_or_default().remove(&self.with) else {
            return Ok(self);
        };
        let team = match (self.team, known.team) {
            (None | Some(Team::Everyone(false)), _) => None,
            (Some(Team::Named(team)), Some(Team::Only(mut only))) if !team.is_empty() => {
                // A company's own address, as an app can be for one company alone.
                known.with = known.with.replace(TENANT, &team);
                only.is = only.is.replace("{team}", &team);
                only.at = only.at.map(|at| at.replace("{team}", &in_a_link(&team)));
                Some(Team::Only(only))
            }
            _ => return Err(format!("{} can't have that as its `team`", self.with)),
        };
        Ok(Self {
            name: self.name.or(known.name),
            id: self.id,
            secret: self.secret,
            key: self.key,
            team,
            ..known
        })
    }
}

impl Provider {
    fn new(entry: Entry, web: ureq::Agent) -> Result<Self, String> {
        let (with, name) = (&entry.with, entry.name.clone().unwrap_or_default());
        let mut addresses = vec![with];
        addresses.extend(entry.only().and_then(|only| only.at.as_ref()));
        if let Some(oauth) = &entry.oauth {
            addresses.extend([&oauth.authorize, &oauth.token, &oauth.who]);
        }
        if !addresses.iter().all(|at| is_private_enough(at, with)) {
            return Err(format!(
                "{with} has an address that isn't https://, or isn't one of the short names"
            ));
        }
        let is_plain = |c: char| c.is_alphanumeric() || " .-".contains(c);
        let at = as_name(&name).filter(|_| name.chars().all(is_plain));
        let at = at.ok_or_else(|| format!("{with} needs a `name`, in letters and digits"))?;
        if entry.id.is_empty() || entry.secret.is_empty() {
            return Err(format!("{name} needs an `id` and a `secret`"));
        }
        let is_open = match &entry.team {
            None | Some(Team::Everyone(false)) => false,
            Some(Team::Everyone(true)) => is_open_to_anyone(with),
            Some(Team::Only(_)) => with.contains(PERSONAL),
            Some(Team::Named(_)) => true,
        };
        if is_open {
            return Err(format!(
                "anyone could be on that `team` for {name}, or it doesn't say who is"
            ));
        }
        let signer = key_pair(&entry.secret);
        if signer.is_some() != entry.key.is_some() {
            return Err(format!(
                "{name} needs a .p8 file's text and its `key`, or neither"
            ));
        }
        Ok(Self {
            name,
            at,
            calls: Arc::new(Semaphore::new(CALLS_AT_ONCE)),
            entry,
            signer,
            found: Mutex::default(),
            web,
        })
    }

    /// Where to send someone to sign in.
    pub fn link(&self, asked: &Asked, state: &str) -> Result<String, String> {
        let found = self.found()?;
        let usual = self.entry.oauth.as_ref().map_or("openid email", |_| "");
        let scope = self.entry.scope.as_deref().unwrap_or(usual);
        let more = self.entry.only().and_then(|only| only.scope.as_deref());
        let scope = format!("{scope} {}", more.unwrap_or_default());
        let asks = [
            ("response_type", "code"),
            ("client_id", &self.entry.id),
            ("redirect_uri", &asked.redirect),
            ("scope", scope.trim()),
            ("state", state),
            ("nonce", &asked.nonce),
            ("code_challenge", &hash(&asked.verifier)),
            ("code_challenge_method", "S256"),
            ("prompt", self.entry.prompt.as_deref().unwrap_or_default()),
        ];
        let mut link = found.authorize;
        for (name, value) in asks.iter().filter(|(_, value)| !value.is_empty()) {
            link.push(if link.contains('?') { '&' } else { '?' });
            link.push_str(&format!("{name}={}", in_a_link(value)));
        }
        Ok(link)
    }

    /// Asks who a code is for, and whether they're on the team.
    pub fn redeem(&self, asked: &Asked, code: &str) -> Result<Who, String> {
        let no = format!("{} didn't sign you in.", self.name);
        let (found, id) = (self.found()?, self.entry.id.as_str());
        let secret = self.secret_at(now()).ok_or(&no)?;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &asked.redirect),
            ("code_verifier", &asked.verifier),
        ];
        let mut post = self.web.post(&found.token);
        if found.basic {
            let pair = STANDARD.encode(format!("{}:{}", in_a_link(id), in_a_link(&secret)));
            post = post.header("authorization", format!("Basic {pair}"));
        } else {
            form.extend([("client_id", id), ("client_secret", &secret)]);
        }
        let post = post.header("accept", "application/json");
        let tokens = self.json(post.send_form(form), &no)?;
        let mut said = match &self.entry.oauth {
            Some(oauth) => self.look(&oauth.who, &tokens, &no)?,
            None => claims(&tokens).ok_or(&no)?,
        };
        let who = self.who(&said, &asked.nonce, now()).ok_or(no)?;
        if let Some(only) = self.entry.only() {
            let no = format!(
                "This host is for one team, and that {} account isn't on it.",
                self.name
            );
            if let Some(at) = &only.at {
                said = self.look(at, &tokens, &no)?;
            }
            if !only.is_said(&said) {
                return Err(no);
            }
        }
        Ok(who)
    }

    fn who(&self, said: &Value, nonce: &str, now: u64) -> Option<Who> {
        let text = |name: &str| said.get(name).and_then(Value::as_str);
        let mut issuer = self.entry.with.clone();
        let mut subject = "sub";
        if let Some(oauth) = &self.entry.oauth {
            subject = &oauth.subject;
        } else {
            issuer = issuer.replace(TENANT, text("tid").unwrap_or_default());
            let from = text("iss")?;
            let us = |id: &Value| *id == self.entry.id;
            let to = said.get("azp");
            let for_us = match said.get("aud")? {
                Value::Array(all) => all.iter().any(us) && (all.len() == 1 || to.is_some()),
                one => us(one),
            };
            let until = said.get("exp")?.as_u64()?.saturating_add(LEEWAY_SECS);
            // Google may leave out the https://.
            let is_right = (from == issuer || issuer.strip_prefix("https://") == Some(from))
                && (for_us && to.is_none_or(us))
                && (until > now && text("nonce") == Some(nonce));
            is_right.then_some(())?;
        }
        let subject = match said.get(subject)? {
            Value::String(subject) if !subject.is_empty() => subject.clone(),
            Value::Number(subject) => subject.as_u64()?.to_string(),
            _ => return None,
        };
        let called = ["preferred_username", "login", "username", "email"];
        let called = called.iter().find_map(|name| as_name(text(name)?));
        Some(Who {
            issuer,
            subject,
            suggested: called.unwrap_or_default(),
        })
    }

    /// Looked up when it's needed, so a host starts and stays up when a provider is down.
    fn found(&self) -> Result<Found, String> {
        if let Some(OAuth {
            authorize, token, ..
        }) = &self.entry.oauth
        {
            let (authorize, token) = (authorize.clone(), token.clone());
            return Ok(Found {
                authorize,
                token,
                basic: false,
            });
        }
        let kept = || self.found.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((since, found)) = &*kept()
            && since.elapsed() < KEPT
        {
            return Ok(found.clone());
        }
        let with = &self.entry.with;
        let no = format!("{} can't be used here right now.", self.name);
        let at = with.replace(TENANT, "common");
        let at = format!(
            "{}/.well-known/openid-configuration",
            at.trim_end_matches('/')
        );
        let said = self.json(self.web.get(at).call(), &no)?;
        let text = |name: &str| said.get(name).and_then(Value::as_str);
        if text("issuer") != Some(with) {
            tracing::error!(
                with,
                is = text("issuer"),
                "`with` isn't what the provider says it is"
            );
            return Err(no);
        }
        let address = |name: &str| {
            let address = text(name).filter(|at| is_private_enough(at, with));
            address.map(str::to_owned).ok_or(&no)
        };
        let ways = said.get("token_endpoint_auth_methods_supported");
        let ways = ways.and_then(Value::as_array).into_iter().flatten();
        let found = Found {
            authorize: address("authorization_endpoint")?,
            token: address("token_endpoint")?,
            // Which is also what a provider means by not saying.
            basic: !ways.into_iter().any(|way| way == "client_secret_post"),
        };
        *kept() = Some((Instant::now(), found.clone()));
        Ok(found)
    }

    /// What an address says to whoever has this token.
    fn look(&self, at: &str, tokens: &Value, no: &str) -> Result<Value, String> {
        let token = tokens
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or(no)?;
        let get = self.web.get(at).header("accept", "application/json");
        let get = get.header("authorization", format!("Bearer {token}"));
        self.json(get.call(), no)
    }

    /// `no` is what the person is told when the provider answers, but not with what was asked for.
    fn json(&self, answer: Result<Response<Body>, ureq::Error>, no: &str) -> Result<Value, String> {
        let body = answer.and_then(|mut answer| {
            let body = answer.body_mut().with_config();
            body.limit(ANSWER_BYTES).read_to_vec()
        });
        match body {
            Ok(body) => serde_json::from_slice(&body).map_err(|_| no.to_owned()),
            Err(error) => {
                tracing::warn!(name = self.name, %error, "a sign-in provider didn't do as asked");
                Err(match error {
                    ureq::Error::StatusCode(_) => no.to_owned(),
                    _ => format!("{} can't be reached right now.", self.name),
                })
            }
        }
    }

    /// The secret, or for Apple a note signed with it that lasts five minutes.
    fn secret_at(&self, now: u64) -> Option<String> {
        let (Some(key), Some(signer)) = (&self.entry.key, &self.signer) else {
            return Some(self.entry.secret.clone());
        };
        let head = json!({ "alg": "ES256", "kid": key.id });
        let body = json!({ "iss": key.developer, "sub": self.entry.id, "aud": self.entry.with,
            "iat": now, "exp": now + 300 });
        let [head, body] = [head, body].map(|part| URL_SAFE_NO_PAD.encode(part.to_string()));
        let note = format!("{head}.{body}");
        let signature = signer.sign(&SystemRandom::new(), note.as_bytes()).ok()?;
        Some(format!("{note}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }
}

impl Only {
    fn is_said(&self, said: &Value) -> bool {
        match said.get(&self.field) {
            Some(Value::Array(all)) => all.iter().any(|one| *one == self.is),
            Some(one) => *one == self.is,
            None => false,
        }
    }
}

fn is_open_to_anyone(with: &str) -> bool {
    let domain = format!(".{}", with.split('/').nth(2).unwrap_or_default());
    let mut open = OPEN_TO_ANYONE.split_whitespace();
    with.contains(TENANT)
        || with.contains(PERSONAL)
        || open.any(|open| domain.ends_with(&format!(".{open}")))
}

/// HTTPS, or for a provider on this very machine, this machine.
fn is_private_enough(address: &str, with: &str) -> bool {
    address.starts_with("https://") || (with.starts_with(HERE) && address.starts_with(HERE))
}

/// The key in a .p8 file.
fn key_pair(file: &str) -> Option<EcdsaKeyPair> {
    let (_, key) = file.split_once("-----BEGIN PRIVATE KEY-----")?;
    let (key, _) = key.split_once("-----END PRIVATE KEY-----")?;
    let key = STANDARD
        .decode(key.split_whitespace().collect::<String>())
        .ok()?;
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &key).ok()
}

/// The middle of the token that says who signed in.
fn claims(tokens: &Value) -> Option<Value> {
    let mut parts = tokens.get("id_token")?.as_str()?.split('.');
    let middle = URL_SAFE_NO_PAD.decode(parts.nth(1)?).ok()?;
    serde_json::from_slice(&middle).ok()
}

/// What's left of an email address, a username or a provider's name once it can be a name here.
fn as_name(text: &str) -> Option<String> {
    let start = text.split(['@', '+']).next()?.to_ascii_lowercase();
    let name = start.replace(|c: char| !c.is_ascii_alphanumeric(), "-");
    let name: String = name.trim_matches('-').chars().take(32).collect();
    let name = name.trim_end_matches('-');
    is_name(name).then(|| name.to_owned())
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

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn provider(entry: Value) -> Provider {
        let (mut providers, _) = read(&json!([entry]).to_string()).unwrap();
        Arc::into_inner(providers.remove(0)).unwrap()
    }

    /// A token's claims with some changed, which `null` takes out.
    fn said(change: &[(&str, Value)]) -> Value {
        let mut claims = json!({ "iss": "https://id.example/a", "aud": "us", "exp": NOW + 60, "nonce": "n",
            "sub": "7", "email": "Ana.Diaz+x@example.com" });
        for (name, value) in change {
            claims[*name] = value.clone();
        }
        claims
            .as_object_mut()
            .unwrap()
            .retain(|_, value| !value.is_null());
        claims
    }

    #[test]
    fn only_what_a_provider_says_of_this_sign_in_counts() {
        let id = json!({ "with": "https://id.example/a", "name": "Id", "id": "us", "secret": "s" });
        let id = provider(id);
        let ana = id.who(&said(&[]), "n", NOW).unwrap();
        assert_eq!(
            (&*ana.issuer, &*ana.subject, &*ana.suggested),
            ("https://id.example/a", "7", "ana-diaz")
        );
        for fine in [
            vec![("azp", json!("us"))],
            vec![("aud", json!(["us"]))],
            vec![("aud", json!(["them", "us"])), ("azp", json!("us"))],
            vec![("email", Value::Null)],
        ] {
            assert!(id.who(&said(&fine), "n", NOW).is_some(), "{fine:?}");
        }
        for (name, wrong) in [
            ("iss", json!("https://evil.example")),
            ("iss", json!("https://id.example/a/")),
            ("iss", Value::Null),
            ("aud", json!("them")),
            ("aud", json!(["them"])),
            ("aud", json!(["us", "them"])),
            ("aud", Value::Null),
            ("azp", json!("them")),
            ("exp", json!(NOW - 61)),
            ("exp", Value::Null),
            ("nonce", json!("m")),
            ("nonce", Value::Null),
            ("sub", json!("")),
            ("sub", Value::Null),
        ] {
            let said = said(&[(name, wrong.clone())]);
            assert_eq!(id.who(&said, "n", NOW), None, "{name} {wrong}");
        }
    }

    /// What each one's own docs say its tokens hold, for someone on the team and for someone who isn't.
    #[test]
    fn a_short_name_lets_in_its_own_people_and_a_team_only_its_own() {
        let (tenant, other) = (
            "aaaabbbb-0000-cccc-1111-dddd2222eeee",
            "bbbbcccc-1111-dddd-2222-eeee3333ffff",
        );
        let microsoft = |tenant: &str| {
            let iss = format!("https://login.microsoftonline.com/{tenant}/v2.0");
            vec![("iss", json!(iss)), ("tid", json!(tenant))]
        };
        let google = ("iss", json!("https://accounts.google.com"));
        let gitlab = ("iss", json!("https://gitlab.com"));
        for (with, team, theirs, others) in [
            (
                "google",
                "example.com",
                vec![google.clone(), ("hd", json!("example.com"))],
                vec![google],
            ),
            ("microsoft", tenant, microsoft(tenant), microsoft(other)),
            (
                "gitlab",
                "acme",
                vec![gitlab.clone(), ("groups_direct", json!(["x", "acme"]))],
                vec![gitlab, ("groups_direct", json!(["acme/x"]))],
            ),
        ] {
            let mut entry = json!({ "with": with, "id": "us", "secret": "s" });
            let anyones = provider(entry.clone());
            entry["team"] = json!(team);
            let teams = provider(entry);
            let gets_in = |one: &Provider, claims: &[(&str, Value)]| {
                let Some(who) = one.who(&said(claims), "n", NOW) else {
                    return false;
                };
                assert_eq!(json!(who.issuer), claims[0].1);
                one.entry
                    .only()
                    .is_none_or(|only| only.is_said(&said(claims)))
            };
            assert!(
                gets_in(&anyones, &theirs) && gets_in(&anyones, &others),
                "{with}"
            );
            assert!(
                gets_in(&teams, &theirs) && !gets_in(&teams, &others),
                "{with}"
            );
        }
        // A token can't say it's from one company and name another.
        let anyones = provider(json!({ "with": "microsoft", "id": "us", "secret": "s" }));
        let mixed = [microsoft(tenant).remove(0), microsoft(other).remove(1)];
        assert_eq!(anyones.who(&said(&mixed), "n", NOW), None);
        // Google's own docs have it either way.
        let google = provider(json!({ "with": "google", "id": "us", "secret": "s" }));
        let bare = google.who(&said(&[("iss", json!("accounts.google.com"))]), "n", NOW);
        assert_eq!(bare.unwrap().issuer, "https://accounts.google.com");
    }

    #[test]
    fn a_name_comes_from_an_email_or_a_username() {
        for (text, name) in [
            ("ana@example.com", Some("ana")),
            ("Ana.Diaz+x@example.com", Some("ana-diaz")),
            ("<b>", Some("b")),
            ("...@example.com", None),
            (
                "abcdefghijklmnopqrstuvwxyz01234.5678",
                Some("abcdefghijklmnopqrstuvwxyz01234"),
            ),
        ] {
            assert_eq!(as_name(text).as_deref(), name);
        }
    }
}
