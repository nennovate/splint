//! The calls a host answers, as `docs/host.md` has them.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Request as HttpRequest, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use splint_message::{
    Address, Ask, Card, Error, Listing, MAX_AHEAD_SECS, MAX_FILE_BYTES, MAX_MESSAGE_BYTES, Message,
    Request, card_and_message, write_addresses, write_mail,
};
use tokio::sync::{Semaphore, broadcast};
use tokio::task::spawn_blocking;
use tokio::time::timeout;

use crate::connector;
use crate::limits::Strangers;
use crate::pages;
use crate::sign_in::{self, SignIn};
use crate::store::{CardRefused, Store};

/// Long enough for a large file on a slow line, and no call goes on for longer.
const CALL_LASTS: Duration = Duration::from_secs(10 * 60);
const MAIL_WAITS: Duration = Duration::from_secs(50);
const CARD_BYTES: usize = 16 * 1024;
const CODE_BYTES: usize = 256;
/// Files held in memory at once, each up to 25 MiB.
const FILES_AT_ONCE: usize = 8;

pub struct Host {
    pub domain: String,
    store: Store,
    pub sign_in: SignIn,
    strangers: Strangers,
    files: Semaphore,
    /// The address of each agent as it gets mail, for whoever is waiting on it.
    arrived: broadcast::Sender<String>,
}

/// Everything but a plain answer: a status, and one sentence for whoever called.
pub enum Refused {
    Because(StatusCode, String),
    /// Said in the log, and not to the caller.
    Broken(String),
}

impl Refused {
    fn because(status: StatusCode, why: impl ToString) -> Self {
        Self::Because(status, why.to_string())
    }
}

impl From<Error> for Refused {
    fn from(error: Error) -> Self {
        let status = match error {
            Error::Forged | Error::OtherKey | Error::ClocksApart => StatusCode::UNAUTHORIZED,
            _ => StatusCode::BAD_REQUEST,
        };
        Self::because(status, error)
    }
}

impl From<rusqlite::Error> for Refused {
    fn from(error: rusqlite::Error) -> Self {
        Self::Broken(error.to_string())
    }
}

impl From<tokio::task::JoinError> for Refused {
    fn from(error: tokio::task::JoinError) -> Self {
        Self::Broken(error.to_string())
    }
}

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        match self {
            Self::Because(status, why) => (status, why).into_response(),
            Self::Broken(why) => {
                tracing::error!(why, "a call failed");
                let sorry = "something went wrong at this host, so try again later";
                (StatusCode::INTERNAL_SERVER_ERROR, sorry).into_response()
            }
        }
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

impl Host {
    pub fn new(domain: String, sign_in: SignIn, store: Store) -> Arc<Self> {
        Arc::new(Self {
            domain,
            store,
            sign_in,
            strangers: Strangers::default(),
            files: Semaphore::new(FILES_AT_ONCE),
            arrived: broadcast::channel(1024).0,
        })
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    fn is_here(&self, address: &Address) -> Result<(), Refused> {
        if address.domain() == self.domain {
            Ok(())
        } else {
            Err(Refused::because(
                StatusCode::NOT_FOUND,
                "this host is for another domain",
            ))
        }
    }
}

pub fn routes(host: Arc<Host>) -> Router {
    Router::new()
        .route("/", get(front))
        .route("/{name}", get(shared))
        .route("/join", get(sign_in::join).post(sign_in::let_in))
        .route("/join/{with}", get(sign_in::start))
        .route("/join/{with}/done", get(sign_in::done))
        .route(
            "/mcp",
            post(connector::answer).layer(DefaultBodyLimit::max(CARD_BYTES)),
        )
        .route("/v1/cards/{address}", get(card))
        .route(
            "/v1/codes",
            post(who_let_in).layer(DefaultBodyLimit::max(CODE_BYTES)),
        )
        .route(
            "/v1/cards",
            post(publish).layer(DefaultBodyLimit::max(CARD_BYTES)),
        )
        .route(
            "/v1/messages",
            post(deliver).layer(DefaultBodyLimit::max(MAX_MESSAGE_BYTES + CARD_BYTES)),
        )
        .route("/v1/files/{hash}", put(keep_file))
        .route(
            "/v1/requests",
            post(answer).layer(DefaultBodyLimit::max(CARD_BYTES)),
        )
        .layer(middleware::from_fn(in_time))
        .with_state(host)
}

async fn in_time(request: HttpRequest, next: Next) -> Response {
    match timeout(CALL_LASTS, next.run(request)).await {
        Ok(response) => response,
        Err(_) => (StatusCode::REQUEST_TIMEOUT, "that took too long").into_response(),
    }
}

fn bytes(bytes: Vec<u8>) -> Response {
    let headers = [
        (header::CONTENT_TYPE, "application/octet-stream"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::CACHE_CONTROL, "no-store"),
    ];
    (headers, bytes).into_response()
}

async fn front(State(host): State<Arc<Host>>) -> Response {
    pages::front(&host.domain)
}

/// The page behind a link to an agent, whether or not there's one.
async fn shared(State(host): State<Arc<Host>>, Path(name): Path<String>) -> Response {
    match Address::parse(&format!("{name}~{}", host.domain)) {
        Ok(_) => pages::shared(&name, &host.domain),
        Err(_) => (StatusCode::NOT_FOUND, "there's nothing here").into_response(),
    }
}

async fn card(
    State(host): State<Arc<Host>>,
    Path(address): Path<String>,
) -> Result<Response, Refused> {
    let address = Address::parse(&address)?;
    host.is_here(&address)?;
    match spawn_blocking(move || host.store.card(&address)).await?? {
        Some(card) => Ok(bytes(card)),
        None => Err(Refused::because(
            StatusCode::NOT_FOUND,
            "no agent here has this address",
        )),
    }
}

/// An agent that gave its person a link asks who signed in there.
async fn who_let_in(State(host): State<Arc<Host>>, code: String) -> Result<Response, Refused> {
    match spawn_blocking(move || host.store.who_let_in(&code, now())).await?? {
        Some(person) => Ok(bytes(person.into())),
        None => Err(Refused::because(
            StatusCode::NOT_FOUND,
            "nobody has let this agent in yet",
        )),
    }
}

async fn publish(State(host): State<Arc<Host>>, body: Bytes) -> Result<StatusCode, Refused> {
    spawn_blocking(move || {
        let listing = Listing::read(&body)?;
        let card = Card::read(listing.card)?;
        host.is_here(card.address())?;
        if card.made() > now() + MAX_AHEAD_SECS {
            return Err(Error::ClocksApart.into());
        }
        match host.store.publish(&listing, &card, now())? {
            Ok(()) => Ok(StatusCode::NO_CONTENT),
            Err(why @ CardRefused::Code) => Err(Refused::because(StatusCode::FORBIDDEN, why)),
            Err(why @ CardRefused::TooMany) => {
                Err(Refused::because(StatusCode::UNPROCESSABLE_ENTITY, why))
            }
            Err(why) => Err(Refused::because(StatusCode::CONFLICT, why)),
        }
    })
    .await?
}

async fn deliver(
    State(host): State<Arc<Host>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Refused> {
    let from = caller(peer.ip(), &headers);
    spawn_blocking(move || {
        let (card, bytes_of_it) = card_and_message(&body)?;
        let message = Message::read(bytes_of_it)?;
        if !message
            .to()
            .any(|(address, _)| address.domain() == host.domain)
        {
            return Err(Refused::because(
                StatusCode::NOT_FOUND,
                "nobody this is for is at this host",
            ));
        }
        message.is_timely(now())?;
        message.is_signed_by(&Card::read(card)?)?;
        let stranger = |to: &Address| host.strangers.take(from, to, now());
        let delivered = host.store.deliver(
            &message,
            bytes_of_it,
            (&host.domain, host.sign_in.team),
            now(),
            stranger,
        )?;
        if delivered.needs.is_empty() {
            for (address, _) in &delivered.to {
                // An error only says that nobody is waiting.
                let _ = host.arrived.send(address.to_string());
            }
        }
        Ok(bytes(delivered.written()?))
    })
    .await?
}

async fn keep_file(
    State(host): State<Arc<Host>>,
    Path(hash): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<StatusCode, Refused> {
    let hash: [u8; 32] = URL_SAFE_NO_PAD
        .decode(hash)
        .ok()
        .and_then(|hash| hash.try_into().ok())
        .ok_or(Error::Malformed)?;
    let len: u64 = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|len| len.to_str().ok()?.parse().ok())
        .ok_or_else(|| Refused::because(StatusCode::LENGTH_REQUIRED, "say how long the file is"))?;
    // Asked before any of it is read, so nobody can send a host what no message names.
    let asked = host.clone();
    let Some(file) = spawn_blocking(move || asked.store.wants(&hash, len)).await?? else {
        return Err(Refused::because(
            StatusCode::NOT_FOUND,
            "no message here waits for this file",
        ));
    };
    let keeping = host.clone();
    let _turn = keeping
        .files
        .acquire()
        .await
        .map_err(|error| Refused::Broken(error.to_string()))?;
    let sealed = to_bytes(body, MAX_FILE_BYTES + 16)
        .await
        .map_err(|_| Refused::because(StatusCode::BAD_REQUEST, "the file didn't all arrive"))?;
    spawn_blocking(move || {
        if !file.is(&sealed) {
            return Err(Refused::because(
                StatusCode::BAD_REQUEST,
                "this isn't the file with that hash",
            ));
        }
        for agent in host.store.keep_file(&file, &sealed)? {
            let _ = host.arrived.send(agent);
        }
        Ok(StatusCode::NO_CONTENT)
    })
    .await?
}

async fn answer(State(host): State<Arc<Host>>, body: Bytes) -> Result<Response, Refused> {
    let checking = host.clone();
    let (agent, ask) = spawn_blocking(move || {
        let request = Request::read(&body)?;
        checking.is_here(request.from())?;
        let agent = request.from().clone();
        let Some(card) = checking.store.card(&agent)? else {
            return Err(Refused::because(
                StatusCode::GONE,
                "no agent here has this address",
            ));
        };
        Ok((agent, request.signed_by(&Card::read(&card)?, now())?))
    })
    .await??;
    match ask {
        Ask::Mail { wait, after, saved } => mail(host, agent, after, saved, wait).await,
        Ask::File(hash) => {
            let turning = host.clone();
            let _turn = turning
                .files
                .acquire()
                .await
                .map_err(|error| Refused::Broken(error.to_string()))?;
            match spawn_blocking(move || host.store.file(&agent, &hash)).await?? {
                Some(sealed) => Ok(bytes(sealed)),
                None => Err(Refused::because(
                    StatusCode::NOT_FOUND,
                    "that file isn't on any of your mail",
                )),
            }
        }
        Ask::Sender { who, take } => {
            spawn_blocking(move || host.store.set_sender(&agent, who, take)).await??;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        Ask::Leave => {
            spawn_blocking(move || host.store.forget(agent.as_str())).await??;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        Ask::Agents => {
            let agents =
                spawn_blocking(move || host.store.close_to(&agent, host.sign_in.team)).await??;
            Ok(bytes(write_addresses(&agents)?))
        }
    }
}

async fn mail(
    host: Arc<Host>,
    agent: Address,
    after: u64,
    saved: Vec<u64>,
    wait: bool,
) -> Result<Response, Refused> {
    // Listening starts before looking, so mail that lands in between is still noticed.
    let mut arrived = host.arrived.subscribe();
    let look = |saved: Vec<u64>| {
        let (host, agent) = (host.clone(), agent.clone());
        spawn_blocking(move || host.store.mail(&agent, after, &saved))
    };
    let mut waiting = look(saved).await??;
    if waiting.is_empty() && wait {
        let mine = async {
            // An error means it missed some, which might be its own, so it looks then too.
            while matches!(&arrived.recv().await, Ok(who) if who != agent.as_str()) {}
        };
        let _ = timeout(MAIL_WAITS, mine).await;
        waiting = look(Vec::new()).await??;
    }
    Ok(bytes(write_mail(&waiting)?))
}

/// Who called. A web server on the same machine or private network says who called it, in the last
/// address of `X-Forwarded-For`. From anywhere else that header is the caller's own word, and is
/// ignored.
fn caller(peer: IpAddr, headers: &HeaderMap) -> IpAddr {
    let peer = peer.to_canonical();
    let nearby = match peer {
        IpAddr::V4(peer) => peer.is_loopback() || peer.is_private(),
        IpAddr::V6(peer) => peer.is_loopback() || peer.is_unique_local(),
    };
    headers
        .get_all("x-forwarded-for")
        .iter()
        .next_back()
        .filter(|_| nearby)
        .and_then(|said| said.to_str().ok()?.rsplit(',').next()?.trim().parse().ok())
        .unwrap_or(peer)
}
