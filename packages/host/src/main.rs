//! A Splint host: a mailbox and an address book that can't read what it holds. See `docs/host.md`.

mod limits;
mod pages;
mod server;
mod sign_in;
mod store;

#[cfg(test)]
mod attacks;

use std::env;
use std::error::Error;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use splint_message::{is_domain, is_name};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};

use crate::server::{Host, now, routes};
use crate::sign_in::SignIn;
use crate::store::Store;

const LISTEN: &str = "127.0.0.1:7700";
const SWEEP_EVERY: Duration = Duration::from_secs(60 * 60);
const USAGE: &str = "\
splint-host                    run the host
splint-host invite <person>    print a join code for a person, such as ana
splint-host list               print every agent's address
splint-host remove <address>   forget an agent and its mail
splint-host remove <person>    forget a person and every agent of theirs

SPLINT_DOMAIN  the domain in its agents' addresses, such as splint.example
SPLINT_DATA    the folder it keeps its database in
SPLINT_LISTEN  where it listens, 127.0.0.1:7700 if unset
SPLINT_GOOGLE_CLIENT  the file Google gives for a web client, so people can sign in to join
SPLINT_TEAM    a Google Workspace domain. Only its people can sign in, and all are known to each other
";

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut out = io::stdout();
    match args.as_slice() {
        [] => run(),
        ["invite", person] if is_name(person) => {
            let store = store()?;
            if store.signs_in(person)? {
                return Err(format!(
                    "someone who signed in here has the name {person}, and gets their own codes at \
                     https://{}/join. Invite this person under another name",
                    domain()?
                )
                .into());
            }
            for agent in store.agents_of(person)? {
                writeln!(
                    out,
                    "{agent} is here already, and whoever has this code can stop it"
                )?;
            }
            // Whole, so it's all anyone has to paste to their agent.
            writeln!(
                out,
                "{person}~{}/{}",
                domain()?,
                store.invite(person, now())?
            )?;
            Ok(())
        }
        ["list"] => {
            for agent in store()?.agents()? {
                writeln!(out, "{agent}")?;
            }
            Ok(())
        }
        ["remove", who] => {
            let store = store()?;
            let there = if is_name(who) {
                store.forget_person(who)?
            } else {
                store.forget(who)?
            };
            writeln!(
                out,
                "{}",
                if there {
                    "removed"
                } else {
                    "nobody here has that name"
                }
            )?;
            Ok(())
        }
        _ => {
            write!(out, "{USAGE}")?;
            Err("that isn't something splint-host does".into())
        }
    }
}

fn store() -> Result<Store, Box<dyn Error>> {
    let folder = PathBuf::from(
        env::var("SPLINT_DATA").map_err(|_| "set SPLINT_DATA to the host's data folder")?,
    );
    std::fs::create_dir_all(&folder)?;
    Ok(Store::open(&folder.join("splint.db"))?)
}

fn setting(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.is_empty())
}

fn domain() -> Result<String, Box<dyn Error>> {
    let domain = env::var("SPLINT_DOMAIN").map_err(|_| "set SPLINT_DOMAIN to the host's domain")?;
    if !is_domain(&domain) {
        return Err("SPLINT_DOMAIN has to be a domain, such as splint.example".into());
    }
    Ok(domain)
}

#[tokio::main]
async fn run() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt().with_ansi(false).init();
    let domain = domain()?;
    let listen = env::var("SPLINT_LISTEN").unwrap_or_else(|_| LISTEN.to_owned());
    let team = setting("SPLINT_TEAM");
    let is_team = team.is_some();
    let sign_in = match setting("SPLINT_GOOGLE_CLIENT") {
        Some(file) => Some(SignIn::open(&PathBuf::from(file), team)?),
        None => None,
    };
    let host = Host::new(domain, is_team, sign_in, store()?);
    let listener = TcpListener::bind(&listen).await?;
    tracing::info!(address = %listener.local_addr()?, "listening");
    let sweeping = host.clone();
    tokio::spawn(async move {
        let mut hourly = tokio::time::interval(SWEEP_EVERY);
        loop {
            hourly.tick().await;
            let host = sweeping.clone();
            if let Ok(Err(error)) =
                tokio::task::spawn_blocking(move || host.store().sweep(now())).await
            {
                tracing::error!(%error, "couldn't clear out old mail");
            }
        }
    });
    let service = routes(host).into_make_service_with_connect_info::<SocketAddr>();
    // Every call can be made again, so stopping in the middle of one loses nothing.
    let mut stop = signal(SignalKind::terminate())?;
    tokio::select! {
        served = axum::serve(listener, service) => served?,
        _ = stop.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    Ok(())
}
