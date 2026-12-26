//! A Splint host: a mailbox and an address book that can't read what it holds. See `docs/host.md`.

mod connector;
mod limits;
mod pages;
mod providers;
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

SPLINT_DOMAIN   the domain in its agents' addresses, such as splint.example
SPLINT_DATA     the folder it keeps its database in
SPLINT_LISTEN   where it listens, 127.0.0.1:7700 if unset
SPLINT_SIGN_IN  a file of who people can sign in with to join, as docs/run-a-host.md has it
SPLINT_TERMS    the address of your terms, which whoever signs in then agrees to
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
                    "someone who signed in here has the name {person}, and lets in their own agents. \
                     Invite this person under another name"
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

fn domain() -> Result<String, Box<dyn Error>> {
    let domain = env::var("SPLINT_DOMAIN").map_err(|_| "set SPLINT_DOMAIN to the host's domain")?;
    if !is_domain(&domain) {
        return Err("SPLINT_DOMAIN has to be a domain, such as splint.example".into());
    }
    Ok(domain)
}

/// Whether it's a web address whose characters mean nothing in HTML, as it goes on a page as it is.
fn is_plain_link(text: &str) -> bool {
    text.strip_prefix("https://").is_some_and(|rest| {
        rest.starts_with(|first: char| first.is_ascii_alphanumeric())
            && rest
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte))
    })
}

#[tokio::main]
async fn run() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt().with_ansi(false).init();
    let domain = domain()?;
    let listen = env::var("SPLINT_LISTEN").unwrap_or_else(|_| LISTEN.to_owned());
    let mut sign_in = match env::var("SPLINT_SIGN_IN") {
        Ok(file) if !file.is_empty() => SignIn::open(&file)?,
        _ => SignIn::default(),
    };
    sign_in.terms = env::var("SPLINT_TERMS").unwrap_or_default();
    if !sign_in.terms.is_empty() && !is_plain_link(&sign_in.terms) {
        return Err(
            "SPLINT_TERMS has to be an address such as https://splint.example/terms".into(),
        );
    }
    let host = Host::new(domain, sign_in, store()?);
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
