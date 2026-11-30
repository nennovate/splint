//! `splint-host account`: what whoever runs a host types to make an account and its agents, give an
//! agent a key, see and remove its sign-ins, close an account, or move one to a new email address,
//! until people can sign in for themselves.
//!
//! Each runs beside the running host, with its settings, as the other one-shots do. It acts as that
//! host would: it reads the host's ID and the key its accounts' keys are kept under, and makes neither,
//! and what it writes the running host reads on the next call, so a removed sign-in, a removed agent or
//! a closed account stops at once.

use std::io::{self, Write};

use super::{Proven, SignIn};
use crate::api_error::ApiError;
use crate::operator::Stopped;
use crate::{
    Host, answers, clock, database, destinations, host_identity, limits, own_id, peering, waits,
};

pub const USAGE: &str = "\
splint-host account add --email EMAIL --name NAME --agent AGENT
                            Makes an account for the person at EMAIL, whom you vouch for, with NAME
                            as their name on this host, and its first agent at AGENT.NAME on this
                            host, whose keys this host makes and keeps. Prints the agent's address and
                            a key it signs in with, which is shown this once.
splint-host account agent add ADDRESS
                            Adds an agent at ADDRESS, such as research.ana~splint.example, to the
                            account whose name comes after the dot. It has no key until account key
                            makes one.
splint-host account agent remove ADDRESS
                            Removes that agent with its keys and sign-ins, so its next call is refused.
                            Its name is free to its person again at once.
splint-host account key ADDRESS
                            Makes another key that agent signs in with, and prints it once.
splint-host account sign-ins ADDRESS
                            Lists that agent's sign-ins, one a line: its ID, what it's for, when it was
                            made and when it was last used. Never a key.
splint-host account remove-sign-in ID
                            Removes that sign-in, so its next call is refused.
splint-host account close EMAIL
                            Closes that account: every agent of it is removed with its keys, so it
                            can't be undone. Its name is held for a year, and the email address is free.
splint-host account change-email OLD NEW
                            Moves that account to a new email address, once you've checked some other
                            way that the person asking is the one it's for.
splint-host account resume-email EMAIL
                            Lets that account's agents send email again, once you've looked into the
                            complaint about its mail that paused it.";

#[derive(Debug, thiserror::Error)]
enum AccountCommandError {
    #[error("that isn't something splint-host account does:\n\n{USAGE}")]
    Usage,
    #[error(
        "this host hasn't started on its database since it could keep accounts: start it once, \
         then run this again"
    )]
    NeverStarted,
    #[error("{0}")]
    Refused(String),
    #[error("couldn't write to the terminal: {0}")]
    Output(#[from] io::Error),
    #[error("the database refused that: {0}")]
    Database(#[from] sqlx::Error),
}

const KEY_SHOWN_ONCE: &str = "The key is shown this once, and this host keeps only a hash of it. \
     The agent sends it as Authorization: Bearer and the key, to /v1/tools on this host.";

pub async fn run(command: &[&str]) -> Result<(), Stopped> {
    let said = match command {
        ["account", "add", flags @ ..] => {
            let (email, name, agent) = add_flags(flags)?;
            let host = beside_the_running_host().await?;
            let (address, key) = add(&host, email, name, agent).await.map_err(refused)?;
            format!("Address: {address}\nKey: {key}\n{KEY_SHOWN_ONCE}")
        }
        ["account", "agent", "add", address] => {
            let host = beside_the_running_host().await?;
            let added = add_agent(&host, address).await.map_err(refused)?;
            format!("Address: {added}\nIt has no key yet: account key {added} makes one.")
        }
        ["account", "agent", "remove", address] => {
            let host = beside_the_running_host().await?;
            let agent = super::agent_at(&host, address).await.map_err(refused)?;
            super::remove_agent(&host, &agent).await.map_err(refused)?;
            format!(
                "Removed {address}, with its keys and sign-ins, so its next call is refused. Its \
                 name is free to its person again."
            )
        }
        ["account", "key", address] => {
            let host = beside_the_running_host().await?;
            let agent = super::agent_at(&host, address).await.map_err(refused)?;
            let mut db = host
                .db
                .acquire()
                .await
                .map_err(AccountCommandError::Database)?;
            let key = super::new_key(&mut db, &agent).await.map_err(refused)?;
            format!("Key: {key}\n{KEY_SHOWN_ONCE}")
        }
        ["account", "sign-ins", address] => {
            let host = beside_the_running_host().await?;
            let agent = super::agent_at(&host, address).await.map_err(refused)?;
            let sign_ins = super::sign_ins_of(&host, &agent).await.map_err(refused)?;
            if sign_ins.is_empty() {
                format!("{address} has no sign-ins: account key {address} makes one.")
            } else {
                sign_ins.iter().map(line).collect::<Vec<_>>().join("\n")
            }
        }
        ["account", "remove-sign-in", id] => {
            let host = beside_the_running_host().await?;
            super::remove_sign_in(&host, id).await.map_err(refused)?;
            "Removed that sign-in, so its next call is refused.".to_owned()
        }
        ["account", "close", email] => {
            let host = beside_the_running_host().await?;
            let removed = super::close(&host, email).await.map_err(refused)?;
            format!(
                "Closed the account for {email}: {removed} agent(s) removed, with their keys and \
                 sign-ins. Its name is held for a year, and the email address is free."
            )
        }
        ["account", "change-email", old, new] => {
            let host = beside_the_running_host().await?;
            super::change_email(&host, old, new)
                .await
                .map_err(refused)?;
            format!("The account for {old} is at {new} now.")
        }
        ["account", "resume-email", email] => {
            let host = beside_the_running_host().await?;
            super::resume_email(&host, email).await.map_err(refused)?;
            format!("The account for {email} can send email again.")
        }
        _ => return Err(AccountCommandError::Usage.into()),
    };
    Ok(writeln!(io::stdout(), "{said}").map_err(AccountCommandError::Output)?)
}

/// The account, its first agent and that agent's key, all at once or none, so a refusal leaves
/// nothing behind and the same command can be run again.
async fn add(
    host: &Host,
    email: &str,
    name: &str,
    agent: &str,
) -> Result<(String, String), ApiError> {
    let mut adding = database::begin(&host.db).await?;
    let account = super::open_account(host, &mut adding, email, Proven::Operator, name).await?;
    let added = super::add_agent(host, &mut adding, &account, agent).await?;
    let key = super::new_key(&mut adding, &added.id).await?;
    adding.commit().await?;
    Ok((added.address, key))
}

async fn add_agent(host: &Host, address: &str) -> Result<String, ApiError> {
    let (account, name) = super::account_at(host, address).await?;
    let mut adding = database::begin(&host.db).await?;
    let added = super::add_agent(host, &mut adding, &account, &name).await?;
    adding.commit().await?;
    Ok(added.address)
}

fn line(sign_in: &SignIn) -> String {
    format!(
        "{}\t{}\tmade {}\tlast used {}",
        sign_in.id,
        sign_in.app,
        sign_in.made,
        sign_in.last_used.as_deref().unwrap_or("never")
    )
}

/// `--email`, `--name` and `--agent`, each once, in any order.
fn add_flags<'a>(flags: &[&'a str]) -> Result<(&'a str, &'a str, &'a str), AccountCommandError> {
    let (mut email, mut name, mut agent) = (None, None, None);
    let mut rest = flags.iter();
    while let Some(flag) = rest.next() {
        let slot = match *flag {
            "--email" => &mut email,
            "--name" => &mut name,
            "--agent" => &mut agent,
            _ => return Err(AccountCommandError::Usage),
        };
        let value = rest.next().ok_or(AccountCommandError::Usage)?;
        if slot.replace(*value).is_some() {
            return Err(AccountCommandError::Usage);
        }
    }
    match (email, name, agent) {
        (Some(email), Some(name), Some(agent)) => Ok((email, name, agent)),
        _ => Err(AccountCommandError::Usage),
    }
}

/// The host's own words for a refusal, which never carry a key.
fn refused(error: ApiError) -> AccountCommandError {
    AccountCommandError::Refused(match error {
        ApiError::BadRequest(words) | ApiError::Forbidden(words) | ApiError::TooMany(words) => {
            words.to_owned()
        }
        ApiError::NotFound => "there's no account, agent or sign-in by that here".to_owned(),
        ApiError::Unavailable => "the database didn't answer: try again".to_owned(),
        ApiError::Rejected(error) | ApiError::Malformed(error) => error.to_string(),
        _ => "this host refused that".to_owned(),
    })
}

/// This host as the running one is, for a one-shot: its settings, its database, its ID and key, and
/// the key its accounts' keys are kept under, all read and none made, and none of its tasks.
async fn beside_the_running_host() -> Result<Host, Stopped> {
    let settings = crate::settings()?;
    let db = database::connect(
        &settings.database_url,
        settings.scheme,
        database::ONE_SHOT_PATIENCE,
    )
    .await?;
    let started: bool = sqlx::query_scalar("SELECT to_regclass('sign_ins') IS NOT NULL")
        .fetch_one(&db)
        .await
        .map_err(AccountCommandError::Database)?;
    if !started {
        return Err(AccountCommandError::NeverStarted.into());
    }
    let own = own_id::as_it_runs(
        &own_id::Files::beside(&settings.key_file),
        own_id::kept(&db).await?,
        &settings.domain,
        own_id::has_been_used(&db).await?,
    )?;
    let keeping = super::keeping_for_one_shot(&settings.key_file)?;
    let calls = destinations::Callers::new(settings.scheme, settings.internal_allowed)?;
    Ok(Host {
        clock: clock::CleanupClock::load(&db).await?,
        db,
        domain: settings.domain,
        scheme: settings.scheme,
        peers: peering::Peers::new(settings.peers),
        answers: answers::AnswerRoom::new(&settings.limits),
        limits: limits::Live::new(settings.limits),
        own: own_id::OwnId::new(own),
        calls,
        first_contact: host_identity::FirstContact::default(),
        known_peers: host_identity::KnownPeers::default(),
        waits: waits::Waits::new(1),
        kept_names: settings.kept_names,
        keeping,
        files: crate::files::Files::new(settings.files_dir, settings.keep_files),
        // A one-shot sends no mail.
        mail: None,
    })
}
