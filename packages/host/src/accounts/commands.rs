//! `splint-host account`: what whoever runs a host types to make an account and its first agent, give
//! its agent a new token, take one away, or close an account, until people can sign in for themselves.
//!
//! Each runs beside the running host, with its settings, as the other one-shots do. It acts as that
//! host would: it reads the host's ID and the key its accounts' keys are kept under, and makes neither,
//! and what it writes the running host reads on the next call, so a removed token or a closed account
//! stops at once.

use std::io::{self, Write};

use crate::api_error::ApiError;
use crate::operator::Stopped;
use crate::{
    Host, answers, clock, closing, database, destinations, host_identity, limits, own_id, peering,
    waits,
};

pub const USAGE: &str = "\
splint-host account add --email EMAIL --name NAME --agent AGENT
                            Makes an account for a person, with their email address, and its first
                            agent at AGENT.NAME on this host, whose keys this host makes and keeps.
                            Prints the agent's address and a token its agent app signs in with, which
                            is shown this once.
splint-host account new-token ADDRESS
                            Gives that agent a new token in place of its old one, and prints it once.
splint-host account remove-token ADDRESS
                            Takes that agent's token away, so its next call is refused.
splint-host account close EMAIL
                            Closes that account: its tokens stop, its agents are revoked, and the keys
                            kept for it are deleted, so it can't be undone.";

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

pub async fn run(command: &[&str]) -> Result<(), Stopped> {
    let said = match command {
        ["account", "add", flags @ ..] => {
            let (email, name, agent) = add_flags(flags)?;
            let host = beside_the_running_host().await?;
            let opened = super::open(&host, email, name, agent)
                .await
                .map_err(refused)?;
            format!(
                "Address: {}\nToken: {}\nThe token is shown once, and this host keeps only its hash. \
                 The agent app sends it as Authorization: Bearer and the token.",
                opened.address, opened.token
            )
        }
        ["account", "new-token", address] => {
            let host = beside_the_running_host().await?;
            let token = super::new_token_for(&host, address)
                .await
                .map_err(refused)?;
            format!("Token: {token}\nThe old token stopped working, and this one is shown once.")
        }
        ["account", "remove-token", address] => {
            let host = beside_the_running_host().await?;
            super::remove_token(&host, address).await.map_err(refused)?;
            format!(
                "{address} has no token now, so its agent app's next call is refused. new-token gives \
                 it another."
            )
        }
        ["account", "close", email] => {
            let host = beside_the_running_host().await?;
            let stopped = super::close(&host, email).await.map_err(refused)?;
            format!(
                "Closed the account for {email}: {stopped} agent(s) revoked, and every key kept for it \
                 deleted."
            )
        }
        _ => return Err(AccountCommandError::Usage.into()),
    };
    Ok(writeln!(io::stdout(), "{said}").map_err(AccountCommandError::Output)?)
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

/// The host's own words for a refusal, which never carry a key or a token.
fn refused(error: ApiError) -> AccountCommandError {
    AccountCommandError::Refused(match error {
        ApiError::BadRequest(words) | ApiError::Forbidden(words) | ApiError::TooMany(words) => {
            words.to_owned()
        }
        ApiError::AtJoinLimit(limit) => limit.sentence().to_owned(),
        ApiError::Conflict => "that name is taken on this host".to_owned(),
        ApiError::NotFound => "there's no open account or agent of one by that here".to_owned(),
        ApiError::SignupCodeRefused => "the signup code made for it was refused".to_owned(),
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
    let started: bool = sqlx::query_scalar("SELECT to_regclass('account_agents') IS NOT NULL")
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
        closing: closing::at_start(&db).await?,
        db,
        domain: settings.domain,
        scheme: settings.scheme,
        peers: peering::Peers::new(settings.peers),
        open_signup: settings.open_signup,
        answers: answers::AnswerRoom::new(&settings.limits),
        limits: limits::Live::new(settings.limits),
        own: own_id::OwnId::new(own),
        calls,
        first_contact: host_identity::FirstContact::default(),
        known_peers: host_identity::KnownPeers::default(),
        waits: waits::Waits::new(1),
        kept_names: settings.kept_names,
        keeping,
    })
}
