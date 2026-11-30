//! What whoever runs a host types at it, and what it says back: `check`, `counts`, `key` and
//! `account`, and the sentence a host stops with.
//!
//! The one-shots write to stdout because someone is reading. Each runs beside a running host, with
//! that host's settings, and none of them restarts it: `check` and `counts` change nothing, `key` (in
//! `own_id::commands`) changes files the running host reads again every couple of seconds, and
//! `account` (in `accounts::commands`) writes rows the running host reads on every call.

use std::env;
use std::error::Error;
use std::fmt;
use std::io::{self, Write};
use std::time::Duration;

use splint_core::transport::Scheme;
use splint_core::{CLOCK_TOLERANCE_SECS, MAX_MESSAGE_LIFETIME_SECS, canonical_domain};
use sqlx::PgPool;

use crate::accounts::commands::USAGE as ACCOUNT_USAGE;
use crate::own_id::commands::USAGE as KEY_USAGE;
use crate::{accounts, counts, database, own_id};

pub const USAGE: &str = "\
splint-host                 Runs the host, with the settings in its environment.
splint-host check           Reads every setting as a start does, and says which is wrong and why.
                            It changes nothing, so it's safe beside a running host.
splint-host counts          Prints how many accounts, agents and other hosts use this host, each
                            number under a fixed label. It reads only this host's database, writes
                            nothing and calls out to nothing, and never prints an ID or a name.";

/// How long a thread is kept after anything was last stored on it, in seconds.
pub const KEEP_THREADS_SETTING: &str = "SPLINT_KEEP_THREADS_SECS";
/// A year, unless the operator says otherwise.
const KEEP_THREADS: Duration = Duration::from_secs(365 * 24 * 60 * 60);
/// A message's envelope can stay valid for this long after it arrives, and a thread deleted sooner
/// could be filled again by a replay of its messages.
const LEAST_KEPT_SECS: u64 = MAX_MESSAGE_LIFETIME_SECS + CLOCK_TOLERANCE_SECS;

/// Why the host or a one-shot stopped. A `main` that returns an error prints it in debug form, and
/// the person reading needs the sentence, so this prints whatever it holds as its sentence.
pub struct Stopped(Box<dyn Error>);

impl fmt::Debug for Stopped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl<E: Error + 'static> From<E> for Stopped {
    fn from(error: E) -> Self {
        Self(Box::new(error))
    }
}

/// What's wrong with one setting, by its name. A value is never repeated here, as some are secret.
#[derive(Debug, thiserror::Error)]
pub enum SettingError {
    #[error("{0} isn't set, and a host needs it")]
    NotSet(&'static str),
    #[error(
        "{0} has to be host names with commas between them and nothing else, such as host.example"
    )]
    NotHostNames(&'static str),
    #[error("{0} has to be this host's name and nothing else, such as host.example")]
    NotAHostName(&'static str),
    #[error("{0}: {1}")]
    Refused(&'static str, Box<dyn Error>),
    #[error("{0} has to be a whole number of seconds, at least 1")]
    NotSeconds(&'static str),
    #[error("{0} is either yes or not set")]
    NotYes(&'static str),
    #[error(
        "{0} has to be at least {1} seconds, as long as a message can stay valid after it arrives: a \
         thread deleted sooner could be brought back by a replay of one of its messages"
    )]
    KeptTooShort(&'static str, u64),
    #[error("{0} names {1}, and that couldn't be listened on: {2}")]
    CantListen(&'static str, String, io::Error),
    #[error(
        "{0}: the folder it names, or the one beside the host key, can't be made or written: {1}"
    )]
    CantUse(&'static str, io::Error),
}

impl SettingError {
    pub fn refused(setting: &'static str, why: impl Error + 'static) -> Self {
        Self::Refused(setting, Box::new(why))
    }
}

/// A setting a host can't start without.
pub fn required(setting: &'static str) -> Result<String, SettingError> {
    env::var(setting).map_err(|_| SettingError::NotSet(setting))
}

/// Off unless it's exactly yes, and a mistyped word stops the host rather than leaving it unclear.
pub fn yes_or_unset(setting: &'static str) -> Result<bool, SettingError> {
    match env::var(setting).ok().as_deref() {
        None | Some("") => Ok(false),
        Some("yes") => Ok(true),
        Some(_) => Err(SettingError::NotYes(setting)),
    }
}

/// How long threads are kept, from `SPLINT_KEEP_THREADS_SECS`: a year if it isn't set, and never less
/// than a replayed message could still be valid for.
pub fn keep_threads_from(setting: Option<&str>) -> Result<Duration, SettingError> {
    let Some(secs) = setting else {
        return Ok(KEEP_THREADS);
    };
    let secs: u64 = secs
        .parse()
        .map_err(|_| SettingError::NotSeconds(KEEP_THREADS_SETTING))?;
    if secs < LEAST_KEPT_SECS {
        return Err(SettingError::KeptTooShort(
            KEEP_THREADS_SETTING,
            LEAST_KEPT_SECS,
        ));
    }
    Ok(Duration::from_secs(secs))
}

#[derive(Debug, thiserror::Error)]
enum CommandError {
    #[error("that isn't something splint-host does:\n\n{USAGE}\n{KEY_USAGE}\n{ACCOUNT_USAGE}")]
    Usage,
    #[error(
        "this host hasn't started on its database yet, so there's nothing there yet: start it \
         once, then run this again"
    )]
    NeverStarted,
    #[error("couldn't write to the terminal: {0}")]
    Output(#[from] io::Error),
    #[error("the database refused that: {0}")]
    Database(#[from] sqlx::Error),
}

pub async fn run(command: &[&str]) -> Result<(), Stopped> {
    match command {
        ["check"] => check().await,
        ["counts"] => {
            // In the one spelling the host keeps it in, as a start reads it.
            let domain = canonical_domain(&required("SPLINT_DOMAIN")?)
                .map_err(|_| SettingError::NotAHostName("SPLINT_DOMAIN"))?;
            let lines = counts::lines(&started_database().await?, &domain)
                .await
                .map_err(CommandError::Database)?;
            Ok(say(&lines)?)
        }
        ["key", ..] => Ok(own_id::commands::run(command)?),
        ["account", ..] => accounts::commands::run(command).await,
        ["help" | "--help" | "-h"] => Ok(say(&format!("{USAGE}\n{KEY_USAGE}\n{ACCOUNT_USAGE}"))?),
        _ => Err(CommandError::Usage.into()),
    }
}

fn say(line: &str) -> Result<(), CommandError> {
    Ok(writeln!(io::stdout(), "{line}")?)
}

/// Everything a start reads and refuses, in the order a start does, and nothing a start changes: no
/// table is made, no key is written and no port is taken, so the host running beside it carries on.
async fn check() -> Result<(), Stopped> {
    let settings = crate::settings()?;
    let db = database::connect(
        &settings.database_url,
        settings.scheme,
        database::ONE_SHOT_PATIENCE,
    )
    .await?;
    database::refuse_v0(&db).await?;
    own_id::check(
        &own_id::Files::beside(&settings.key_file),
        own_id::kept(&db).await?,
        own_id::NewKey {
            used: own_id::has_been_used(&db).await?,
            allowed: settings.new_host_key,
        },
    )?;
    accounts::check(&db, &settings.key_file).await?;
    let mail = match &settings.mail {
        Some(mail) => format!(
            "It sends email to people outside through {}, from reply addresses at {}.",
            mail.server(),
            mail.domain
        ),
        None => "It sends no email to people outside.".to_owned(),
    };
    Ok(say(&format!(
        "Every setting is one this host can start with.\n{mail}"
    ))?)
}

/// Only what reaching the database takes, so a one-shot says nothing about settings it doesn't use.
/// The host makes its tables as it starts, so one that never has has nothing to read or add to.
async fn started_database() -> Result<PgPool, Stopped> {
    let scheme = Scheme::from_env()?;
    let db = database::connect(
        &required(database::SETTING)?,
        scheme,
        database::ONE_SHOT_PATIENCE,
    )
    .await?;
    let started: bool = sqlx::query_scalar("SELECT to_regclass('accounts') IS NOT NULL")
        .fetch_one(&db)
        .await
        .map_err(CommandError::Database)?;
    if !started {
        return Err(CommandError::NeverStarted.into());
    }
    Ok(db)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bug caught: threads deleted while a replay of one of their messages could still verify, which
    /// would bring a deleted thread back, or a setting that isn't seconds taken as some other number.
    #[test]
    fn threads_are_kept_at_least_as_long_as_a_replay_could_bring_one_back() {
        let replay_valid_for = MAX_MESSAGE_LIFETIME_SECS + CLOCK_TOLERANCE_SECS;
        assert!(matches!(
            keep_threads_from(Some(&(replay_valid_for - 1).to_string())),
            Err(SettingError::KeptTooShort(..))
        ));
        assert_eq!(
            keep_threads_from(Some(&replay_valid_for.to_string())).unwrap(),
            Duration::from_secs(replay_valid_for)
        );
        for wrong in ["", "-1", "a year", "2592120.5"] {
            assert!(matches!(
                keep_threads_from(Some(wrong)),
                Err(SettingError::NotSeconds(_))
            ));
        }
    }
}
