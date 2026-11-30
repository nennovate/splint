//! Accounts: a person this host knows by their email address and their name here, and the agents they
//! name, each at `agent.person~domain`, such as `research.ana~splint.example`, whose keys this host
//! makes and keeps.
//!
//! Nobody in an account holds a key. Each agent has an ID with a signing key and a backup key, both
//! sealed under the key in the file [`key_file`] names, so this host can read and sign anything that
//! passes through it for its accounts. The backup key is kept so the ID can move to a new key later,
//! and nothing signs with it yet.
//!
//! An agent signs in with a key, `spl_` and 32 random bytes, which this host shows once and keeps only
//! a hash of. Every call looks it up, so removing a sign-in or an agent, or closing the account, stops
//! it at its next call.

pub mod commands;
pub mod names;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use splint_core::{
    ADDRESS_SEPARATOR, Identity, KeepingKey, OWNER_SEPARATOR, RecoveryRule, SealPublicKey,
    SigningKey, SplintId, canonical_address, name_parts, parse_address,
};
use sqlx::postgres::PgConnection;
use sqlx::{PgPool, Postgres, Transaction};

use crate::api_error::{ApiError, ToolRefusal};
use crate::{Host, database, delivery, threads};

// The tables an account was kept in before, with an owner ID and its keys, go: no host kept accounts
// that way outside a test, and those keys were sealed for a shape nothing reads now.
//
// Who may reach an account is its own: `contacts_only`, and its `blocks`, each an address, an email
// address, a domain or every A2A caller. `reached` is each person the account's messages went to while
// it didn't know them, first, for its new people a day, and `agent_lookups` each address on another
// host an agent looked up in the last hour, for its lookups an hour. An agent's `webhook_url` is the
// address its host nudges when something changes for it, which only that agent sets.
pub const SCHEMA: &str = "
    DO $$ BEGIN
        IF EXISTS (SELECT 1 FROM information_schema.columns
                   WHERE table_schema = current_schema() AND table_name = 'accounts'
                       AND column_name = 'owner_identity') THEN
            DROP TABLE IF EXISTS account_agents, accounts;
        END IF;
    END $$;
    CREATE TABLE IF NOT EXISTS accounts (
        id TEXT PRIMARY KEY,
        email TEXT UNIQUE,
        email_proven TEXT,
        name TEXT NOT NULL,
        domain TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS account_agents (
        id TEXT PRIMARY KEY,
        account TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        domain TEXT NOT NULL,
        identity TEXT NOT NULL,
        signing_key TEXT NOT NULL,
        backup_key TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE UNIQUE INDEX IF NOT EXISTS account_agents_name ON account_agents (account, domain, name);
    CREATE TABLE IF NOT EXISTS names (
        domain TEXT NOT NULL,
        name TEXT NOT NULL,
        account TEXT REFERENCES accounts (id) ON DELETE SET NULL,
        released_at TIMESTAMPTZ,
        PRIMARY KEY (domain, name)
    );
    CREATE INDEX IF NOT EXISTS names_account ON names (account);
    CREATE TABLE IF NOT EXISTS sign_ins (
        id TEXT PRIMARY KEY,
        agent TEXT NOT NULL REFERENCES account_agents (id) ON DELETE CASCADE,
        app TEXT NOT NULL,
        access_hash TEXT NOT NULL UNIQUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        last_used_at TIMESTAMPTZ
    );
    CREATE INDEX IF NOT EXISTS sign_ins_agent ON sign_ins (agent);
    ALTER TABLE accounts ADD COLUMN IF NOT EXISTS contacts_only BOOLEAN NOT NULL DEFAULT FALSE;
    CREATE TABLE IF NOT EXISTS blocks (
        account TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
        kind TEXT NOT NULL,
        value TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        PRIMARY KEY (account, kind, value)
    );
    CREATE TABLE IF NOT EXISTS reached (
        account TEXT NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
        address TEXT NOT NULL,
        at TIMESTAMPTZ NOT NULL DEFAULT now(),
        PRIMARY KEY (account, address)
    );
    CREATE INDEX IF NOT EXISTS reached_at ON reached (account, at);
    CREATE TABLE IF NOT EXISTS agent_lookups (
        agent TEXT NOT NULL REFERENCES account_agents (id) ON DELETE CASCADE,
        address TEXT NOT NULL,
        at TIMESTAMPTZ NOT NULL DEFAULT now(),
        PRIMARY KEY (agent, address)
    );
    ALTER TABLE account_agents ADD COLUMN IF NOT EXISTS webhook_url TEXT;
";

/// After the host key file's name, for the file this host keeps its accounts' keys under.
const KEY_FILE_SUFFIX: &str = ".accounts";
/// Taken while agents are counted and one is added, so two adds at once can't both take the last
/// place, for one person or for the host.
const AGENTS_LOCK: i64 = 0x6167_656e_7473;
const TOKEN_PREFIX: &str = "spl_";
const TOKEN_BYTES: usize = 32;
const TOKEN_HASH_CONTEXT: &[u8] = b"splint sign-in v1\0";
const ACCOUNT_ID_BYTES: usize = 16;
/// Short enough to type in `account remove-sign-in`, and random, so it says nothing of the key.
const SIGN_IN_ID_BYTES: usize = 8;
/// What a sign-in made with `account key` is for, where an app's would name the app.
const KEY_APP: &str = "key";
/// How long a person's name stays theirs after they give it up, so nobody else can pass for them
/// at once. Approved by Nenye, 2026-11-28.
const NAME_HELD_SECS: i64 = 365 * 24 * 60 * 60;
const MAX_EMAIL_CHARS: usize = 254;

const NOT_AN_EMAIL: &str = "that isn't an email address";
const EMAIL_TAKEN: &str = "an account with that email address is here already";
const NAME_TAKEN: &str =
    "that name is someone's here, or was given up less than a year ago, so nobody else can have it";
const AGENT_NAME_TAKEN: &str = "this person has an agent by that name already";
const PERSONS_AGENTS: &str = "this person has as many agents as this host gives one person";
const HOST_FULL: &str = "this host has as many agents as its operator allows";
const NOT_AN_AGENTS_ADDRESS: &str =
    "an agent's address here is agent.person~this host, such as research.ana~splint.example";

/// The file a host keeps its accounts' keys under: beside its own key, with `.accounts` after its name.
pub fn key_file(host_key_file: &Path) -> PathBuf {
    let mut name = OsString::from(host_key_file.as_os_str());
    name.push(KEY_FILE_SUFFIX);
    PathBuf::from(name)
}

#[derive(Debug, thiserror::Error)]
pub enum KeepingError {
    #[error(
        "{0} isn't a key this host can use: it has to be 32 bytes that only this host's user can read"
    )]
    Unreadable(String),
    #[error(
        "there's no key at {0}, and this host's database holds accounts whose keys are kept under \
         one. A new key opens none of them. Put the file back from a backup, as splint-restore does"
    )]
    Gone(String),
    #[error("couldn't make {0}, which this host keeps its accounts' keys under")]
    CantMake(String),
    #[error("there's no key at {0} yet: start the host once, and it makes one")]
    NotYet(String),
    #[error("couldn't read this host's accounts: {0}")]
    Database(#[from] sqlx::Error),
}

/// Whether a missing file may be made: never by a one-shot, and at a start only where nothing is kept.
#[derive(Clone, Copy)]
enum Making {
    Never,
    UnlessKeysAreKept(bool),
}

fn found_or_made(path: &Path, making: Making) -> Result<KeepingKey, KeepingError> {
    let named = || path.display().to_string();
    match KeepingKey::load(path) {
        Ok(Some(key)) => Ok(key),
        Err(_) => Err(KeepingError::Unreadable(named())),
        Ok(None) => match making {
            Making::Never => Err(KeepingError::NotYet(named())),
            Making::UnlessKeysAreKept(true) => Err(KeepingError::Gone(named())),
            Making::UnlessKeysAreKept(false) => {
                let made =
                    KeepingKey::create_new(path).map_err(|_| KeepingError::CantMake(named()))?;
                tracing::info!(file = %path.display(), "made the key this host keeps its accounts' keys under");
                Ok(made)
            }
        },
    }
}

/// Whether any agent's keys are kept here, which a new keeping key would leave unopenable.
async fn keeps_keys(db: &PgPool) -> Result<bool, sqlx::Error> {
    let made: bool = sqlx::query_scalar("SELECT to_regclass('account_agents') IS NOT NULL")
        .fetch_one(db)
        .await?;
    if !made {
        return Ok(false);
    }
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM account_agents)")
        .fetch_one(db)
        .await
}

/// The key a start goes by: the file's, or a new one where there's no file and nothing is kept yet.
/// A host that can't make one doesn't start, and one whose database holds keys never makes one.
pub async fn keeping_at_start(
    db: &PgPool,
    host_key_file: &Path,
) -> Result<KeepingKey, KeepingError> {
    let kept = keeps_keys(db).await?;
    found_or_made(&key_file(host_key_file), Making::UnlessKeysAreKept(kept))
}

/// The running host's key, for a one-shot beside it, which never makes one.
pub fn keeping_for_one_shot(host_key_file: &Path) -> Result<KeepingKey, KeepingError> {
    found_or_made(&key_file(host_key_file), Making::Never)
}

/// What a start would say of the file, changing nothing, for `splint-host check`.
pub async fn check(db: &PgPool, host_key_file: &Path) -> Result<(), KeepingError> {
    let path = key_file(host_key_file);
    match KeepingKey::load(&path) {
        Ok(Some(_)) => Ok(()),
        Err(_) => Err(KeepingError::Unreadable(path.display().to_string())),
        Ok(None) if keeps_keys(db).await? => Err(KeepingError::Gone(path.display().to_string())),
        Ok(None) => Ok(()),
    }
}

/// Where a key is kept, which is bound to it as it's sealed, so it opens nowhere else.
fn place(agent: &SplintId, column: &str) -> String {
    format!("{}/{column}", agent.as_str())
}

fn id_from(text: String) -> Result<SplintId, ApiError> {
    serde_json::from_value(serde_json::Value::String(text))
        .map_err(|_| ApiError::Malformed(splint_core::Error::Malformed))
}

fn random<const N: usize>() -> Result<[u8; N], ApiError> {
    let mut bytes = [0_u8; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ApiError::Rejected(splint_core::Error::Crypto))?;
    Ok(bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A token is 32 random bytes, so a plain hash of it is enough: whoever reads the table can't sign in
/// with what's there, and looking a hash up says nothing about any other token.
fn hash_of(token: &str) -> String {
    hex(digest::digest(
        &digest::SHA256,
        &[TOKEN_HASH_CONTEXT, token.as_bytes()].concat(),
    )
    .as_ref())
}

/// One spelling of an email address, or `None` for text that can't be one. Nothing sends to it yet,
/// so this only keeps out what would read wrong.
pub fn email_of(typed: &str) -> Option<String> {
    let email = typed.trim().to_lowercase();
    let (local, domain) = email.split_once('@')?;
    let fits = !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains('@')
        && email.chars().count() <= MAX_EMAIL_CHARS
        && !email.chars().any(|c| c.is_whitespace() || c.is_control());
    fits.then_some(email)
}

/// How an account's email address was shown to be the person's.
#[derive(Clone, Copy)]
pub enum Proven {
    /// Whoever runs the host vouches for it, as they do when they make the account.
    Operator,
}

impl Proven {
    fn word(self) -> &'static str {
        match self {
            Self::Operator => "operator",
        }
    }
}

/// An agent's keys, made new: the key it signs with and its backup, which the ID names.
struct NewKeys {
    signing: SigningKey,
    backup: SigningKey,
    identity: Identity,
}

impl NewKeys {
    fn make() -> Result<Self, splint_core::Error> {
        let signing = SigningKey::generate_for_agent()?;
        let backup = SigningKey::generate()?;
        // An ID names a key to seal to. Nothing is sealed to an account's agent, so it's the public
        // half of a fresh key whose private half is never kept.
        let seal = SealPublicKey::fresh()?;
        let identity = Identity::create(
            &signing,
            &seal,
            RecoveryRule::backup_key(&backup.public_key()),
        )?;
        Ok(Self {
            signing,
            backup,
            identity,
        })
    }
}

/// Makes an account for the person at `email`, with `name` as theirs on this host, which this claims
/// in the same transaction, so two people can't both take it. A name someone gave up is held for a
/// year. It gives the account's ID.
pub async fn open_account(
    host: &Host,
    opening: &mut Transaction<'_, Postgres>,
    email: &str,
    proven: Proven,
    name: &str,
) -> Result<String, ApiError> {
    let email = email_of(email).ok_or(ApiError::BadRequest(NOT_AN_EMAIL))?;
    names::allowed(name, &host.kept_names)?;
    let account = hex(&random::<ACCOUNT_ID_BYTES>()?);
    let opened = sqlx::query(
        "INSERT INTO accounts (id, email, email_proven, name, domain) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (email) DO NOTHING",
    )
    .bind(&account)
    .bind(&email)
    .bind(proven.word())
    .bind(name)
    .bind(&host.domain)
    .execute(&mut **opening)
    .await?;
    if opened.rows_affected() == 0 {
        return Err(ApiError::Forbidden(EMAIL_TAKEN));
    }
    // A name given up longer ago than that is free, by the clock a forward jump can't move.
    let held_since = host
        .clock
        .now_for_sql()
        .await
        .saturating_sub(NAME_HELD_SECS);
    let claimed = sqlx::query(
        "INSERT INTO names (domain, name, account) VALUES ($1, $2, $3)
         ON CONFLICT (domain, name) DO UPDATE SET account = excluded.account, released_at = NULL
         WHERE names.account IS NULL AND names.released_at <= to_timestamp($4)",
    )
    .bind(&host.domain)
    .bind(name)
    .bind(&account)
    .bind(held_since)
    .execute(&mut **opening)
    .await?;
    if claimed.rows_affected() == 0 {
        return Err(ApiError::Forbidden(NAME_TAKEN));
    }
    tracing::info!(account = %account, "made an account");
    Ok(account)
}

/// An agent as it was added.
pub struct Added {
    pub id: SplintId,
    pub address: String,
}

/// Adds an agent called `name` to the account, at `name.person~domain`, with new keys, sealed and
/// kept here. It has no sign-in until [`new_key`] makes one. The person's agents and the host's are
/// counted under one lock, so two adds at once can't both take the last place.
pub async fn add_agent(
    host: &Host,
    adding: &mut Transaction<'_, Postgres>,
    account: &str,
    name: &str,
) -> Result<Added, ApiError> {
    names::allowed(name, &host.kept_names)?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(AGENTS_LOCK)
        .execute(&mut **adding)
        .await?;
    let (person, domain): (String, String) =
        sqlx::query_as("SELECT name, domain FROM accounts WHERE id = $1")
            .bind(account)
            .fetch_optional(&mut **adding)
            .await?
            .ok_or(ApiError::NotFound)?;
    let (persons, hosts): (i64, i64) =
        sqlx::query_as("SELECT count(*) FILTER (WHERE account = $1), count(*) FROM account_agents")
            .bind(account)
            .fetch_one(&mut **adding)
            .await?;
    let limits = host.limits.now();
    if hosts >= i64::from(limits.agents) {
        return Err(ApiError::TooMany(HOST_FULL));
    }
    if persons >= i64::from(limits.agents_per_owner) {
        return Err(ApiError::TooMany(PERSONS_AGENTS));
    }
    let address = format!("{name}{OWNER_SEPARATOR}{person}{ADDRESS_SEPARATOR}{domain}");
    let keys = NewKeys::make()?;
    let id = keys.identity.id().clone();
    let keeping = &host.keeping;
    let added = sqlx::query(
        "INSERT INTO account_agents (id, account, name, domain, identity, signing_key, backup_key)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (account, domain, name) DO NOTHING",
    )
    .bind(id.as_str())
    .bind(account)
    .bind(name)
    .bind(&domain)
    .bind(keys.identity.encoded())
    .bind(
        keys.signing
            .kept_under(keeping, &place(&id, "signing_key"))?,
    )
    .bind(keys.backup.kept_under(keeping, &place(&id, "backup_key"))?)
    .execute(&mut **adding)
    .await?;
    if added.rows_affected() == 0 {
        return Err(ApiError::Forbidden(AGENT_NAME_TAKEN));
    }
    tracing::info!(agent = %id, account, "added an agent, whose keys this host keeps");
    Ok(Added { id, address })
}

/// A new key for the agent, as a sign-in of its own with no expiry, which this gives once and keeps
/// only the hash of.
pub async fn new_key(db: &mut PgConnection, agent: &SplintId) -> Result<String, ApiError> {
    let token = format!(
        "{TOKEN_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(random::<TOKEN_BYTES>()?)
    );
    let made =
        sqlx::query("INSERT INTO sign_ins (id, agent, app, access_hash) VALUES ($1, $2, $3, $4)")
            .bind(hex(&random::<SIGN_IN_ID_BYTES>()?))
            .bind(agent.as_str())
            .bind(KEY_APP)
            .bind(hash_of(&token))
            .execute(db)
            .await;
    match made {
        Err(sqlx::Error::Database(error)) if error.is_foreign_key_violation() => {
            Err(ApiError::NotFound)
        }
        made => made.map(|_| token).map_err(ApiError::from),
    }
}

/// Who a key is: the sign-in, the agent it signs in and that agent's account.
pub struct SignedIn {
    pub sign_in: String,
    pub agent: SplintId,
    pub account: String,
}

/// The sign-in whose key this is, while it, its agent and its account are all still here. Anything
/// else is `Unauthorized`, so a caller learns nothing about a key that doesn't work. Its last use is
/// written at most once a minute.
pub async fn signed_in(host: &Host, token: &str) -> Result<SignedIn, ApiError> {
    let (sign_in, agent, account, used_lately): (String, String, String, bool) = sqlx::query_as(
        "SELECT sign_ins.id, sign_ins.agent, account_agents.account,
             coalesce(sign_ins.last_used_at > now() - interval '1 minute', FALSE)
         FROM sign_ins JOIN account_agents ON account_agents.id = sign_ins.agent
         WHERE sign_ins.access_hash = $1",
    )
    .bind(hash_of(token))
    .fetch_optional(&host.db)
    .await?
    .ok_or(ApiError::Unauthorized)?;
    let signed_in = SignedIn {
        sign_in,
        agent: id_from(agent)?,
        account,
    };
    if !used_lately {
        sqlx::query("UPDATE sign_ins SET last_used_at = now() WHERE id = $1")
            .bind(&signed_in.sign_in)
            .execute(&host.db)
            .await?;
    }
    Ok(signed_in)
}

/// One of this host's accounts' agents, as it is here now: its account and its ID.
pub struct AgentHere {
    pub account: String,
    pub identity: Identity,
}

/// The agent with this ID, if it's an account's agent here.
pub async fn agent_here<'e>(
    db: impl sqlx::PgExecutor<'e>,
    agent: &SplintId,
) -> Result<Option<AgentHere>, ApiError> {
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT account, identity FROM account_agents WHERE id = $1")
            .bind(agent.as_str())
            .fetch_optional(db)
            .await?;
    row.map(|(account, identity)| {
        Ok(AgentHere {
            account,
            identity: Identity::from_encoded(&identity)?,
        })
    })
    .transpose()
}

/// The key this host signs with for the agent, and the agent's ID. A key that doesn't open under the
/// key file this host has is `CantSign`: that file isn't the one it was kept under, and nothing is
/// signed until its operator puts that one back.
pub async fn signing_key_of(
    db: &mut PgConnection,
    keeping: &KeepingKey,
    agent: &SplintId,
) -> Result<(Identity, SigningKey), ApiError> {
    let (identity, kept): (String, String) =
        sqlx::query_as("SELECT identity, signing_key FROM account_agents WHERE id = $1")
            .bind(agent.as_str())
            .fetch_optional(db)
            .await?
            .ok_or(ApiError::NotFound)?;
    let key = SigningKey::agents_from_kept(keeping, &kept, &place(agent, "signing_key")).map_err(
        |_| {
            tracing::error!(
                agent = %agent,
                "couldn't open this agent's signing key with the key file this host has, so it \
                 signs nothing for it: put back the file its keys were kept under"
            );
            ApiError::Tool(ToolRefusal::CantSign)
        },
    )?;
    Ok((Identity::from_encoded(&identity)?, key))
}

/// Whether this sign-in is still here, for a call that held on after it was signed in.
pub async fn still_signed_in(host: &Host, sign_in: &str) -> Result<(), ApiError> {
    let here: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM sign_ins WHERE id = $1)")
        .bind(sign_in)
        .fetch_one(&host.db)
        .await?;
    if here {
        Ok(())
    } else {
        Err(ApiError::Unauthorized)
    }
}

/// The agent's address, `agent.person~domain`.
pub async fn address_of(host: &Host, agent: &SplintId) -> Result<String, ApiError> {
    let (name, person, domain): (String, String, String) = sqlx::query_as(
        "SELECT account_agents.name, accounts.name, account_agents.domain
         FROM account_agents JOIN accounts ON accounts.id = account_agents.account
         WHERE account_agents.id = $1",
    )
    .bind(agent.as_str())
    .fetch_optional(&host.db)
    .await?
    .ok_or(ApiError::Unauthorized)?;
    Ok(format!(
        "{name}{OWNER_SEPARATOR}{person}{ADDRESS_SEPARATOR}{domain}"
    ))
}

/// The person's name here, which is their part of each of their agents' addresses.
pub async fn person_of(host: &Host, account: &str) -> Result<String, ApiError> {
    sqlx::query_scalar("SELECT name FROM accounts WHERE id = $1")
        .bind(account)
        .fetch_optional(&host.db)
        .await?
        .ok_or(ApiError::Unauthorized)
}

/// The agent's name and its person's in an address at this host, `agent.person~this host`.
fn parts_here(host: &Host, address: &str) -> Result<(String, String), ApiError> {
    let address =
        canonical_address(address).map_err(|_| ApiError::BadRequest(NOT_AN_AGENTS_ADDRESS))?;
    let (name, domain) =
        parse_address(&address).map_err(|_| ApiError::BadRequest(NOT_AN_AGENTS_ADDRESS))?;
    match name_parts(name) {
        (agent, Some(person)) if domain == host.domain => Ok((agent.to_owned(), person.to_owned())),
        _ => Err(ApiError::BadRequest(NOT_AN_AGENTS_ADDRESS)),
    }
}

/// The account whose person an agent's address names here, and the agent's name in it, for adding
/// that agent.
pub async fn account_at(host: &Host, address: &str) -> Result<(String, String), ApiError> {
    let (agent, person) = parts_here(host, address)?;
    let account: Option<String> = sqlx::query_scalar(
        "SELECT account FROM names WHERE domain = $1 AND name = $2 AND account IS NOT NULL",
    )
    .bind(&host.domain)
    .bind(&person)
    .fetch_optional(&host.db)
    .await?
    .flatten();
    Ok((account.ok_or(ApiError::NotFound)?, agent))
}

/// The agent at this address here.
pub async fn agent_at(host: &Host, address: &str) -> Result<SplintId, ApiError> {
    let (agent, person) = parts_here(host, address)?;
    let id: Option<String> = sqlx::query_scalar(
        "SELECT account_agents.id FROM account_agents
         JOIN accounts ON accounts.id = account_agents.account
         WHERE account_agents.name = $1 AND accounts.name = $2
             AND account_agents.domain = $3 AND accounts.domain = $3",
    )
    .bind(agent)
    .bind(person)
    .bind(&host.domain)
    .fetch_optional(&host.db)
    .await?;
    id_from(id.ok_or(ApiError::NotFound)?)
}

/// One of an agent's sign-ins, as the operator is shown it: never the key.
pub struct SignIn {
    pub id: String,
    pub app: String,
    pub made: String,
    pub last_used: Option<String>,
}

pub async fn sign_ins_of(host: &Host, agent: &SplintId) -> Result<Vec<SignIn>, ApiError> {
    let rows: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT id, app, to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI \"UTC\"'),
             to_char(last_used_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI \"UTC\"')
         FROM sign_ins WHERE agent = $1 ORDER BY created_at, id",
    )
    .bind(agent.as_str())
    .fetch_all(&host.db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, app, made, last_used)| SignIn {
            id,
            app,
            made,
            last_used,
        })
        .collect())
}

/// Removes a sign-in, so its next call is refused.
pub async fn remove_sign_in(host: &Host, id: &str) -> Result<(), ApiError> {
    let removed = sqlx::query("DELETE FROM sign_ins WHERE id = $1")
        .bind(id)
        .execute(&host.db)
        .await?;
    if removed.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    Ok(())
}

/// Removes an agent: its keys and sign-ins go with its row, and what it had waiting to go ends. Its
/// name is free to its person at once.
pub async fn remove_agent(host: &Host, agent: &SplintId) -> Result<(), ApiError> {
    let mut removing = database::begin(&host.db).await?;
    if !removed(&mut removing, agent).await? {
        return Err(ApiError::NotFound);
    }
    removing.commit().await?;
    tracing::info!(agent = %agent, "removed an agent and its keys");
    Ok(())
}

/// The agent's row goes first, which waits for anything it's sending to be queued, so ending what it
/// queued then ends that too. Its threads and their messages go with its row.
async fn removed(
    removing: &mut Transaction<'_, Postgres>,
    agent: &SplintId,
) -> Result<bool, ApiError> {
    let removed = sqlx::query("DELETE FROM account_agents WHERE id = $1")
        .bind(agent.as_str())
        .execute(&mut **removing)
        .await?;
    threads::agent_removed(removing, agent.as_str()).await?;
    delivery::end_queued_from(removing, agent).await?;
    Ok(removed.rows_affected() > 0)
}

/// Closes the account with this email address: every agent of it is removed, its person's name is
/// held for a year, and the account goes, so the email address is free. It gives how many agents went.
pub async fn close(host: &Host, email: &str) -> Result<usize, ApiError> {
    let email = email_of(email).ok_or(ApiError::NotFound)?;
    let mut closing = database::begin(&host.db).await?;
    // So an agent added at the same moment is either seen here or refused for want of the account.
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(AGENTS_LOCK)
        .execute(&mut *closing)
        .await?;
    let account: String = sqlx::query_scalar("SELECT id FROM accounts WHERE email = $1")
        .bind(&email)
        .fetch_optional(&mut *closing)
        .await?
        .ok_or(ApiError::NotFound)?;
    let agents: Vec<String> =
        sqlx::query_scalar("SELECT id FROM account_agents WHERE account = $1")
            .bind(&account)
            .fetch_all(&mut *closing)
            .await?;
    for agent in &agents {
        removed(&mut closing, &id_from(agent.clone())?).await?;
    }
    // Dated by the wall clock, which the cleanup clock can lag after a host was down, so the year
    // never starts before the close. What's measured against it is the cleanup clock.
    sqlx::query("UPDATE names SET released_at = now() WHERE account = $1")
        .bind(&account)
        .execute(&mut *closing)
        .await?;
    sqlx::query("DELETE FROM accounts WHERE id = $1")
        .bind(&account)
        .execute(&mut *closing)
        .await?;
    closing.commit().await?;
    tracing::info!(account = %account, agents = agents.len(), "closed an account");
    Ok(agents.len())
}

/// Moves an account to a new email address, for a person who lost the old one, once whoever runs the
/// host has checked who they are some other way, so it's vouched for by the operator.
pub async fn change_email(host: &Host, old: &str, new: &str) -> Result<(), ApiError> {
    let old = email_of(old).ok_or(ApiError::NotFound)?;
    let new = email_of(new).ok_or(ApiError::BadRequest(NOT_AN_EMAIL))?;
    let changed = sqlx::query("UPDATE accounts SET email = $2, email_proven = $3 WHERE email = $1")
        .bind(&old)
        .bind(&new)
        .bind(Proven::Operator.word())
        .execute(&host.db)
        .await;
    match changed {
        Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
            Err(ApiError::Forbidden(EMAIL_TAKEN))
        }
        Ok(changed) if changed.rows_affected() == 0 => Err(ApiError::NotFound),
        changed => changed.map(|_| ()).map_err(ApiError::from),
    }
}

/// Lets an account whose mail a complaint paused send email again.
pub async fn resume_email(host: &Host, email: &str) -> Result<(), ApiError> {
    let email = email_of(email).ok_or(ApiError::NotFound)?;
    let resumed = sqlx::query("UPDATE accounts SET email_paused_at = NULL WHERE email = $1")
        .bind(&email)
        .execute(&host.db)
        .await?;
    if resumed.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    Ok(())
}

/// Forgets names given up more than a year ago, which any claim treats as free already.
pub async fn run_cleanup(host: Arc<Host>, every: Duration) {
    loop {
        tokio::time::sleep(every).await;
        let held_since = host
            .clock
            .now_for_sql()
            .await
            .saturating_sub(NAME_HELD_SECS);
        if let Err(error) = sqlx::query(
            "DELETE FROM names WHERE account IS NULL AND released_at <= to_timestamp($1)",
        )
        .bind(held_since)
        .execute(&host.db)
        .await
        {
            tracing::warn!(%error, "names cleanup failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder of its own for one test, gone when the test ends, as it holds a key.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("splint-accounts-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            splint_core::private_files::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Bug caught: a missing keeping key replaced by a new one, which opens none of the keys already
    /// kept, or made by a one-shot beside the running host, which would then hold another, or a host
    /// that can't make one starting anyway.
    #[test]
    fn a_missing_keeping_key_is_made_only_at_a_first_start() {
        let scratch = Scratch::new("keeping");
        let host_key = scratch.0.join("host.key");
        let path = key_file(&host_key);
        assert!(matches!(
            keeping_for_one_shot(&host_key),
            Err(KeepingError::NotYet(_))
        ));
        assert!(matches!(
            found_or_made(&path, Making::UnlessKeysAreKept(true)),
            Err(KeepingError::Gone(_))
        ));
        assert!(!path.exists());

        let made = found_or_made(&path, Making::UnlessKeysAreKept(false)).unwrap();
        let kept = SigningKey::generate()
            .unwrap()
            .kept_under(&made, "row/column")
            .unwrap();
        let again = keeping_for_one_shot(&host_key).unwrap();
        assert!(SigningKey::from_kept(&again, &kept, "row/column").is_ok());

        let nowhere = scratch.0.join("missing").join("host.key");
        assert!(matches!(
            found_or_made(&key_file(&nowhere), Making::UnlessKeysAreKept(false)),
            Err(KeepingError::CantMake(_))
        ));
    }
}
