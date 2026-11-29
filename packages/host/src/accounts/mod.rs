//! Accounts: a person known to this host by their email address, and the agents they name, whose keys
//! this host makes and keeps.
//!
//! A Signet's agent holds its own keys, and its owner signs on their own device. An account's agent
//! holds none, and neither does its person. This host makes an owner ID for the account and an ID for
//! each agent under it, keeps every key those IDs need, sealed under the key in the file named by
//! [`key_file`], and signs for them through splint-core as a Signet and an owner's device would. What
//! it signs then goes through the checks anyone else's does: the binding, the registration and its
//! signup code, the owner's rules, every check on a message going out, and every check at the host it
//! goes to. Another host can't tell an account's agent from any other.
//!
//! So this host can read and sign anything its accounts' agents send or receive, and can sign their
//! owner's rules. The security invariants that a host can't forge an agent's message and that keys
//! never leave a Signet or an owner's device hold only for Signet agents, and
//! `docs/how-it-works.md` says so.
//!
//! An agent app reaches its agent with a token this host makes with the agent and shows once, and of
//! which it keeps only a hash. Removing the token, or closing the account, stops it at once.

pub mod api;
pub mod commands;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use axum::http::HeaderMap;
use serde::Serialize;
use splint_core::changes::{ChangeResponse, ChangeRules, is_notice_body};
use splint_core::contact_invites::is_introduction_body;
use splint_core::host_api::Registration;
use splint_core::requests::is_step_body;
use splint_core::rules::{
    Agreed, ContactStatus, Inbound, InboundFilter, InboundFrom, Outbound, PinnedBy, Reach,
    RulesContact, RulesDraft, RulesLimits, UnknownSenders,
};
use splint_core::{
    ADDRESS_SEPARATOR, AccessProof, DEFAULT_MESSAGE_LIFETIME_SECS, Identity, KeepingKey, MessageId,
    OWNER_SEPARATOR, REGISTER_PATH, RecoveryRule, Sealing, SealingKey, SigningKey, SplintId,
    VerifiedBinding, VerifiedEnvelope, VerifiedRegistration, VerifiedRelease, canonical_address,
    is_sealed_body, is_valid_handle, may_be_owner_name_with_code, parse_address, sign_envelope,
    signup_id, unix_now,
};
use sqlx::{PgPool, Row};

use crate::api_error::ApiError;
use crate::{Host, admission, answers, database, delivery, inbox, lookup, registry};

// An account is its owner ID, which this host made, with the owner's keys. Each of its agents is a row
// in `agents`, as any agent is, and here its keys and the hash of its token. A closed account keeps its
// rows, so its email address and its agents' names stay taken, and loses its keys and tokens.
pub const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS accounts (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        owner_identity TEXT NOT NULL,
        owner_key TEXT,
        owner_backup_key TEXT,
        owner_seal_key TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        closed_at TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS account_agents (
        id TEXT PRIMARY KEY,
        account TEXT NOT NULL REFERENCES accounts (id),
        signing_key TEXT,
        seal_key TEXT,
        backup_key TEXT,
        token_hash TEXT UNIQUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE INDEX IF NOT EXISTS account_agents_account ON account_agents (account);
";

/// After the host key file's name, for the file this host keeps its accounts' keys under.
const KEY_FILE_SUFFIX: &str = ".accounts";
/// Taken with an agent's own number while its rules change, so two sends naming new people at once
/// can't each sign rules from the same ones and have one refused.
const RULES_LOCK: i32 = 0x6163_6374;
const TOKEN_BYTES: usize = 32;
const TOKEN_HASH_CONTEXT: &[u8] = b"splint account agent token v1\0";
/// A signup code is 16 random bytes in hex, which is the shortest a host takes.
const CODE_BYTES: usize = 16;
const MAX_EMAIL_CHARS: usize = 254;
const NOT_AN_EMAIL: &str = "that isn't an email address";
const NOT_A_NAME: &str = "a person's name here is one word of lower-case letters, digits and -, such \
     as ana, and an agent's name the same, such as research";
const EMAIL_TAKEN: &str = "an account with that email address is here already";
const NOT_WORDS: &str = "send takes words, and these read as something else Splint sends";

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

async fn keeps_keys(db: &PgPool) -> Result<bool, sqlx::Error> {
    let made: bool = sqlx::query_scalar("SELECT to_regclass('accounts') IS NOT NULL")
        .fetch_one(db)
        .await?;
    if !made {
        return Ok(false);
    }
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM accounts)")
        .fetch_one(db)
        .await
}

/// The key a start goes by: the file's, or a new one where there's no file and nothing is kept yet.
/// A host that can't make one doesn't start, and one whose database holds accounts never makes one.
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
fn place(row: &SplintId, column: &str) -> String {
    format!("{}/{column}", row.as_str())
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

fn new_token() -> Result<String, ApiError> {
    Ok(hex(&random::<TOKEN_BYTES>()?))
}

/// One spelling of an email address, or `None` for text that can't be one. It's a label for a
/// person here, which nothing sends to yet, so this only keeps out what would read wrong.
fn email_of(typed: &str) -> Option<String> {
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

/// What v1 gives an account's agent, as far as rules signed today can say it. Anyone may reach it with
/// words, and with a conversation, which is core's own type: rules can let strangers in only for the
/// types they name, and name none here. It may follow up with whoever wrote to it, and the first time
/// it writes to someone, this host signs them in as a contact, as rules can't let an agent start with
/// anyone. It's unsealed, so both hosts can read what it says. The changes and limits are those
/// `splint` signs first for a Signet's agent.
fn first_rules() -> RulesDraft {
    RulesDraft {
        paused: false,
        reach: Reach {
            inbound: Inbound {
                from: InboundFrom::Open,
                filter: InboundFilter::default(),
                types: Vec::new(),
                text: true,
                strangers: UnknownSenders::Quarantine,
            },
            outbound: Outbound::Replies,
            agreed: Some(Agreed {
                types: Vec::new(),
                text: true,
                agree_types: true,
            }),
        },
        permissions: Default::default(),
        changes: ChangeRules {
            key: ChangeResponse::Continue,
            ..ChangeRules::default()
        },
        sealing: Sealing::Unsealed,
        delegation: None,
        ends_at: None,
        contacts: Vec::new(),
        invites: Vec::new(),
        limits: RulesLimits {
            new_requests_per_contact_per_day: 20,
            open_requests_per_contact: 3,
            open_approvals: 10,
            new_from_others_per_day: 250,
            texts_per_contact_per_day: 100,
            agreed_texts_per_day: None,
            agreed_new_requests_per_day: None,
            sends_per_hour: None,
            sends_per_day: None,
        },
    }
}

/// A sequence number that rises across restarts, as an owner's device numbers what it signs.
fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// An account's first agent, as made: its address and the token its agent app signs in with, which
/// nothing here keeps.
pub struct Opened {
    pub address: String,
    pub token: String,
}

/// Every key an account and its first agent need, made new.
struct NewKeys {
    owner_key: SigningKey,
    owner_backup: SigningKey,
    owner_seal: SealingKey,
    owner: Identity,
    agent_key: SigningKey,
    agent_backup: SigningKey,
    agent_seal: SealingKey,
    agent: Identity,
}

impl NewKeys {
    fn make() -> Result<Self, splint_core::Error> {
        let owner_key = SigningKey::generate()?;
        let owner_backup = SigningKey::generate()?;
        let owner_seal = SealingKey::generate()?;
        let owner = Identity::create(
            &owner_key,
            &owner_seal.public_key(),
            RecoveryRule::backup_key(&owner_backup.public_key()),
        )?;
        let agent_key = SigningKey::generate_for_agent()?;
        let agent_backup = SigningKey::generate()?;
        let agent_seal = SealingKey::generate()?;
        let agent = Identity::create(
            &agent_key,
            &agent_seal.public_key(),
            RecoveryRule::backup_key(&agent_backup.public_key()),
        )?;
        Ok(Self {
            owner_key,
            owner_backup,
            owner_seal,
            owner,
            agent_key,
            agent_backup,
            agent_seal,
            agent,
        })
    }
}

/// Makes an account for a person and its first agent, at `agent.name~this host`: an owner ID and an
/// agent ID with all their keys, kept here; the binding with the owner's half, the agent's acceptance
/// and the agent backup's vouch; a registration through the checks a Signet's goes through, paid with
/// a signup code made for it, as an operator hands one out; and the owner's first rules. It gives the
/// address and the agent's token, once.
pub async fn open(host: &Host, email: &str, name: &str, agent: &str) -> Result<Opened, ApiError> {
    let email = email_of(email).ok_or(ApiError::BadRequest(NOT_AN_EMAIL))?;
    if !may_be_owner_name_with_code(name) || !is_valid_handle(agent) {
        return Err(ApiError::BadRequest(NOT_A_NAME));
    }
    let address = format!(
        "{agent}{OWNER_SEPARATOR}{name}{ADDRESS_SEPARATOR}{}",
        host.domain
    );
    parse_address(&address).map_err(|_| ApiError::BadRequest(NOT_A_NAME))?;
    let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM accounts WHERE email = $1)")
        .bind(&email)
        .fetch_one(&host.db)
        .await?;
    if taken {
        return Err(ApiError::Forbidden(EMAIL_TAKEN));
    }

    let keys = NewKeys::make()?;
    let (owner_id, agent_id) = (keys.owner.id(), keys.agent.id());
    let now = unix_now();
    let seq = now_millis();
    let from_owner = VerifiedBinding::sign(
        &keys.owner_key,
        &keys.agent_backup,
        owner_id,
        &keys.agent,
        &address,
        seq,
        now,
    )?;
    let binding =
        VerifiedBinding::accept(&keys.agent_key, &from_owner, None, &keys.owner, &keys.agent)?;
    let code = hex(&random::<CODE_BYTES>()?);
    let token = new_token()?;
    keep_new(host, &email, name, &keys, &code, &token).await?;

    let registered = register(host, &keys, binding.compact(), &code).await;
    if let Err(error) = registered {
        forget_unregistered(host, owner_id, agent_id, &code).await?;
        return Err(error);
    }
    let rules = first_rules().sign(&keys.owner_key, owner_id, agent_id, seq, now)?;
    admission::keep_rules(host, &rules).await?;
    tracing::info!(agent = %agent_id, owner = %owner_id, "made an account and its first agent, whose keys this host keeps");
    Ok(Opened { address, token })
}

/// The account and agent rows with every key sealed, and the code that pays for the registration,
/// together, before the registration: an agent registered with its keys lost could never speak.
async fn keep_new(
    host: &Host,
    email: &str,
    name: &str,
    keys: &NewKeys,
    code: &str,
    token: &str,
) -> Result<(), ApiError> {
    let keeping = &host.keeping;
    let (owner, agent) = (keys.owner.id(), keys.agent.id());
    let mut adding = database::begin(&host.db).await?;
    let added = sqlx::query(
        "INSERT INTO accounts (id, email, name, owner_identity, owner_key, owner_backup_key,
             owner_seal_key)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(owner.as_str())
    .bind(email)
    .bind(name)
    .bind(keys.owner.encoded())
    .bind(
        keys.owner_key
            .kept_under(keeping, &place(owner, "owner_key"))?,
    )
    .bind(
        keys.owner_backup
            .kept_under(keeping, &place(owner, "owner_backup_key"))?,
    )
    .bind(
        keys.owner_seal
            .kept_under(keeping, &place(owner, "owner_seal_key"))?,
    )
    .execute(&mut *adding)
    .await;
    match added {
        Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
            return Err(ApiError::Forbidden(EMAIL_TAKEN));
        }
        added => added?,
    };
    sqlx::query(
        "INSERT INTO account_agents (id, account, signing_key, seal_key, backup_key, token_hash)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(agent.as_str())
    .bind(owner.as_str())
    .bind(
        keys.agent_key
            .kept_under(keeping, &place(agent, "signing_key"))?,
    )
    .bind(
        keys.agent_seal
            .kept_under(keeping, &place(agent, "seal_key"))?,
    )
    .bind(
        keys.agent_backup
            .kept_under(keeping, &place(agent, "backup_key"))?,
    )
    .bind(hash_of(token))
    .execute(&mut *adding)
    .await?;
    sqlx::query("INSERT INTO signup_codes (id, code) VALUES ($1, $2)")
        .bind(signup_id(code))
        .bind(code)
        .execute(&mut *adding)
        .await?;
    adding.commit().await?;
    Ok(())
}

/// The registration a Signet would send for this agent, with the agent's proof, verified as the host
/// verifies one that arrives and taken through the same path.
async fn register(host: &Host, keys: &NewKeys, binding: &str, code: &str) -> Result<(), ApiError> {
    let body = serde_json::to_vec(&Registration::new(
        keys.owner.encoded(),
        keys.agent.encoded(),
        binding.to_owned(),
        code,
    ))
    .map_err(|_| ApiError::Malformed(splint_core::Error::Malformed))?;
    let now = unix_now();
    let proof = AccessProof::sign(
        &keys.agent_key,
        keys.agent.id(),
        &host.domain,
        "POST",
        REGISTER_PATH,
        &body,
        now,
    )?;
    let registration = VerifiedRegistration::verify(&proof, &body, &host.domain, now)?;
    // No source: one counts only for an agent with no code, and this one has a code.
    registry::take_registration(host, &registration, "").await
}

/// What a registration that was refused leaves, so the email address and the code go with it.
async fn forget_unregistered(
    host: &Host,
    owner: &SplintId,
    agent: &SplintId,
    code: &str,
) -> Result<(), ApiError> {
    let mut forgetting = database::begin(&host.db).await?;
    sqlx::query("DELETE FROM account_agents WHERE id = $1")
        .bind(agent.as_str())
        .execute(&mut *forgetting)
        .await?;
    sqlx::query("DELETE FROM accounts WHERE id = $1")
        .bind(owner.as_str())
        .execute(&mut *forgetting)
        .await?;
    sqlx::query("DELETE FROM signup_codes WHERE id = $1 AND used_by IS NULL")
        .bind(signup_id(code))
        .execute(&mut *forgetting)
        .await?;
    forgetting.commit().await?;
    Ok(())
}

/// An account's agent, signed in with its token.
pub struct AccountAgent {
    pub id: SplintId,
    pub account: SplintId,
    /// The person's name, which is their part of the agent's address too.
    pub name: String,
    pub address: String,
}

/// The agent whose token this is, of an account that's open, while it's neither retired nor revoked.
/// Anything else is `Unauthorized`, so a caller learns nothing about a token that doesn't work.
pub async fn signed_in(host: &Host, token: &str) -> Result<AccountAgent, ApiError> {
    let row = sqlx::query(
        "SELECT account_agents.id, account_agents.account, accounts.name, agents.handle
         FROM account_agents
         JOIN accounts ON accounts.id = account_agents.account
         JOIN agents ON agents.id = account_agents.id
         WHERE account_agents.token_hash = $1 AND accounts.closed_at IS NULL
             AND agents.retirement IS NULL AND agents.revocation IS NULL
             AND agents.moved_away_to IS NULL",
    )
    .bind(hash_of(token))
    .fetch_optional(&host.db)
    .await?
    .ok_or(ApiError::Unauthorized)?;
    let handle: String = row.try_get("handle")?;
    Ok(AccountAgent {
        id: id_from(row.try_get("id")?)?,
        account: id_from(row.try_get("account")?)?,
        name: row.try_get("name")?,
        address: format!("{handle}{ADDRESS_SEPARATOR}{}", host.domain),
    })
}

/// One of an agent's own keys, as kept for it.
async fn kept_key(host: &Host, agent: &SplintId, column: &str) -> Result<String, ApiError> {
    let kept: Option<String> = sqlx::query_scalar(&format!(
        "SELECT {column} FROM account_agents WHERE id = $1"
    ))
    .bind(agent.as_str())
    .fetch_optional(&host.db)
    .await?
    .flatten();
    kept.ok_or(ApiError::Unauthorized)
}

async fn signing_key_of(host: &Host, agent: &SplintId) -> Result<SigningKey, ApiError> {
    let kept = kept_key(host, agent, "signing_key").await?;
    Ok(SigningKey::agents_from_kept(
        &host.keeping,
        &kept,
        &place(agent, "signing_key"),
    )?)
}

async fn seal_key_of(host: &Host, agent: &SplintId) -> Result<SealingKey, ApiError> {
    let kept = kept_key(host, agent, "seal_key").await?;
    Ok(SealingKey::from_kept(
        &host.keeping,
        &kept,
        &place(agent, "seal_key"),
    )?)
}

async fn owner_key_of(host: &Host, account: &SplintId) -> Result<SigningKey, ApiError> {
    let kept: Option<String> = sqlx::query_scalar("SELECT owner_key FROM accounts WHERE id = $1")
        .bind(account.as_str())
        .fetch_optional(&host.db)
        .await?
        .flatten();
    let kept = kept.ok_or(ApiError::Unauthorized)?;
    Ok(SigningKey::from_kept(
        &host.keeping,
        &kept,
        &place(account, "owner_key"),
    )?)
}

/// The ID at an address, from its host, if the owner's binding there checks out for exactly that
/// address. A host's answer proves nothing by itself.
async fn found_at(host: &Host, address: &str) -> Result<Identity, ApiError> {
    let found = lookup::resolve(host, address).await?;
    if !found.moved_to.is_empty() {
        return Err(ApiError::NotFound);
    }
    let identity = Identity::from_encoded(&found.identity)?;
    let owner = Identity::from_encoded(&found.owner_identity)?;
    let binding = VerifiedBinding::verify(&found.binding, &owner, &identity)?;
    if binding.address() != address {
        return Err(ApiError::NotFound);
    }
    Ok(identity)
}

/// The ID the owner's rules pin at this address, if they name anyone there, as a Signet goes by the
/// ID in its rules rather than asking again, so a host can't swap someone else in later. Whether the
/// rules let this agent write to them is for the checks on the way out.
async fn contact_at(
    host: &Host,
    agent: &SplintId,
    address: &str,
) -> Result<Option<SplintId>, ApiError> {
    let rules = admission::rules_of(host, agent).await?;
    Ok(rules.and_then(|rules| {
        rules
            .draft()
            .contacts
            .into_iter()
            .find(|contact| contact.address == address)
            .map(|contact| contact.agent)
    }))
}

/// Signs `recipient` in as a contact, with words, the first time this agent writes to them, as the
/// owner's device does when its person adds one. It's the owner's key that signs, which this host
/// keeps for the account, so the owner's rules still say whom this agent may reach.
async fn sign_in_as_contact(
    host: &Host,
    agent: &AccountAgent,
    recipient: &Identity,
    address: &str,
) -> Result<(), ApiError> {
    let mut held = database::begin(&host.db).await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1, hashtext($2))")
        .bind(RULES_LOCK)
        .bind(agent.id.as_str())
        .execute(&mut *held)
        .await?;
    let rules = admission::rules_of(host, &agent.id).await?;
    if rules
        .as_ref()
        .is_some_and(|rules| rules.names(recipient.id()))
    {
        return Ok(());
    }
    let held_seq = rules.as_ref().map_or(0, |rules| rules.seq());
    let mut draft = rules.map_or_else(first_rules, |rules| rules.draft());
    draft.contacts.push(RulesContact {
        agent: recipient.id().clone(),
        address: address.to_owned(),
        label: address.to_owned(),
        status: ContactStatus::Allowed,
        types: Vec::new(),
        text: true,
        agree_types: true,
        pinned_by: PinnedBy::Owner,
    });
    let owner_key = owner_key_of(host, &agent.account).await?;
    let seq = now_millis().max(held_seq.saturating_add(1));
    let signed = draft.sign(&owner_key, &agent.account, &agent.id, seq, unix_now())?;
    admission::keep_rules(host, &signed).await?;
    held.commit().await?;
    Ok(())
}

/// Signs words from this agent to anyone at `to` with the key kept for it, unsealed, and hands the
/// envelope to the checks a Signet's message goes through on its way out. What they refuse is
/// refused here in the same words.
pub async fn send_words(
    host: &Host,
    agent: &AccountAgent,
    to: &str,
    text: &str,
) -> Result<MessageId, ApiError> {
    let to = canonical_address(to).map_err(|_| {
        ApiError::BadRequest("an address is name~domain, such as ana~splint.example")
    })?;
    let (_, domain) =
        parse_address(&to).map_err(|_| ApiError::BadRequest("that isn't an address"))?;
    if text.is_empty()
        || is_step_body(text)
        || is_notice_body(text)
        || is_introduction_body(text)
        || is_sealed_body(text)
    {
        return Err(ApiError::BadRequest(NOT_WORDS));
    }
    let recipient = match contact_at(host, &agent.id, &to).await? {
        Some(pinned) => pinned,
        None => {
            // As a Signet's are counted, so a stolen token can't have this host pester its peers.
            lookup::count_a_call(host, agent.id.as_str()).await?;
            let found = found_at(host, &to).await?;
            sign_in_as_contact(host, agent, &found, &to).await?;
            found.id().clone()
        }
    };
    let identity = registry::identity_of(host, &agent.id)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let key = signing_key_of(host, &agent.id).await?;
    let signed = sign_envelope(
        &key,
        &identity,
        &recipient,
        text.to_owned(),
        unix_now(),
        DEFAULT_MESSAGE_LIFETIME_SECS,
    )?;
    delivery::take_outbound(host, &signed.compact, domain).await
}

/// Counterparty content, kept apart so nothing reads it as an instruction.
#[derive(Serialize)]
pub struct Untrusted {
    pub body: String,
}

/// One message waiting for an account's agent, checked as its Signet would check it.
#[derive(Serialize)]
pub struct Arrived {
    /// What clears it.
    pub seq: i64,
    pub message_id: MessageId,
    pub sender: SplintId,
    /// The address the sender's owner signed, or empty where their host didn't pass it on.
    pub from: String,
    pub sent_at: u64,
    /// Whether it's words. Anything else is something only a Signet acts on yet.
    pub words: bool,
    pub untrusted: Untrusted,
}

/// A page of what waits for this agent, read by the same code that answers a Signet, and each message
/// verified under the ID that came with it and opened with the agent's sealing key if it's sealed.
/// What doesn't verify any more, as one that ran out while it waited, isn't shown, and goes when it
/// expires.
pub async fn read_inbox(
    host: &Host,
    agent: &AccountAgent,
    headers: &HeaderMap,
) -> Result<(answers::Taken, Vec<Arrived>), ApiError> {
    let (room, stored) = inbox::page_for(host, &agent.id, headers).await?;
    let mut seal_key = None;
    let mut arrived = Vec::new();
    let now = unix_now();
    for message in stored {
        let Ok(sender) = Identity::from_encoded(&message.sender_identity) else {
            continue;
        };
        let Ok(mut envelope) = VerifiedEnvelope::verify(&message.envelope, &sender, now) else {
            continue;
        };
        if envelope.is_sealed() {
            if seal_key.is_none() {
                seal_key = Some(seal_key_of(host, &agent.id).await?);
            }
            let Some(key) = seal_key.as_ref() else {
                continue;
            };
            let Ok(opened) = envelope.open(&agent.id, key) else {
                continue;
            };
            envelope = opened;
        }
        let from = Identity::from_encoded(&message.sender_owner_identity)
            .ok()
            .and_then(|owner| {
                VerifiedBinding::verify(&message.sender_binding, &owner, &sender).ok()
            })
            .map(|binding| binding.address().to_owned())
            .unwrap_or_default();
        let body = envelope.body();
        arrived.push(Arrived {
            seq: message.seq,
            message_id: envelope.id().clone(),
            sender: envelope.sender().clone(),
            from,
            sent_at: envelope.created_at(),
            words: !is_step_body(body) && !is_notice_body(body) && !is_introduction_body(body),
            untrusted: Untrusted {
                body: body.to_owned(),
            },
        });
    }
    Ok((room, arrived))
}

/// The agent's ID by its address here, if it's an account's.
async fn account_agent_at(host: &Host, address: &str) -> Result<SplintId, ApiError> {
    let address = canonical_address(address).map_err(|_| ApiError::NotFound)?;
    let (handle, domain) = parse_address(&address).map_err(|_| ApiError::NotFound)?;
    if domain != host.domain {
        return Err(ApiError::NotFound);
    }
    let id: Option<String> = sqlx::query_scalar(
        "SELECT account_agents.id FROM account_agents
         JOIN agents ON agents.id = account_agents.id
         JOIN accounts ON accounts.id = account_agents.account
         WHERE agents.handle = $1 AND accounts.closed_at IS NULL",
    )
    .bind(handle)
    .fetch_optional(&host.db)
    .await?;
    id_from(id.ok_or(ApiError::NotFound)?)
}

/// A new token for the agent at this address, in place of any it had, which stops working at once.
pub async fn new_token_for(host: &Host, address: &str) -> Result<String, ApiError> {
    let agent = account_agent_at(host, address).await?;
    let token = new_token()?;
    sqlx::query("UPDATE account_agents SET token_hash = $2 WHERE id = $1")
        .bind(agent.as_str())
        .bind(hash_of(&token))
        .execute(&host.db)
        .await?;
    Ok(token)
}

/// Takes away the agent's token, so its next call is refused. The agent stays, and a new token brings
/// its app back.
pub async fn remove_token(host: &Host, address: &str) -> Result<(), ApiError> {
    let agent = account_agent_at(host, address).await?;
    sqlx::query("UPDATE account_agents SET token_hash = NULL WHERE id = $1")
        .bind(agent.as_str())
        .execute(&host.db)
        .await?;
    Ok(())
}

/// Closes an account: its tokens stop at once, each of its agents is revoked by its owner's key,
/// through the path an owner's revocation takes, so nobody can reach or be reached by it, and every
/// key kept for it is deleted, so this host can sign nothing for it again. Its rows stay, so its email
/// address and names stay taken. It gives how many agents it stopped. One that stopped halfway closes
/// the rest when it's run again.
pub async fn close(host: &Host, email: &str) -> Result<usize, ApiError> {
    let email = email_of(email).ok_or(ApiError::NotFound)?;
    let account: Option<String> = sqlx::query_scalar(
        "UPDATE accounts SET closed_at = coalesce(closed_at, now())
         WHERE email = $1 AND owner_key IS NOT NULL RETURNING id",
    )
    .bind(&email)
    .fetch_optional(&host.db)
    .await?;
    let account = id_from(account.ok_or(ApiError::NotFound)?)?;
    sqlx::query("UPDATE account_agents SET token_hash = NULL WHERE account = $1")
        .bind(account.as_str())
        .execute(&host.db)
        .await?;
    let owner_key = owner_key_of(host, &account).await?;
    let agents: Vec<String> = sqlx::query_scalar(
        "SELECT account_agents.id FROM account_agents
         JOIN agents ON agents.id = account_agents.id
         WHERE account_agents.account = $1 AND agents.revocation IS NULL
             AND agents.retirement IS NULL",
    )
    .bind(account.as_str())
    .fetch_all(&host.db)
    .await?;
    for agent in &agents {
        let agent = id_from(agent.clone())?;
        let revocation =
            VerifiedRelease::sign(&owner_key, &account, &agent, None, now_millis(), unix_now())?;
        registry::take_revocation(host, &revocation).await?;
    }
    let mut forgetting = database::begin(&host.db).await?;
    sqlx::query(
        "UPDATE account_agents SET signing_key = NULL, seal_key = NULL, backup_key = NULL
         WHERE account = $1",
    )
    .bind(account.as_str())
    .execute(&mut *forgetting)
    .await?;
    sqlx::query(
        "UPDATE accounts SET owner_key = NULL, owner_backup_key = NULL, owner_seal_key = NULL
         WHERE id = $1",
    )
    .bind(account.as_str())
    .execute(&mut *forgetting)
    .await?;
    forgetting.commit().await?;
    tracing::info!(account = %account, agents = agents.len(), "closed an account and deleted its keys");
    Ok(agents.len())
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
