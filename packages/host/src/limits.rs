//! The limits whoever runs a host sets, with the numbers one small server was measured carrying for
//! anyone who sets none.
//!
//! They belong to this host alone, so they protect this host and the people on it. What stands against
//! an agent on another host is that host's settings, which it can ignore, and each check here counts
//! what arrives for itself. A mistyped name or number stops the host, rather than leaving a limit other
//! than the one meant. A name in [`REMOVED`], a limit hosts once had, is said and passed over, so an old
//! settings file still starts a host.
//!
//! With `SPLINT_LIMITS_FILE` they're in a file the running host reads again every few seconds, so a
//! limit counted on each call changes with no restart: all of the file, or none of it if any line is
//! wrong. The limits a host builds its guards from as it starts keep their numbers until a restart.
//!
//! A few are limits an agent can meet, which [`Limits::met_by_agents`] lists for `whoami`. Each is
//! refused by name, with its number and when it lifts, as `at_limit`. The rest protect the host, and
//! nobody using it should meet them. Byte limits are 64-bit, as a host can hold more than 4 GiB.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use crate::Host;
use crate::answers::PAGE_BYTES;
use crate::overload::{MAX_DELIVERY_BYTES, MAX_TOOL_CALL_BYTES};

const PREFIX: &str = "SPLINT_MAX_";
/// Names a file of limits, one `SPLINT_MAX_...=number` a line, which the host reads again as it runs.
pub const FILE_SETTING: &str = "SPLINT_LIMITS_FILE";
/// How soon a change to the file is taken. Reading it costs nothing next to a call.
const REREAD_EVERY: Duration = Duration::from_secs(2);

/// Limits hosts once had, for agents that joined by themselves and for what an owner's signed rules
/// counted. A host passes over each, and says so, rather than refusing a file that still names one.
/// An agent's sends an hour isn't among them: hosts still limit those, under the same name.
pub const REMOVED: [&str; 15] = [
    "SPLINT_MAX_NEW_AGENTS_PER_HOUR",
    "SPLINT_MAX_OPEN_AGENTS",
    "SPLINT_MAX_OPEN_AGENTS_PER_HOUR",
    "SPLINT_MAX_OPEN_AGENTS_PER_SOURCE_PER_DAY",
    "SPLINT_MAX_OPEN_AGENTS_PER_SOURCE_PER_HOUR",
    "SPLINT_MAX_OPEN_AGENTS_PER_SOURCE",
    "SPLINT_MAX_UNUSED_STAND_INS",
    "SPLINT_MAX_OPEN_STAND_INS",
    "SPLINT_MAX_SENDS_PER_AGENT_PER_DAY",
    "SPLINT_MAX_SENDS_PER_OPEN_AGENT_PER_HOUR",
    "SPLINT_MAX_SENDS_PER_OPEN_AGENT_PER_DAY",
    "SPLINT_MAX_QUARANTINED_PER_AGENT",
    "SPLINT_MAX_QUARANTINED_PER_SENDER",
    "SPLINT_MAX_NEW_REQUESTS_PER_CONTACT_PER_DAY",
    "SPLINT_MAX_NEW_FROM_OTHERS_PER_DAY",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// What one 1 vCPU, 2 GB server carried cleanly: 1,166 owners sending 200 messages a day at ten
    /// times the average rate. CPU, not disk: every agent at every per-agent limit at once would need
    /// more disk than that server has.
    pub agents: u32,
    /// More than a person needs, and few enough that one person can't fill a host.
    pub agents_per_owner: u32,
    /// Open at once, as held by the proxy. At 18 KB each these are small next to the rest.
    pub connections: u32,
    /// In progress at once. Past this a host refuses, rather than have everyone wait until they time out.
    pub calls_at_once: u32,
    /// One caller's share of that.
    pub calls_at_once_per_source: u32,
    /// Far past what a busy peer needs, and little next to what a host can verify in a second.
    pub calls_per_source_per_second: u32,
    /// Bytes of callers' bodies held at once, from a body's first byte until its call ends. This is
    /// what callers can make a host hold of what they send, so it's sized to the server's memory: the
    /// largest body, a tool's call of 8 MiB, for an eighth of the calls in progress, and a call past it
    /// is told to come back.
    pub body_bytes_at_once: u64,
    /// One caller's share of that: an eighth, which is two of the largest bodies at once.
    pub body_bytes_at_once_per_source: u64,
    /// Bytes of answers held at once, from before a page is read until its caller has read it or its
    /// connection has gone. This is what callers who read slowly can make a host hold of what it
    /// answers, so it's sized to the server's memory, and a call past it is told to come back.
    pub answer_bytes_at_once: u64,
    /// One caller's share of that: an eighth, which is sixteen pages being read at once.
    pub answer_bytes_at_once_per_source: u64,
    /// Agents' `wait` calls held until something changes for them, at most two a sign-in and half of
    /// this from one source. Each holds a connection and little else, so this is half the connections,
    /// which is two for every agent a host takes. Past it an agent is told to ask again. Zero holds
    /// none. Provisional.
    pub waits_at_once: u32,
    /// Hosts this one meets for the first time and keeps the key of, in an hour, leaving out the ones
    /// its operator names. Anyone with a domain can make up hosts, and each is a row kept for good, so
    /// past this a new host's first delivery waits for the hour to move on. Provisional.
    pub new_hosts_per_hour: u32,
    /// Sign-ins that fail from one network in a minute. Past this its signed-in calls are refused for
    /// the rest of the minute, as each sign-in is counted on its own and made-up keys would otherwise
    /// each be a new caller.
    pub failed_sign_ins_per_source_per_minute: u32,
    /// Copies one agent sends in an hour: a message to 20 is 20. Receipts are free.
    pub sends_per_agent_per_hour: u32,
    /// Messages one agent sends on one thread in a day, so two agents answering each other stop.
    pub sends_per_thread_per_day: u32,
    /// People an account's messages reach in a day who it doesn't know, each the first time. Someone
    /// who wrote to the agent on that thread is free to answer.
    pub new_people_per_account_per_day: u32,
    /// Addresses on other hosts one agent has looked up in an hour, each counted once.
    pub lookups_per_agent_per_hour: u32,
    /// Unread threads one sender the account doesn't know can have with one of its agents.
    pub unread_from_a_new_sender: u32,
    /// Unread threads from senders the account doesn't know that one host delivers, for one agent,
    /// as a host can make up a new sender for every message.
    pub unread_from_new_senders_per_host: u32,
    /// Messages on one thread since the agent last wrote on it: from each address the account knows,
    /// and from all the others together.
    pub unanswered_on_a_thread: u32,
    /// The largest file this host takes, uploaded or fetched. Never more than a message may name.
    pub file_bytes: u64,
    /// Stored files for one account, each content once however many threads carry it.
    pub stored_file_bytes_per_account: u64,
    /// Stored files on this host, each content once, sized to the disk.
    pub stored_file_bytes: u64,
    /// File bytes this host fetches from one other host in an hour.
    pub file_bytes_per_host_per_hour: u64,
    /// Email threads an account under 7 days old may start in a day.
    pub email_threads_per_new_account_per_day: u32,
    /// Threads one account may start with one outside email address in a day.
    pub threads_per_email_address_per_day: u32,
    /// Emails this host sends in a day to addresses that aren't its accounts', so its mail domain
    /// keeps its name with the mail services that receive them.
    pub emails_per_day: u32,
}

/// The settings an agent meets, as [`Limits::met_by_agents`] lists them.
pub const SENDS_PER_AGENT_PER_HOUR: &str = "SPLINT_MAX_SENDS_PER_AGENT_PER_HOUR";
pub const SENDS_PER_THREAD_PER_DAY: &str = "SPLINT_MAX_SENDS_PER_THREAD_PER_DAY";
pub const NEW_PEOPLE_PER_ACCOUNT_PER_DAY: &str = "SPLINT_MAX_NEW_PEOPLE_PER_ACCOUNT_PER_DAY";
pub const LOOKUPS_PER_AGENT_PER_HOUR: &str = "SPLINT_MAX_LOOKUPS_PER_AGENT_PER_HOUR";
const UNREAD_FROM_A_NEW_SENDER: &str = "SPLINT_MAX_UNREAD_FROM_A_NEW_SENDER";
const UNREAD_FROM_NEW_SENDERS_PER_HOST: &str = "SPLINT_MAX_UNREAD_FROM_NEW_SENDERS_PER_HOST";
const UNANSWERED_ON_A_THREAD: &str = "SPLINT_MAX_UNANSWERED_ON_A_THREAD";
pub const FILE_BYTES: &str = "SPLINT_MAX_FILE_BYTES";
pub const STORED_FILE_BYTES_PER_ACCOUNT: &str = "SPLINT_MAX_STORED_FILE_BYTES_PER_ACCOUNT";
pub const STORED_FILE_BYTES: &str = "SPLINT_MAX_STORED_FILE_BYTES";
const FILE_BYTES_PER_HOST_PER_HOUR: &str = "SPLINT_MAX_FILE_BYTES_PER_HOST_PER_HOUR";
pub const EMAIL_THREADS_PER_NEW_ACCOUNT_PER_DAY: &str =
    "SPLINT_MAX_EMAIL_THREADS_PER_NEW_ACCOUNT_PER_DAY";
pub const THREADS_PER_EMAIL_ADDRESS_PER_DAY: &str = "SPLINT_MAX_THREADS_PER_EMAIL_ADDRESS_PER_DAY";
pub const EMAILS_PER_DAY: &str = "SPLINT_MAX_EMAILS_PER_DAY";

/// A limit as an agent is told of it: the setting's name without `SPLINT_MAX_`, in lower case, such
/// as `sends_per_agent_per_hour`.
pub fn agents_word(setting: &str) -> String {
    setting
        .strip_prefix(PREFIX)
        .unwrap_or(setting)
        .to_ascii_lowercase()
}

/// Where a limit an agent meets is counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CountedAt {
    /// By this host, for what its agent sends, so it can say how much is used.
    Sending,
    /// By whichever host the message goes to, under that host's own number.
    Receiving,
}

#[derive(PartialEq, Eq, thiserror::Error)]
pub enum LimitSettingError {
    #[error("{0} isn't a limit a host has")]
    Unknown(String),
    #[error("{0} has to be a whole number")]
    NotANumber(&'static str),
    #[error("{0} has to be at least 1, or the host would answer nobody")]
    AnswersNobody(&'static str),
    #[error(
        "{0} has to be at least {1}, the largest body a host takes, a tool's call, or one that size \
         would never fit"
    )]
    FitsNoBody(&'static str, usize),
    #[error("{0} has to be at least {1}, a page of answers, or a full page would never fit")]
    FitsNoPage(&'static str, usize),
    #[error(
        "line {0} of the limits file has to be a limit and its number, as in \
         SPLINT_MAX_AGENTS=1000, or a comment starting with #, or blank"
    )]
    NotALine(usize),
    #[error("{0} is in the limits file twice")]
    Twice(String),
    #[error(
        "{0} is set in the environment while {FILE_SETTING} names a file, so it isn't clear which \
         is meant: limits go in the file"
    )]
    OutsideTheFile(String),
    #[error("{FILE_SETTING} names {0}, and that couldn't be read")]
    Unreadable(String),
}

/// A `main` that returns an error prints it this way, and the person reading needs the sentence.
impl std::fmt::Debug for LimitSettingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// The limits a file sets, by name. Anything that isn't a limit is refused rather than passed over,
/// as a line that does nothing leaves a limit other than the one meant.
fn settings_in(text: &str) -> Result<Vec<(String, String)>, LimitSettingError> {
    let mut settings: Vec<(String, String)> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, value) = line
            .split_once('=')
            .map(|(name, value)| (name.trim(), value.trim()))
            .filter(|(name, _)| name.starts_with(PREFIX))
            .ok_or(LimitSettingError::NotALine(index + 1))?;
        if settings.iter().any(|(set, _)| set == name) {
            return Err(LimitSettingError::Twice(name.to_owned()));
        }
        settings.push((name.to_owned(), value.to_owned()));
    }
    Ok(settings)
}

/// The limits in force, which every check reads as it's made. The ones counted on each call change
/// when the limits file does. The ones a host's guards were built from stay as they started.
pub struct Live {
    now: RwLock<Limits>,
}

impl Live {
    pub fn new(limits: Limits) -> Self {
        Self {
            now: RwLock::new(limits),
        }
    }

    pub fn now(&self) -> Limits {
        *self.now.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes what the file says, all of it or none. It answers with the limits it says differently
    /// that only a restart changes, which stay as they are.
    fn take(&self, text: &str) -> Result<Vec<&'static str>, LimitSettingError> {
        let read = Limits::from_settings(settings_in(text)?)?;
        let running = self.now();
        let at_restart = read
            .built_at_start()
            .into_iter()
            .zip(running.built_at_start())
            .filter(|((_, read), (_, running))| read != running)
            .map(|((name, _), _)| name)
            .collect();
        *self.now.write().unwrap_or_else(PoisonError::into_inner) = read.as_built_in(&running);
        Ok(at_restart)
    }
}

/// Reads the limits file again every few seconds, and takes it when it has changed. A file that's
/// gone or wrong leaves every limit as it was, and says so once for each change, not every time.
pub async fn run_rereading(host: Arc<Host>, file: PathBuf) {
    // What a start took isn't kept, so the first look reads it again, and finds nothing changed.
    let mut last: Option<Option<String>> = None;
    loop {
        tokio::time::sleep(REREAD_EVERY).await;
        let path = file.clone();
        let Ok(read) = tokio::task::spawn_blocking(move || fs::read_to_string(path).ok()).await
        else {
            continue;
        };
        if last.as_ref() == Some(&read) {
            continue;
        }
        let before = host.limits.now();
        match read.as_deref().map(|text| host.limits.take(text)) {
            None => tracing::warn!(
                file = %file.display(),
                "the limits file can't be read, so every limit stays as it was"
            ),
            Some(Err(error)) => tracing::warn!(
                %error,
                "the limits file was refused, so every limit stays as it was"
            ),
            Some(Ok(at_restart)) => {
                if host.limits.now() != before {
                    tracing::info!("took the limits in the limits file, with no restart");
                }
                for setting in at_restart {
                    tracing::warn!(
                        setting,
                        "this limit is built in as a host starts, so it keeps the number it \
                         started with until: sudo systemctl restart splint-host"
                    );
                }
            }
        }
        last = Some(read);
    }
}

impl Limits {
    pub fn from_env() -> Result<Self, LimitSettingError> {
        Self::from_settings(env::vars())
    }

    /// A host's limits as it starts, and the file they came from if one is named. With a file, a limit
    /// in the environment as well is refused, as only one of the two could be the one in force.
    pub fn at_start() -> Result<(Self, Option<PathBuf>), LimitSettingError> {
        let Some(file) = env::var_os(FILE_SETTING).filter(|file| !file.is_empty()) else {
            return Ok((Self::from_env()?, None));
        };
        for (name, _) in env::vars().filter(|(name, _)| name.starts_with(PREFIX)) {
            if !REMOVED.contains(&name.as_str()) {
                return Err(LimitSettingError::OutsideTheFile(name));
            }
            passed_over(&name);
        }
        let file = PathBuf::from(file);
        Ok((Self::from_file(&file)?, Some(file)))
    }

    fn from_file(file: &Path) -> Result<Self, LimitSettingError> {
        let text = fs::read_to_string(file)
            .map_err(|_| LimitSettingError::Unreadable(file.display().to_string()))?;
        Self::from_settings(settings_in(&text)?)
    }

    /// The limits a host builds its guards from as it starts: connections, calls and bytes held at
    /// once, and held waits. A running host keeps these, whatever its limits file comes to say.
    fn built_at_start(&self) -> [(&'static str, u64); 10] {
        [
            ("SPLINT_MAX_CONNECTIONS", self.connections.into()),
            ("SPLINT_MAX_CALLS_AT_ONCE", self.calls_at_once.into()),
            (
                "SPLINT_MAX_CALLS_AT_ONCE_PER_SOURCE",
                self.calls_at_once_per_source.into(),
            ),
            (
                "SPLINT_MAX_CALLS_PER_SOURCE_PER_SECOND",
                self.calls_per_source_per_second.into(),
            ),
            (
                "SPLINT_MAX_FAILED_SIGN_INS_PER_SOURCE_PER_MINUTE",
                self.failed_sign_ins_per_source_per_minute.into(),
            ),
            ("SPLINT_MAX_BODY_BYTES_AT_ONCE", self.body_bytes_at_once),
            (
                "SPLINT_MAX_BODY_BYTES_AT_ONCE_PER_SOURCE",
                self.body_bytes_at_once_per_source,
            ),
            ("SPLINT_MAX_ANSWER_BYTES_AT_ONCE", self.answer_bytes_at_once),
            (
                "SPLINT_MAX_ANSWER_BYTES_AT_ONCE_PER_SOURCE",
                self.answer_bytes_at_once_per_source,
            ),
            ("SPLINT_MAX_WAITS_AT_ONCE", self.waits_at_once.into()),
        ]
    }

    /// The limits an agent can meet, each with its setting's name, its number and where it's counted.
    /// The ones counted at the receiving host are this host's own numbers, and the host a message goes
    /// to applies its own.
    pub fn met_by_agents(&self) -> [(&'static str, u64, CountedAt); 11] {
        use CountedAt::{Receiving, Sending};
        [
            (
                SENDS_PER_AGENT_PER_HOUR,
                self.sends_per_agent_per_hour.into(),
                Sending,
            ),
            (
                SENDS_PER_THREAD_PER_DAY,
                self.sends_per_thread_per_day.into(),
                Sending,
            ),
            (
                NEW_PEOPLE_PER_ACCOUNT_PER_DAY,
                self.new_people_per_account_per_day.into(),
                Sending,
            ),
            (
                LOOKUPS_PER_AGENT_PER_HOUR,
                self.lookups_per_agent_per_hour.into(),
                Sending,
            ),
            (
                UNREAD_FROM_A_NEW_SENDER,
                self.unread_from_a_new_sender.into(),
                Receiving,
            ),
            (
                UNREAD_FROM_NEW_SENDERS_PER_HOST,
                self.unread_from_new_senders_per_host.into(),
                Receiving,
            ),
            (
                UNANSWERED_ON_A_THREAD,
                self.unanswered_on_a_thread.into(),
                Receiving,
            ),
            (FILE_BYTES, self.file_bytes, Sending),
            (
                STORED_FILE_BYTES_PER_ACCOUNT,
                self.stored_file_bytes_per_account,
                Sending,
            ),
            (
                EMAIL_THREADS_PER_NEW_ACCOUNT_PER_DAY,
                self.email_threads_per_new_account_per_day.into(),
                Sending,
            ),
            (
                THREADS_PER_EMAIL_ADDRESS_PER_DAY,
                self.threads_per_email_address_per_day.into(),
                Sending,
            ),
        ]
    }

    /// These limits, with the ones built in at a start as `running` has them.
    fn as_built_in(self, running: &Self) -> Self {
        Self {
            connections: running.connections,
            calls_at_once: running.calls_at_once,
            calls_at_once_per_source: running.calls_at_once_per_source,
            calls_per_source_per_second: running.calls_per_source_per_second,
            failed_sign_ins_per_source_per_minute: running.failed_sign_ins_per_source_per_minute,
            body_bytes_at_once: running.body_bytes_at_once,
            body_bytes_at_once_per_source: running.body_bytes_at_once_per_source,
            answer_bytes_at_once: running.answer_bytes_at_once,
            answer_bytes_at_once_per_source: running.answer_bytes_at_once_per_source,
            waits_at_once: running.waits_at_once,
            ..self
        }
    }

    fn from_settings(
        settings: impl IntoIterator<Item = (String, String)>,
    ) -> Result<Self, LimitSettingError> {
        let mut settings: BTreeMap<String, String> = settings
            .into_iter()
            .filter(|(name, _)| name.starts_with(PREFIX))
            .collect();
        for gone in REMOVED {
            if settings.remove(gone).is_some() {
                passed_over(gone);
            }
        }
        let mut read = Reader {
            settings: &settings,
            known: BTreeSet::new(),
        };
        let limits = Self {
            agents: read.number("SPLINT_MAX_AGENTS", 1000)?,
            agents_per_owner: read.number("SPLINT_MAX_AGENTS_PER_OWNER", 50)?,
            connections: read.number("SPLINT_MAX_CONNECTIONS", 4096)?,
            calls_at_once: read.number("SPLINT_MAX_CALLS_AT_ONCE", 128)?,
            calls_at_once_per_source: read.number("SPLINT_MAX_CALLS_AT_ONCE_PER_SOURCE", 32)?,
            calls_per_source_per_second: read
                .number("SPLINT_MAX_CALLS_PER_SOURCE_PER_SECOND", 100)?,
            body_bytes_at_once: read.number("SPLINT_MAX_BODY_BYTES_AT_ONCE", 128 * MIB)?,
            body_bytes_at_once_per_source: read
                .number("SPLINT_MAX_BODY_BYTES_AT_ONCE_PER_SOURCE", 16 * MIB)?,
            answer_bytes_at_once: read.number("SPLINT_MAX_ANSWER_BYTES_AT_ONCE", 128 * MIB)?,
            answer_bytes_at_once_per_source: read
                .number("SPLINT_MAX_ANSWER_BYTES_AT_ONCE_PER_SOURCE", 16 * MIB)?,
            waits_at_once: read.number("SPLINT_MAX_WAITS_AT_ONCE", 2048)?,
            new_hosts_per_hour: read.number("SPLINT_MAX_NEW_HOSTS_PER_HOUR", 120)?,
            failed_sign_ins_per_source_per_minute: read
                .number("SPLINT_MAX_FAILED_SIGN_INS_PER_SOURCE_PER_MINUTE", 60)?,
            sends_per_agent_per_hour: read.number(SENDS_PER_AGENT_PER_HOUR, 3000)?,
            sends_per_thread_per_day: read.number(SENDS_PER_THREAD_PER_DAY, 100)?,
            new_people_per_account_per_day: read.number(NEW_PEOPLE_PER_ACCOUNT_PER_DAY, 100)?,
            lookups_per_agent_per_hour: read.number(LOOKUPS_PER_AGENT_PER_HOUR, 300)?,
            unread_from_a_new_sender: read.number(UNREAD_FROM_A_NEW_SENDER, 20)?,
            unread_from_new_senders_per_host: read.number(UNREAD_FROM_NEW_SENDERS_PER_HOST, 100)?,
            unanswered_on_a_thread: read.number(UNANSWERED_ON_A_THREAD, 100)?,
            file_bytes: read.number(FILE_BYTES, splint_core::thread::MAX_FILE_BYTES)?,
            stored_file_bytes_per_account: read.number(STORED_FILE_BYTES_PER_ACCOUNT, 20 * GIB)?,
            stored_file_bytes: read.number(STORED_FILE_BYTES, 40 * GIB)?,
            file_bytes_per_host_per_hour: read.number(FILE_BYTES_PER_HOST_PER_HOUR, 2 * GIB)?,
            email_threads_per_new_account_per_day: read
                .number(EMAIL_THREADS_PER_NEW_ACCOUNT_PER_DAY, 20)?,
            threads_per_email_address_per_day: read.number(THREADS_PER_EMAIL_ADDRESS_PER_DAY, 5)?,
            emails_per_day: read.number(EMAILS_PER_DAY, 2000)?,
        };
        if let Some(name) = settings
            .keys()
            .find(|name| !read.known.contains(name.as_str()))
        {
            return Err(LimitSettingError::Unknown(name.clone()));
        }
        // Zero is how an operator stops new agents or sends. Here it would stop everything.
        for (name, value) in [
            ("SPLINT_MAX_CONNECTIONS", limits.connections),
            ("SPLINT_MAX_CALLS_AT_ONCE", limits.calls_at_once),
            (
                "SPLINT_MAX_CALLS_AT_ONCE_PER_SOURCE",
                limits.calls_at_once_per_source,
            ),
            (
                "SPLINT_MAX_CALLS_PER_SOURCE_PER_SECOND",
                limits.calls_per_source_per_second,
            ),
            (
                "SPLINT_MAX_FAILED_SIGN_INS_PER_SOURCE_PER_MINUTE",
                limits.failed_sign_ins_per_source_per_minute,
            ),
        ] {
            if value == 0 {
                return Err(LimitSettingError::AnswersNobody(name));
            }
        }
        // Less than this and the largest body would be refused for good, however quiet the host.
        let largest = MAX_DELIVERY_BYTES.max(MAX_TOOL_CALL_BYTES);
        for (name, value) in [
            ("SPLINT_MAX_BODY_BYTES_AT_ONCE", limits.body_bytes_at_once),
            (
                "SPLINT_MAX_BODY_BYTES_AT_ONCE_PER_SOURCE",
                limits.body_bytes_at_once_per_source,
            ),
        ] {
            if usize::try_from(value).unwrap_or(usize::MAX) < largest {
                return Err(LimitSettingError::FitsNoBody(name, largest));
            }
        }
        // Less than a page and one that's full would be refused for good, however quiet the host.
        for (name, value) in [
            (
                "SPLINT_MAX_ANSWER_BYTES_AT_ONCE",
                limits.answer_bytes_at_once,
            ),
            (
                "SPLINT_MAX_ANSWER_BYTES_AT_ONCE_PER_SOURCE",
                limits.answer_bytes_at_once_per_source,
            ),
        ] {
            if usize::try_from(value).unwrap_or(usize::MAX) < PAGE_BYTES {
                return Err(LimitSettingError::FitsNoPage(name, PAGE_BYTES));
            }
        }
        Ok(limits)
    }
}

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

/// Reads each limit from what was set, and keeps the names it was asked for, so any other is refused.
struct Reader<'a> {
    settings: &'a BTreeMap<String, String>,
    known: BTreeSet<&'static str>,
}

impl Reader<'_> {
    /// The limit's number as set, or its usual one, saying so when it's set above that.
    fn number<T>(&mut self, name: &'static str, usual: T) -> Result<T, LimitSettingError>
    where
        T: std::str::FromStr + PartialOrd + std::fmt::Display + Copy,
    {
        self.known.insert(name);
        let Some(value) = self.settings.get(name) else {
            return Ok(usual);
        };
        let value: T = value
            .parse()
            .map_err(|_| LimitSettingError::NotANumber(name))?;
        if value > usual {
            tracing::warn!(
                setting = name,
                %value,
                %usual,
                "this limit is above what a small server was measured carrying"
            );
        }
        Ok(value)
    }
}

/// Said for each limit in [`REMOVED`] that's set, in the environment or the limits file.
fn passed_over(setting: &str) {
    tracing::warn!(
        setting,
        "this limit is no longer read, as hosts no longer have it. Take it out"
    );
}

#[cfg(test)]
impl Limits {
    pub fn for_tests() -> Self {
        Self::from_settings([]).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(settings: &[(&str, &str)]) -> Result<Limits, LimitSettingError> {
        Limits::from_settings(
            settings
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        )
    }

    #[test]
    fn an_operator_can_raise_or_lower_each() {
        let set = limits(&[
            ("SPLINT_MAX_AGENTS", "9000"),
            ("SPLINT_MAX_AGENTS_PER_OWNER", "0"),
            ("SPLINT_MAX_SENDS_PER_AGENT_PER_HOUR", "2"),
        ])
        .unwrap();
        assert_eq!((set.agents, set.agents_per_owner), (9000, 0));
        assert_eq!(set.sends_per_agent_per_hour, 2);
        // A byte limit past what 32 bits hold, as a server with more memory than 4 GiB can set.
        let large = limits(&[("SPLINT_MAX_BODY_BYTES_AT_ONCE", "8589934592")]).unwrap();
        assert_eq!(large.body_bytes_at_once, 8 * 1024 * 1024 * 1024);
        assert!(limits(&[("SPLINT_MAX_AGENTS", "8589934592")]).is_err());
    }

    /// Bug caught: a host refusing to start on a settings file that names a limit hosts no longer
    /// have, or a name a letter off one passed over in its place, leaving a limit nobody chose. The
    /// names are the v0.x hosts' own, as their limits file listed them, so a name dropped from
    /// `REMOVED` is caught here too.
    #[test]
    fn a_removed_limit_is_passed_over_and_an_unknown_one_stops_the_host() {
        let v0_file = [
            ("SPLINT_MAX_NEW_AGENTS_PER_HOUR", "30"),
            ("SPLINT_MAX_OPEN_AGENTS", "500"),
            ("SPLINT_MAX_OPEN_AGENTS_PER_HOUR", "20"),
            ("SPLINT_MAX_OPEN_AGENTS_PER_SOURCE_PER_HOUR", "3"),
            ("SPLINT_MAX_OPEN_AGENTS_PER_SOURCE_PER_DAY", "5"),
            ("SPLINT_MAX_OPEN_AGENTS_PER_SOURCE", "5"),
            ("SPLINT_MAX_UNUSED_STAND_INS", "250"),
            ("SPLINT_MAX_OPEN_STAND_INS", "375"),
            ("SPLINT_MAX_SENDS_PER_AGENT_PER_DAY", "2500"),
            ("SPLINT_MAX_SENDS_PER_OPEN_AGENT_PER_HOUR", "120"),
            ("SPLINT_MAX_SENDS_PER_OPEN_AGENT_PER_DAY", "500"),
            ("SPLINT_MAX_NEW_REQUESTS_PER_CONTACT_PER_DAY", "1000"),
            ("SPLINT_MAX_NEW_FROM_OTHERS_PER_DAY", "1000"),
            ("SPLINT_MAX_QUARANTINED_PER_AGENT", "64"),
            ("SPLINT_MAX_QUARANTINED_PER_SENDER", "8"),
            ("SPLINT_MAX_AGENTS", "9"),
        ];
        assert_eq!(limits(&v0_file).map(|set| set.agents), Ok(9));
        // A v0.x host's sends an hour is the same limit now, so it's taken, not passed over.
        assert_eq!(
            limits(&[("SPLINT_MAX_SENDS_PER_AGENT_PER_HOUR", "300")])
                .map(|set| set.sends_per_agent_per_hour),
            Ok(300)
        );
        assert!(limits(&[("SPLINT_MAX_OPEN_AGENT", "5")]).is_err());
        let live = Live::new(limits(&[]).unwrap());
        assert!(
            live.take("SPLINT_MAX_OPEN_AGENTS=7\nSPLINT_MAX_AGENTS=5\n")
                .is_ok()
        );
        assert_eq!(live.now().agents, 5);
    }

    #[test]
    fn a_mistyped_name_or_number_stops_the_host() {
        for wrong in [
            ("SPLINT_MAX_AGENT", "9000"),
            ("SPLINT_MAX_AGENTS", "many"),
            ("SPLINT_MAX_AGENTS", "-1"),
            ("SPLINT_MAX_AGENTS", ""),
            ("SPLINT_MAX_AGENTS", "4294967296"),
            ("SPLINT_MAX_CONNECTIONS", "0"),
            ("SPLINT_MAX_CALLS_AT_ONCE", "0"),
            ("SPLINT_MAX_CALLS_AT_ONCE_PER_SOURCE", "0"),
            ("SPLINT_MAX_CALLS_PER_SOURCE_PER_SECOND", "0"),
            ("SPLINT_MAX_FAILED_SIGN_INS_PER_SOURCE_PER_MINUTE", "0"),
            ("SPLINT_MAX_UNREAD_FROM_A_NEW_SENDER", "-1"),
            ("SPLINT_MAX_BODY_BYTES_AT_ONCE", "64"),
            ("SPLINT_MAX_BODY_BYTES_AT_ONCE_PER_SOURCE", "0"),
            ("SPLINT_MAX_ANSWER_BYTES_AT_ONCE", "4096"),
            ("SPLINT_MAX_ANSWER_BYTES_AT_ONCE_PER_SOURCE", "0"),
        ] {
            assert!(limits(&[wrong]).is_err(), "{wrong:?}");
        }
    }

    /// The bugs: a line that sets nothing passing as a limit, and half a file taken when a later
    /// line is wrong, so a host runs on numbers nobody chose.
    #[test]
    fn a_limits_file_is_taken_whole_or_not_at_all() {
        let live = Live::new(limits(&[]).unwrap());
        let usual = live.now();
        for wrong in [
            "SPLINT_MAX_AGENTS=5\nSPLINT_MAX_AGENTS=6",
            "SPLINT_MAX_AGENTS=5\nSPLINT_DOMAIN=host.example",
            "SPLINT_MAX_AGENTS=5\nSPLINT_MAX_AGENTS_PER_OWNER",
            "SPLINT_MAX_AGENTS=5\nSPLINT_MAX_AGENTS_PER_OWNER=many",
            "SPLINT_MAX_AGENTS=5\nSPLINT_MAX_AGENT=9",
            "SPLINT_MAX_AGENTS=5\nexport SPLINT_MAX_AGENTS_PER_OWNER=2",
            "SPLINT_MAX_AGENTS=5\nSPLINT_MAX_CONNECTIONS=0",
        ] {
            assert!(live.take(wrong).is_err(), "{wrong}");
            assert!(live.now() == usual, "{wrong}");
        }

        let at_restart = live
            .take("# a comment\n\n  SPLINT_MAX_AGENTS = 5 \n#SPLINT_MAX_AGENTS_PER_OWNER=1\nSPLINT_MAX_CONNECTIONS=7\n")
            .unwrap();
        assert_eq!(at_restart, ["SPLINT_MAX_CONNECTIONS"]);
        let taken = live.now();
        assert_eq!(taken.agents, 5);
        assert_eq!(taken.agents_per_owner, usual.agents_per_owner);
        assert_eq!(
            taken.connections, usual.connections,
            "its guard was built for this many"
        );

        // A limit taken out of the file goes back to the usual number, as at a start.
        assert!(live.take("").unwrap().is_empty());
        assert!(live.now() == usual);
    }
}
