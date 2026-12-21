//! Splint on a person's own computer. It holds their agent's keys, seals what it sends, opens what it
//! gets, and gives the agent its tools. See `docs/program.md`.

mod attach;
mod contacts;
mod direct;
mod here;
mod home;
mod join;
mod kin;
mod mail;
mod post;
mod stdio;
mod tools;
mod trouble;
mod wake;
mod web;

use std::env;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use splint_message::{Id, is_name};

use crate::home::Home;
use crate::mail::Waiting;
use crate::tools::list;
use crate::trouble::{Result, Trouble};
use crate::web::{ANSWERED, Web};

const USAGE: &str = "\
splint agent <name>                  give an agent its tools, over standard input and output
splint use <name>                    show the same tools, for use from a shell
splint use <name> <tool> ['<json>']  use one of them once, and print its answer
splint wake <name>                   wait for an answer to a session, whose details come on standard input
splint leave <name>                  have its host forget it, and drop its keys
splint version                       say which version this is

<name> is what this computer calls the agent. Each has its own folder in ~/.splint/v1.
SPLINT_SESSION is the session it's in, so that an answer comes back to the one that asked.
";
/// Tells the program that ran `wake` to give the session what was said.
const WOKEN: u8 = 2;
/// How long each call can take while a session starts. All of them together get twice that, as some
/// apps give up on a server that hasn't answered in 10 seconds.
const HURRIED: Duration = Duration::from_secs(3);

/// One agent, on this computer.
pub struct Splint {
    /// The first part of its address, unless its person picked another.
    name: String,
    home: Home,
    web: Web,
    /// The last message left at the host for now, and when it was.
    skipped: Mutex<Option<(u64, Instant)>>,
    waiting: Mutex<Waiting>,
}

#[cfg(test)]
impl Splint {
    fn in_a_test(name: &str) -> Self {
        let folder = format!("splint-{name}-{}", std::process::id());
        Self {
            name: name.to_owned(),
            home: Home::open(&env::temp_dir().join(folder)).unwrap(),
            web: Web::new(Duration::from_secs(1)),
            skipped: Mutex::default(),
            waiting: Mutex::default(),
        }
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// A thread as an agent sees it.
pub fn short(id: &Id) -> String {
    URL_SAFE_NO_PAD.encode(id)
}

pub fn thread_id(text: &str) -> Result<Id> {
    URL_SAFE_NO_PAD
        .decode(text)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| Trouble::say("that isn't a thread. `read` shows them"))
}

fn open(name: &str, patience: Duration) -> Result<Arc<Splint>> {
    if !is_name(name) {
        return Err(Trouble::say(
            "a name is up to 32 lowercase letters, digits and hyphens",
        ));
    }
    let home = env::home_dir()
        .ok_or_else(|| Trouble::say("this account has no home folder to keep keys in"))?;
    let splint = Splint {
        name: name.to_owned(),
        home: Home::open(&home.join(".splint").join("v1").join(name))?,
        web: Web::new(patience),
        skipped: Mutex::default(),
        waiting: Mutex::default(),
    };
    splint.show_up()?;
    Ok(Arc::new(splint))
}

/// Where a tool is used from.
#[derive(Clone)]
pub struct Place {
    /// The folder that files can be sent from.
    pub project: PathBuf,
    /// The session that answers go back to, if the agent's app says.
    pub session: Option<String>,
}

fn place() -> io::Result<Place> {
    Ok(Place {
        project: env::current_dir()?,
        session: env::var("SPLINT_SESSION")
            .ok()
            .filter(|session| !session.is_empty()),
    })
}

/// What a session hears as it starts. What goes wrong here it hears of from the tools.
fn news(name: &str) -> String {
    let (say, heard) = mpsc::channel();
    let name = name.to_owned();
    thread::spawn(move || {
        if let Ok(news) = open(&name, HURRIED).and_then(|splint| splint.news()) {
            let _ = say.send(news);
        }
    });
    heard.recv_timeout(HURRIED * 2).unwrap_or_default()
}

/// One tool, used once: the same as over MCP, for an agent that has only a shell.
fn use_once(splint: &Arc<Splint>, tool: &str, input: &str) -> Result<Value> {
    let input = serde_json::from_str(input).map_err(|_| {
        Trouble::say(r#"what a tool is given is JSON, such as '{"who":"ana~splint.example"}'"#)
    })?;
    splint.call(tool, &input, &place()?)
}

/// The session a hook is for, from what it's given.
fn session_of_hook() -> Result<String> {
    let mut given = String::new();
    io::stdin().take(1024 * 1024).read_to_string(&mut given)?;
    let given: Value = serde_json::from_str(&given).unwrap_or_default();
    let session = given.get("session_id").and_then(Value::as_str);
    Ok(session.unwrap_or_default().to_owned())
}

fn run(args: &[&str]) -> Result<ExitCode> {
    match args {
        ["agent", name] => {
            let splint = open(name, ANSWERED)?;
            // Before any mail is answered, as the answers say whether its door is open.
            let at_door = splint.clone();
            thread::spawn(move || at_door.keep_door());
            stdio::serve(&splint, &place()?, &news(name))?;
        }
        ["use", name, asked @ ..] if asked.len() <= 2 => {
            let splint = open(name, ANSWERED)?;
            let answer = match asked {
                [tool, input] => use_once(&splint, tool, input)?,
                [tool] => use_once(&splint, tool, "{}")?,
                _ => list(splint.is_listed()?),
            };
            writeln!(io::stdout(), "{answer:#}")?;
            splint.settle();
        }
        // A session's hook runs this. What goes wrong is nothing for it to stop over.
        ["wake", name] => {
            let woken = || open(name, ANSWERED)?.wake(&session_of_hook()?);
            if let Ok(Some(line)) = woken() {
                writeln!(io::stderr(), "{line}")?;
                return Ok(ExitCode::from(WOKEN));
            }
        }
        ["leave", name] => {
            let address = open(name, ANSWERED)?.leave()?;
            writeln!(
                io::stdout(),
                "{address} is gone. Its messages are still on this computer."
            )?;
        }
        ["version"] => writeln!(io::stdout(), "v{}", env!("CARGO_PKG_VERSION"))?,
        _ => {
            write!(io::stderr(), "{USAGE}")?;
            return Ok(ExitCode::FAILURE);
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    run(&args).unwrap_or_else(|trouble| {
        let _ = writeln!(io::stderr(), "splint: {trouble}");
        ExitCode::FAILURE
    })
}
