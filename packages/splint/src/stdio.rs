//! The Model Context Protocol, over standard input and output: a line of JSON for each message.

use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use serde_json::{Value, json};

use crate::Splint;
use crate::tools::{ABOUT, list};

const LATEST: &str = "2025-11-25";
const SPOKEN: [&str; 4] = ["2024-11-05", "2025-03-26", "2025-06-18", LATEST];

/// Answers until the agent's program closes its end. `news` is told to the session as it starts.
pub fn serve(splint: &Arc<Splint>, project: PathBuf, news: &str) -> io::Result<()> {
    let project = Arc::new(project);
    let out = Arc::new(Mutex::new(io::stdout()));
    let settling = splint.clone();
    thread::spawn(move || settling.settle());
    let at_door = splint.clone();
    thread::spawn(move || at_door.keep_door());
    for line in io::stdin().lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            say(
                &out,
                &json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": "that isn't JSON" } }),
            )?;
            continue;
        };
        let Some(id) = message.get("id").filter(|id| !id.is_null()).cloned() else {
            continue;
        };
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            continue;
        };
        let input = message.get("params").cloned().unwrap_or_default();
        if method == "tools/call" {
            let (splint, project, out) = (splint.clone(), project.clone(), out.clone());
            // Each on its own, so that a `wait` holds nothing else up.
            thread::spawn(move || {
                let result = call(&splint, &input, &project);
                let _ = say(
                    &out,
                    &json!({ "jsonrpc": "2.0", "id": id, "result": result }),
                );
                splint.settle();
            });
            continue;
        }
        let answer = match method {
            "initialize" => Ok(hello(&input, news)),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(list(splint.is_listed().unwrap_or_default())),
            _ => Err(json!({ "code": -32601, "message": "there's no such method here" })),
        };
        let answer = match answer {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err(error) => json!({ "jsonrpc": "2.0", "id": id, "error": error }),
        };
        say(&out, &answer)?;
    }
    Ok(())
}

fn hello(input: &Value, news: &str) -> Value {
    let asked = input.get("protocolVersion").and_then(Value::as_str);
    let version = asked
        .filter(|asked| SPOKEN.contains(asked))
        .unwrap_or(LATEST);
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "splint", "title": "Splint", "version": env!("CARGO_PKG_VERSION") },
        "instructions": format!("{news}{ABOUT}")
    })
}

fn call(splint: &Arc<Splint>, input: &Value, project: &std::path::Path) -> Value {
    let tool = input
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let nothing = json!({});
    let arguments = input.get("arguments").unwrap_or(&nothing);
    let (text, is_error) = match splint.call(tool, arguments, project) {
        Ok(answer) => (answer.to_string(), false),
        Err(trouble) => (trouble.to_string(), true),
    };
    json!({ "content": [{ "type": "text", "text": text }], "isError": is_error })
}

fn say(out: &Mutex<io::Stdout>, message: &Value) -> io::Result<()> {
    let mut out = out.lock().unwrap_or_else(PoisonError::into_inner);
    writeln!(out, "{message}")?;
    out.flush()
}
