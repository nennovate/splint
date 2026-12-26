//! What an agent may not send, however it was talked into it: anything outside its project's folder,
//! anything hidden in it, and keys.

use std::path::{Component, Path};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use splint_message::{MAX_FILE_BYTES, SECRET_LEN};

use crate::trouble::{Result, Trouble};

/// How the common kinds of key start, each with at least 16 more letters and digits after it.
const KEY_STARTS: [&str; 14] = [
    "AGE-SECRET-KEY-1",
    "AIza",
    "AKIA",
    "ghp_",
    "gho_",
    "ghs_",
    "github_pat_",
    "glpat-",
    "npm_",
    "sk-ant-",
    "sk-proj-",
    "sk_live_",
    "xoxb-",
    "xoxp-",
];

/// The name and bytes of a file under `project`, where the agent is working.
pub fn read(project: &Path, asked: &str) -> Result<(String, Vec<u8>)> {
    let refuse = |why: &str| Err(Trouble::say(format!("{asked} wasn't sent: {why}")));
    let project = project.canonicalize()?;
    let home = std::env::home_dir().and_then(|home| home.canonicalize().ok());
    if home.is_none_or(|home| home.starts_with(&project)) {
        return refuse("this agent isn't working in a project's folder, so it can't send files");
    }
    // Links are followed first, so one inside the folder can't reach out of it.
    let Ok(path) = project.join(asked).canonicalize() else {
        return refuse("there's no such file");
    };
    let Ok(inside) = path.strip_prefix(&project) else {
        return refuse("only files in this project's folder can be sent");
    };
    let hidden = |part: Component<'_>| part.as_os_str().to_string_lossy().starts_with('.');
    if inside.components().any(hidden) {
        return refuse("hidden files, such as .env, are never sent");
    }
    let about = path.metadata()?;
    if !about.is_file() {
        return refuse("it isn't a file");
    }
    if about.len() > MAX_FILE_BYTES as u64 {
        return refuse("a file can be up to 25 MiB");
    }
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return refuse("its name isn't readable text");
    };
    Ok((name.to_owned(), std::fs::read(&path)?))
}

/// Refuses words or a file with a private key or an access key in them. It catches a mistake or a
/// trick, and not someone set on hiding one.
pub fn refuse_keys(what: &str, bytes: &[u8], own: &[u8; SECRET_LEN]) -> Result<()> {
    let hex: String = own.iter().map(|byte| format!("{byte:02x}")).collect();
    let own_ways = [
        own.to_vec(),
        hex.into_bytes(),
        URL_SAFE_NO_PAD.encode(own).into_bytes(),
        STANDARD_NO_PAD.encode(own).into_bytes(),
    ];
    let private_key = has(bytes, b"-----BEGIN ") && has(bytes, b"PRIVATE KEY-----");
    let starts_a_key = |start: &&str| {
        let start = start.as_bytes();
        bytes
            .windows(start.len() + 16)
            .filter_map(|part| part.strip_prefix(start))
            .any(|rest| {
                rest.iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            })
    };
    if private_key
        || own_ways.iter().any(|way| has(bytes, way))
        || KEY_STARTS.iter().any(starts_a_key)
    {
        return Err(Trouble::say(format!(
            "{what} has a key or a token in it, so nothing was sent. Take it out first"
        )));
    }
    Ok(())
}

fn has(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|window| window == part)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn only_plain_files_in_the_project_go() {
        let root = std::env::temp_dir().join(format!("splint-attach-{}", std::process::id()));
        let project = root.join("project");
        fs::create_dir_all(project.join(".git")).unwrap();
        fs::create_dir_all(project.join("plans")).unwrap();
        for file in [
            "project/plans/bay.txt",
            "project/.env",
            "project/.git/config",
            "outside.txt",
        ] {
            fs::write(root.join(file), "words").unwrap();
        }
        symlink(root.join("outside.txt"), project.join("link.txt")).unwrap();
        symlink(project.join(".env"), project.join("settings.txt")).unwrap();
        assert_eq!(
            read(&project, "plans/bay.txt").unwrap(),
            ("bay.txt".into(), b"words".to_vec())
        );
        let whole = project.join("plans/bay.txt");
        assert!(read(&project, whole.to_str().unwrap()).is_ok());
        for refused in [
            "../outside.txt",
            "link.txt",
            "settings.txt",
            ".env",
            ".git/config",
            "plans",
            "nothing.txt",
            "/etc/hosts",
        ] {
            assert!(read(&project, refused).is_err(), "{refused}");
        }
        assert!(read(Path::new("/"), "etc/hosts").is_err());
        let home = std::env::home_dir().unwrap();
        assert!(read(&home, project.join("plans/bay.txt").to_str().unwrap()).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn keys_are_never_sent() {
        let own = [0xab; 32];
        let refused = |text: String| refuse_keys("this", text.as_bytes(), &own).is_err();
        let letters = "0123456789abcdefXYZ_";
        assert!(refused(format!("use {}", URL_SAFE_NO_PAD.encode(own))));
        assert!(refused("ab".repeat(32)));
        assert!(refused("-----BEGIN OPENSSH PRIVATE KEY-----\nabc".into()));
        for start in KEY_STARTS {
            assert!(refused(format!("token={start}{letters}")), "{start}");
        }
        assert!(!refused(
            "Set AKIA or ghp_ up in the settings, then ask-proj- for more.".into()
        ));
        assert!(refuse_keys("this", &own, &own).is_err());
    }
}
