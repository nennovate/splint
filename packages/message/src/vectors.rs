//! Messages this crate and the one written in Go from `docs/message-format.md` alone each made, which
//! both must open. `spec/vectors/message/from-rust.json` is this crate's, and `from-go.json` the other's.

use std::fs;
use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use crate::{Address, Agent, Body, Card, Id, Message, open_file, seal_file};

const NOW: u64 = 1_800_000_000;
const AGENTS: [&str; 3] = [
    "claims.ana~a.example",
    "notes.ben~b.example",
    "travel.cai~c.example",
];

/// Bytes are base64. The first agent sends the message to the others, and the second sends the receipt
/// back.
#[derive(Serialize, Deserialize)]
struct Vectors {
    now: u64,
    agents: Vec<Listed>,
    thread: String,
    text: String,
    file_name: String,
    file: String,
    sealed_file: String,
    message: String,
    receipt: String,
}

#[derive(Serialize, Deserialize)]
struct Listed {
    address: String,
    secret: String,
    fingerprint: String,
    card: String,
}

fn path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/vectors/message")
        .join(name)
}

fn agents() -> Vec<Agent> {
    (1..)
        .zip(AGENTS)
        .map(|(nth, address)| {
            Agent::from_secret(Address::parse(address).unwrap(), &[nth; 32]).unwrap()
        })
        .collect()
}

#[test]
fn both_makers_messages_open() {
    for name in ["from-rust.json", "from-go.json"] {
        let made: Vectors = serde_json::from_slice(&fs::read(path(name)).unwrap()).unwrap();
        let bytes = |text: &str| STANDARD.decode(text).unwrap();
        let agents = agents();
        let mut cards = Vec::new();
        for (agent, listed) in agents.iter().zip(&made.agents) {
            assert_eq!(agent.address().as_str(), listed.address);
            assert_eq!(agent.secret().as_slice(), bytes(&listed.secret));
            assert_eq!(agent.fingerprint().to_string(), listed.fingerprint);
            let card = Card::read(&bytes(&listed.card)).unwrap();
            assert_eq!(card.fingerprint(), agent.fingerprint());
            cards.push(card);
        }
        let sent = bytes(&made.message);
        let message = Message::read(&sent).unwrap();
        for reader in &agents[1..] {
            let opened = reader.open(&message, &cards[0], made.now).unwrap();
            let Body::Words {
                thread,
                text,
                files,
            } = opened.body
            else {
                panic!("{name}: the message isn't words");
            };
            assert_eq!(thread.as_slice(), bytes(&made.thread));
            assert_eq!(text, made.text);
            assert_eq!(files.len(), 1);
            assert_eq!(files[0].name, made.file_name);
            let file = open_file(&files[0], bytes(&made.sealed_file)).unwrap();
            assert_eq!(file, bytes(&made.file));
        }
        let receipt = bytes(&made.receipt);
        let opened = agents[0]
            .open(&Message::read(&receipt).unwrap(), &cards[1], made.now)
            .unwrap();
        assert!(opened.body == Body::GotIt(message.id()), "{name}");
    }
}

/// Run by `make message-vectors`, only when the format changes.
#[test]
#[ignore = "rewrites this crate's vectors"]
fn write() {
    let agents = agents();
    let listed: Vec<Vec<u8>> = agents
        .iter()
        .map(|agent| agent.card(NOW).unwrap())
        .collect();
    let cards: Vec<Card> = listed
        .iter()
        .map(|card| Card::read(card).unwrap())
        .collect();
    let thread: Id = [7; 16];
    let text = "Is Tuesday at 3 ok? Café on the corner.".to_owned();
    let file = b"day,time\nTuesday,15:00\n".to_vec();
    let (sealed_file, named) = seal_file("times.csv", file.clone()).unwrap();
    let body = Body::Words {
        thread,
        text: text.clone(),
        files: vec![named],
    };
    let message = agents[0].seal(&[&cards[1], &cards[2]], &body, NOW).unwrap();
    let id = Message::read(&message).unwrap().id();
    let receipt = agents[1].seal(&[&cards[0]], &Body::GotIt(id), NOW).unwrap();
    let made = Vectors {
        now: NOW,
        agents: agents
            .iter()
            .zip(&listed)
            .map(|(agent, card)| Listed {
                address: agent.address().to_string(),
                secret: STANDARD.encode(agent.secret()),
                fingerprint: agent.fingerprint().to_string(),
                card: STANDARD.encode(card),
            })
            .collect(),
        thread: STANDARD.encode(thread),
        text,
        file_name: "times.csv".to_owned(),
        file: STANDARD.encode(file),
        sealed_file: STANDARD.encode(sealed_file),
        message: STANDARD.encode(message),
        receipt: STANDARD.encode(receipt),
    };
    let json = serde_json::to_string_pretty(&made).unwrap() + "\n";
    fs::write(path("from-rust.json"), json).unwrap();
}
