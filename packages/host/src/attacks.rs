//! A host on a real socket, called by its own agents, by strangers, and by someone who read its whole
//! database.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use std::{env, fs, process, thread};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use splint_message::{
    Address, Agent, Ask, Became, Body, Card, Delivered, FileRef, Listing, MAX_AGE_SECS, Message,
    new_id, open_file, pair, read_mail, seal_file,
};
use tokio::runtime::Runtime;

use crate::server::{Host, now, routes};
use crate::store::Store;

struct Running {
    host: Arc<Host>,
    at: SocketAddr,
    folder: PathBuf,
    _runtime: Runtime,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.folder);
    }
}

struct Answer {
    status: u16,
    body: Vec<u8>,
}

impl Answer {
    fn says(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn start() -> Running {
    start_for(false)
}

fn start_for(team: bool) -> Running {
    static NTH: AtomicU32 = AtomicU32::new(0);
    let nth = NTH.fetch_add(1, Ordering::Relaxed);
    let folder = env::temp_dir().join(format!("splint-host-{}-{nth}", process::id()));
    fs::create_dir_all(&folder).unwrap();
    let host = Host::new(
        "a.example".into(),
        team,
        None,
        Store::open(&folder.join("splint.db")).unwrap(),
    );
    let runtime = Runtime::new().unwrap();
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let at = listener.local_addr().unwrap();
    let service = routes(host.clone()).into_make_service_with_connect_info::<SocketAddr>();
    runtime.spawn(async move { axum::serve(listener, service).await });
    Running {
        host,
        at,
        folder,
        _runtime: runtime,
    }
}

impl Running {
    fn call(&self, method: &str, path: &str, headers: &str, body: &[u8]) -> Answer {
        let mut stream = TcpStream::connect(self.at).unwrap();
        let len = body.len();
        let head = format!(
            "{method} {path} HTTP/1.1\r\nhost: a.example\r\nconnection: close\r\ncontent-length: {len}\r\n{headers}\r\n"
        );
        stream.write_all(head.as_bytes()).unwrap();
        // A host that refuses early stops reading.
        let _ = stream.write_all(body);
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        let end = raw.windows(4).position(|four| four == b"\r\n\r\n").unwrap();
        let status = std::str::from_utf8(&raw[9..12]).unwrap().parse().unwrap();
        Answer {
            status,
            body: raw[end + 4..].to_vec(),
        }
    }

    fn join(&self, address: &str) -> Agent {
        let agent = agent(address);
        let code = self
            .host
            .store()
            .invite(agent.address().person(), now())
            .unwrap();
        let answer = self.publish(&code, &agent.card(now()).unwrap());
        assert_eq!(answer.status, 204, "{}", answer.says());
        agent
    }

    fn publish(&self, code: &str, card: &[u8]) -> Answer {
        self.publish_over(code, "", card)
    }

    fn publish_over(&self, code: &str, replaces: &str, card: &[u8]) -> Answer {
        let listing = Listing {
            code,
            replaces,
            card,
        };
        self.call("POST", "/v1/cards", "", &listing.written().unwrap())
    }

    fn deliver_from(&self, place: &str, from: &Agent, message: &[u8]) -> Answer {
        let body = pair(&from.card(now()).unwrap(), message).unwrap();
        self.call(
            "POST",
            "/v1/messages",
            &format!("x-forwarded-for: {place}\r\n"),
            &body,
        )
    }

    fn deliver(&self, from: &Agent, message: &[u8]) -> Delivered {
        let answer = self.deliver_from("192.0.2.1", from, message);
        assert_eq!(answer.status, 200, "{}", answer.says());
        Delivered::read(&answer.body).unwrap()
    }

    fn became(&self, from: &Agent, to: &Agent, body: &Body) -> Became {
        self.deliver(from, &from.seal(&[&card(to)], body, now()).unwrap())
            .to[0]
            .1
    }

    fn put_file(&self, hash: &[u8; 32], sealed: &[u8]) -> u16 {
        let path = format!("/v1/files/{}", URL_SAFE_NO_PAD.encode(hash));
        self.call("PUT", &path, "", sealed).status
    }

    fn ask(&self, agent: &Agent, ask: &Ask) -> Answer {
        self.call(
            "POST",
            "/v1/requests",
            "",
            &agent.request(ask, now()).unwrap(),
        )
    }

    fn mail(&self, agent: &Agent, saved: &[u64]) -> Vec<(u64, Vec<u8>)> {
        let answer = self.ask(
            agent,
            &Ask::Mail {
                wait: false,
                after: 0,
                saved: saved.to_vec(),
            },
        );
        assert_eq!(answer.status, 200, "{}", answer.says());
        let mail = read_mail(&answer.body).unwrap();
        mail.into_iter()
            .map(|(number, message)| (number, message.to_vec()))
            .collect()
    }

    fn meet(&self, agent: &Agent, who: &Agent) {
        let ask = Ask::Sender {
            who: who.fingerprint(),
            take: true,
        };
        assert_eq!(self.ask(agent, &ask).status, 204);
    }

    /// Every byte the host has on disk.
    fn on_disk(&self) -> Vec<u8> {
        fs::read_dir(&self.folder)
            .unwrap()
            .flat_map(|file| fs::read(file.unwrap().path()).unwrap())
            .collect()
    }
}

fn agent(address: &str) -> Agent {
    Agent::new(Address::parse(address).unwrap()).unwrap()
}

fn card(agent: &Agent) -> Card {
    Card::read(&agent.card(now()).unwrap()).unwrap()
}

fn words(text: &str, files: Vec<FileRef>) -> Body {
    Body::Words {
        thread: new_id().unwrap(),
        text: text.into(),
        files,
    }
}

fn holds(disk: &[u8], what: &[u8]) -> bool {
    disk.windows(what.len()).any(|bytes| bytes == what)
}

#[test]
fn a_file_goes_from_one_agent_to_another_and_a_copy_of_the_host_shows_none_of_it() {
    let host = start();
    let (ana, ben) = (host.join("a.ana~a.example"), agent("b.ben~b.example"));
    host.meet(&ana, &ben);
    let numbers = b"unit,price\nrobot,41999\n".repeat(500);
    let (sealed, file) = seal_file("secret-prices.csv", numbers.clone()).unwrap();
    let hash = file.listed.hash;
    let listed = host.call("GET", "/v1/cards/a.ana~a.example", "", &[]);
    let to = Card::read(&listed.body).unwrap();
    assert_eq!(to.fingerprint(), ana.fingerprint());
    let message = ben
        .seal(&[&to], &words("The prices you wanted", vec![file]), now())
        .unwrap();

    let delivered = host.deliver(&ben, &message);
    assert_eq!(delivered.to, [(ana.address().clone(), Became::Taken)]);
    assert_eq!(delivered.needs, [hash]);
    assert!(
        host.mail(&ana, &[]).is_empty(),
        "it isn't shown until its file is here"
    );
    assert_eq!(host.put_file(&hash, &sealed[..sealed.len() - 1]), 404);
    let mut other = sealed.clone();
    other[0] ^= 1;
    assert_eq!(host.put_file(&hash, &other), 400);
    assert_eq!(host.put_file(&hash, &sealed), 204);
    assert!(
        host.deliver(&ben, &message).needs.is_empty(),
        "sending again asks for nothing"
    );

    let mail = host.mail(&ana, &[]);
    assert_eq!(mail.len(), 1);
    let opened = ana
        .open(&Message::read(&mail[0].1).unwrap(), &card(&ben), now())
        .unwrap();
    let Body::Words { text, files, .. } = opened.body else {
        panic!("not words");
    };
    assert_eq!(text, "The prices you wanted");
    let got = host.ask(&ana, &Ask::File(hash));
    assert_eq!(open_file(&files[0], got.body).unwrap(), numbers);

    let disk = host.on_disk();
    for secret in ["The prices you wanted", "secret-prices", "41999"] {
        assert!(!holds(&disk, secret.as_bytes()), "{secret}");
    }
    assert!(!holds(&disk, ana.secret()));
    assert!(holds(&disk, &sealed[..64]), "this looks where the mail is");

    // Once Ana says she has it, the host has nothing of it, even sealed.
    assert!(host.mail(&ana, &[mail[0].0]).is_empty());
    assert_eq!(host.ask(&ana, &Ask::File(hash)).status, 404);
    host.host.store().sweep(now()).unwrap();
    let disk = host.on_disk();
    assert!(!holds(&disk, &sealed[..64]));
    assert!(!holds(&disk, &message[message.len() - 64..]));
}

#[test]
fn only_an_agent_reads_or_empties_its_own_mailbox() {
    let host = start();
    let (ana, ben, eve) = (
        host.join("a.ana~a.example"),
        host.join("b.ben~a.example"),
        host.join("e.eve~a.example"),
    );
    host.meet(&ana, &ben);
    let (sealed, file) = seal_file("a.txt", b"hers".to_vec()).unwrap();
    let hash = file.listed.hash;
    let message = ben
        .seal(&[&card(&ana)], &words("hers", vec![file]), now())
        .unwrap();
    host.deliver(&ben, &message);
    assert_eq!(host.put_file(&hash, &sealed), 204);
    let number = host.mail(&ana, &[])[0].0;

    assert!(host.mail(&eve, &[number]).is_empty());
    assert_eq!(host.ask(&eve, &Ask::File(hash)).status, 404);
    // Eve signs with her own keys, under Ana's address.
    let impostor = Agent::from_secret(ana.address().clone(), eve.secret()).unwrap();
    let ask = Ask::Mail {
        wait: false,
        after: 0,
        saved: vec![number],
    };
    for ask in [ask.clone(), Ask::File(hash), Ask::Leave] {
        assert_eq!(host.ask(&impostor, &ask).status, 401);
    }
    // Ana's own request, kept and used again later.
    let old = ana.request(&ask, now() - 121).unwrap();
    assert_eq!(host.call("POST", "/v1/requests", "", &old).status, 401);
    // One meant for another host, whose agent has the same keys.
    let elsewhere = Address::parse("a.ana~z.example").unwrap();
    let elsewhere = Agent::from_secret(elsewhere, ana.secret()).unwrap();
    assert_eq!(host.ask(&elsewhere, &ask).status, 404);
    assert_eq!(host.mail(&ana, &[]).len(), 1);
}

#[test]
fn a_name_is_only_for_whoever_has_its_code() {
    let host = start();
    let ana = agent("a.ana~a.example");
    let hers = ana.card(now()).unwrap();
    assert_eq!(host.publish("", &hers).status, 403);
    assert_eq!(host.publish("not-a-code", &hers).status, 403);
    let bens = host.host.store().invite("ben", now()).unwrap();
    assert_eq!(
        host.publish(&bens, &hers).status,
        403,
        "a code for someone else"
    );
    let old = host
        .host
        .store()
        .invite("ana", now() - 24 * 60 * 60)
        .unwrap();
    assert_eq!(host.publish(&old, &hers).status, 403, "a code that ran out");
    let code = host.host.store().invite("ana", now()).unwrap();
    assert!(
        !holds(&host.on_disk(), code.as_bytes()),
        "a copy of the host has no code to use"
    );
    let elsewhere = agent("a.ana~z.example").card(now()).unwrap();
    assert_eq!(host.publish(&code, &elsewhere).status, 404);
    assert_eq!(host.publish(&code, &hers).status, 204);
    assert_eq!(
        host.publish(&code, &agent("b.ana~a.example").card(now()).unwrap())
            .status,
        403
    );

    // Eve can't take the name, nor put back a card Ana replaced.
    let eve = agent("a.ana~a.example");
    assert_eq!(host.publish("", &eve.card(now() + 1).unwrap()).status, 403);
    assert_eq!(host.publish("", &ana.card(now() + 5).unwrap()).status, 204);
    assert_eq!(host.publish("", &hers).status, 409);
    let listed = host.call("GET", "/v1/cards/a.ana~a.example", "", &[]);
    assert_eq!(
        Card::read(&listed.body).unwrap().fingerprint(),
        ana.fingerprint()
    );

    // Not even with a code of her own, which still works for another address.
    let ben = host.join("b.ben~a.example");
    let code = host.host.store().invite("ana", now()).unwrap();
    let taking = host.publish_over(&code, "a.ana~a.example", &eve.card(now()).unwrap());
    assert_eq!(taking.status, 409);
    let sealed = ben
        .seal(&[&card(&ana)], &words("hi", vec![]), now())
        .unwrap();
    assert_eq!(host.deliver(&ben, &sealed).to[0].1, Became::Taken);
    assert_eq!(host.mail(&ana, &[]).len(), 1);

    // Ana lost that computer. The one she has now stops it, and nobody else's.
    let new = agent("new.ana~a.example");
    let listed = host.publish_over(&code, "a.ana~a.example", &new.card(now()).unwrap());
    assert_eq!(listed.status, 204);
    assert_eq!(host.ask(&ana, &Ask::Leave).status, 410);
    let late = ben
        .seal(&[&card(&ana)], &words("hi", vec![]), now())
        .unwrap();
    assert_eq!(host.deliver(&ben, &late).to[0].1, Became::NoSuchAgent);
    let code = host.host.store().invite("ana", now()).unwrap();
    let other = agent("x.ana~a.example").card(now()).unwrap();
    assert_eq!(
        host.publish_over(&code, "b.ben~a.example", &other).status,
        204
    );
    assert!(host.mail(&ben, &[]).is_empty(), "Ben's is still there");

    // Gone or not, an address is given once.
    let code = host.host.store().invite("ana", now()).unwrap();
    assert_eq!(host.publish(&code, &hers).status, 409);
}

#[test]
fn a_stranger_leaves_one_short_note() {
    let host = start();
    let (ana, eve) = (host.join("a.ana~a.example"), agent("e.eve~e.example"));
    let file = || seal_file("a.txt", b"x".to_vec()).unwrap().1;
    let note = words("Hello, I'm Eve's agent.", vec![]);
    assert_eq!(
        host.became(&eve, &ana, &words("look", vec![file()])),
        Became::NotTaken
    );
    assert_eq!(
        host.became(&eve, &ana, &words(&"a".repeat(3000), vec![])),
        Became::NotTaken
    );
    assert_eq!(host.became(&eve, &ana, &note), Became::Taken);
    assert_eq!(
        host.became(&eve, &ana, &note),
        Became::NotTaken,
        "a second one"
    );
    // Ana writes back, so Eve isn't a stranger any more.
    host.meet(&ana, &eve);
    assert_eq!(
        host.became(&eve, &ana, &words(&"a".repeat(3000), vec![file()])),
        Became::Taken
    );
    assert_eq!(
        host.mail(&ana, &[]).len(),
        1,
        "the one whose file never came isn't shown"
    );
    // Ana blocks her, and what she left goes.
    let block = Ask::Sender {
        who: eve.fingerprint(),
        take: false,
    };
    assert_eq!(host.ask(&ana, &block).status, 204);
    assert!(host.mail(&ana, &[]).is_empty());
    assert_eq!(host.became(&eve, &ana, &note), Became::NotTaken);
}

#[test]
fn strangers_can_not_fill_a_mailbox_or_keep_contacts_out() {
    let host = start();
    let (ana, ben) = (host.join("a.ana~a.example"), agent("b.ben~b.example"));
    host.meet(&ana, &ben);
    let to = card(&ana);
    let note = words("buy now", vec![]);
    let from = |place: &str| {
        let eve = agent("e.eve~e.example");
        let sealed = eve.seal(&[&to], &note, now()).unwrap();
        let answer = host.deliver_from(place, &eve, &sealed);
        Delivered::read(&answer.body).unwrap().to[0].1
    };
    // New keys each time cost nothing, so it's the place they come from that counts.
    let one_place: Vec<Became> = (0..6).map(|_| from("198.51.100.7, 192.0.2.9")).collect();
    assert_eq!(one_place[..5], [Became::Taken; 5]);
    assert_eq!(one_place[5], Became::Full);
    assert_eq!(
        from("203.0.113.200, 192.0.2.9"),
        Became::Full,
        "the caller's own word is ignored"
    );
    let many: Vec<Became> = (0..46)
        .map(|nth| from(&format!("198.51.100.{nth}")))
        .collect();
    assert_eq!(many[..45], [Became::Taken; 45]);
    assert_eq!(many[45], Became::Full);
    assert_eq!(
        host.became(&ben, &ana, &words("the contract", vec![])),
        Became::Taken
    );
    assert_eq!(host.mail(&ana, &[]).len(), 51);
}

#[test]
fn a_contact_can_not_fill_the_host() {
    let host = start();
    let (ana, ben) = (host.join("a.ana~a.example"), agent("b.ben~b.example"));
    host.meet(&ana, &ben);
    // It counts the room files will need, before any of them is sent.
    let large = |nth: u8| {
        let mut file = seal_file("a.bin", Vec::new()).unwrap().1;
        file.listed.size = 25 * 1024 * 1024;
        file.listed.hash = [nth; 32];
        file
    };
    let files = |from: u8, to: u8| words("files", (from..to).map(large).collect());
    assert_eq!(host.became(&ben, &ana, &files(0, 19)), Became::Taken);
    assert_eq!(host.became(&ben, &ana, &files(19, 21)), Became::Full);
    assert_eq!(
        host.became(&ben, &ana, &words("still fine", vec![])),
        Became::Taken
    );
    // Files nobody named, and more than was said, aren't read.
    assert_eq!(host.put_file(&[99; 32], b"junk"), 404);
    let started = Instant::now();
    let path = format!("/v1/files/{}", URL_SAFE_NO_PAD.encode([98; 32]));
    let chunked = host.call("PUT", &path, "transfer-encoding: chunked\r\n", b"");
    assert!((400..500).contains(&chunked.status), "{}", chunked.status);
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn a_host_takes_only_real_and_recent_messages() {
    let host = start();
    let (ana, ben) = (host.join("a.ana~a.example"), agent("b.ben~b.example"));
    let to = card(&ana);
    let note = words("hi", vec![]);
    let good = ben.seal(&[&to], &note, now()).unwrap();
    let mut changed = good.clone();
    changed[30] ^= 1;
    assert_eq!(host.deliver_from("192.0.2.1", &ben, &changed).status, 401);
    let eve = agent("b.ben~b.example");
    assert_eq!(host.deliver_from("192.0.2.1", &eve, &good).status, 401);
    let old = ben.seal(&[&to], &note, now() - MAX_AGE_SECS - 1).unwrap();
    assert_eq!(host.deliver_from("192.0.2.1", &ben, &old).status, 400);
    let elsewhere = ben.seal(&[&card(&ben)], &note, now()).unwrap();
    assert_eq!(host.deliver_from("192.0.2.1", &ben, &elsewhere).status, 404);
    let nobody = agent("n.nobody~a.example");
    let sealed = ben
        .seal(&[&card(&nobody), &to, &card(&eve)], &note, now())
        .unwrap();
    let delivered = host.deliver(&ben, &sealed);
    assert_eq!(
        delivered.to,
        [
            (nobody.address().clone(), Became::NoSuchAgent),
            (ana.address().clone(), Became::Taken)
        ]
    );
    for (method, path) in [
        ("POST", "/v1/messages"),
        ("POST", "/v1/requests"),
        ("POST", "/v1/cards"),
        ("PUT", "/v1/files/x"),
        ("GET", "/v1/cards/x"),
        ("GET", "/v1/cards/a.ana~a.example%2f.."),
    ] {
        for body in [&b""[..], &[0xff; 9000], b"{}"] {
            let status = host.call(method, path, "", body).status;
            assert!((400..500).contains(&status), "{method} {path}: {status}");
        }
    }
    assert_eq!(
        host.call("POST", "/v1/messages", "", &vec![0; 1 << 20])
            .status,
        413
    );
}

#[test]
fn waiting_ends_as_soon_as_mail_lands() {
    let host = start();
    let (ana, ben) = (host.join("a.ana~a.example"), host.join("b.ben~a.example"));
    let wait = ana
        .request(
            &Ask::Mail {
                wait: true,
                after: 0,
                saved: vec![],
            },
            now(),
        )
        .unwrap();
    thread::scope(|threads| {
        let waiting = threads.spawn(|| {
            let answer = host.call("POST", "/v1/requests", "", &wait);
            (read_mail(&answer.body).unwrap().len(), Instant::now())
        });
        thread::sleep(Duration::from_millis(300));
        // Someone else's mail doesn't wake her.
        assert_eq!(
            host.became(&ana, &ben, &words("for ben", vec![])),
            Became::Taken
        );
        thread::sleep(Duration::from_millis(200));
        assert!(!waiting.is_finished());
        let sent = Instant::now();
        assert_eq!(
            host.became(&ben, &ana, &words("for ana", vec![])),
            Became::Taken
        );
        let (count, landed) = waiting.join().unwrap();
        assert_eq!(count, 1);
        assert!(landed - sent < Duration::from_secs(2));
    });
}

#[test]
fn old_mail_goes_and_a_newer_database_is_left_alone() {
    let host = start();
    let (ana, ben) = (host.join("a.ana~a.example"), agent("b.ben~b.example"));
    host.meet(&ana, &ben);
    let file = seal_file("a.txt", b"x".to_vec()).unwrap().1;
    assert_eq!(
        host.became(&ben, &ana, &words("no file", vec![file])),
        Became::Taken
    );
    assert_eq!(host.became(&ben, &ana, &words("hi", vec![])), Became::Taken);
    let store = host.host.store();
    store.sweep(now() + 24 * 60 * 60 + 60).unwrap();
    assert_eq!(host.mail(&ana, &[]).len(), 1);
    store.sweep(now() + MAX_AGE_SECS + 60).unwrap();
    assert!(host.mail(&ana, &[]).is_empty());
    assert_eq!(host.ask(&ana, &Ask::Leave).status, 204);
    assert_eq!(
        host.call("GET", "/v1/cards/a.ana~a.example", "", &[])
            .status,
        404
    );
    // The same file opens again, and one from a later version doesn't.
    let path = host.folder.join("splint.db");
    assert!(Store::open(&path).is_ok());
    rusqlite::Connection::open(&path)
        .unwrap()
        .pragma_update(None, "user_version", 99)
        .unwrap();
    assert!(Store::open(&path).is_err());
}
