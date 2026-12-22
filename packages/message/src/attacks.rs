//! What each kind of attacker can try, and that it's refused: a host in the middle, a stranger, another
//! recipient, and a sender who follows the format only as far as it suits them.

use aws_lc_rs::aead::Aad;
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{OpModeS, Serializable};

use crate::agent::{SIGNATURES_LEN, derive};
use crate::body::MAX_PLACES;
use crate::bytes::put_part;
use crate::file::once;
use crate::message::KEY;
use crate::sealing::{COVER, binding};
use crate::{
    Address, Agent, Ask, Became, Body, Card, Delivered, Error, FileRef, Fingerprint, Id, Listed,
    Listing, MAX_AGE_SECS, MAX_AHEAD_SECS, MAX_FILE_BYTES, MAX_FILES, MAX_MESSAGE_BYTES,
    MAX_RECIPIENTS, MAX_TEXT_BYTES, Message, Opened, Request, card_and_message, is_safe_name,
    open_file, pair, read_mail, seal_file, write_mail,
};

const NOW: u64 = 1_800_000_000;
const THREAD: Id = [7; 16];

fn agent(address: &str) -> Agent {
    Agent::new(Address::parse(address).unwrap()).unwrap()
}

fn card(agent: &Agent) -> Card {
    Card::read(&agent.card(NOW).unwrap()).unwrap()
}

fn words(text: &str) -> Body {
    Body::Words {
        thread: THREAD,
        text: text.to_owned(),
        files: Vec::new(),
    }
}

fn open(reader: &Agent, message: &[u8], from: &Card) -> Result<Opened, Error> {
    reader.open(&Message::read(message)?, from, NOW)
}

fn refusal(reader: &Agent, message: &[u8], from: &Card) -> Error {
    open(reader, message, from)
        .err()
        .expect("this must be refused")
}

/// A message built by hand, so a sender can break any rule `seal` keeps, then sign it properly.
struct Crooked<'a> {
    start: Vec<u8>,
    slots: Vec<(&'a Card, [u8; 32])>,
    files: Vec<Listed>,
    committed: [u8; 32],
    body_secret: [u8; 32],
    body: Vec<u8>,
}

impl<'a> Crooked<'a> {
    fn new(from: &Agent, to: &'a Card, body: Vec<u8>) -> Self {
        let mut start = Vec::new();
        put_part(&mut start, b"splint/1 message").unwrap();
        start.extend_from_slice(&[9; 16]);
        start.extend_from_slice(&NOW.to_be_bytes());
        put_part(&mut start, from.address().as_str().as_bytes()).unwrap();
        start.extend_from_slice(&from.fingerprint().0);
        Self {
            start,
            slots: vec![(to, [1; 32])],
            files: Vec::new(),
            committed: [1; 32],
            body_secret: [1; 32],
            body,
        }
    }

    fn signed_by(&self, signer: &Agent) -> Vec<u8> {
        let mut out = self.start.clone();
        out.push(u8::try_from(self.slots.len()).unwrap());
        for (card, secret) in &self.slots {
            let info = binding(KEY, &self.start, card.address(), card.fingerprint()).unwrap();
            let (encapped, sealed) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, XWing>(
                &OpModeS::Base,
                &card.sealing,
                &info,
                secret,
                &[],
            )
            .unwrap();
            put_part(&mut out, card.address().as_str().as_bytes()).unwrap();
            out.extend_from_slice(&card.fingerprint().0);
            out.extend_from_slice(&encapped.to_bytes());
            out.extend_from_slice(&sealed);
        }
        out.push(u8::try_from(self.files.len()).unwrap());
        for file in &self.files {
            out.extend_from_slice(&file.hash);
            out.extend_from_slice(&file.size.to_be_bytes());
        }
        out.extend_from_slice(derive(&self.committed, "splint/1 commitment").as_ref());
        let mut body = self.body.clone();
        let (key, nonce) = once(derive(&self.body_secret, "splint/1 body").as_ref()).unwrap();
        key.seal_in_place_append_tag(nonce, Aad::from(&out), &mut body)
            .unwrap();
        put_part(&mut out, &body).unwrap();
        signer.sign(&mut out).unwrap();
        out
    }
}

fn padded(mut body: Vec<u8>) -> Vec<u8> {
    body.resize(body.len().next_multiple_of(256), 0);
    body
}

fn raw_words(text: &[u8]) -> Vec<u8> {
    let mut body = vec![1];
    body.extend_from_slice(&THREAD);
    put_part(&mut body, text).unwrap();
    body
}

#[test]
fn everyone_it_is_sealed_to_reads_it_and_nobody_else() {
    let (ana, ben, cai, eve) = (
        agent("claims.ana~a.example"),
        agent("notes.ben~b.example"),
        agent("travel.cai~c.example"),
        agent("notes.eve~b.example"),
    );
    let from = card(&ana);
    let sealed = ana
        .seal(
            &[&card(&ben), &card(&cai)],
            &words("Is Tuesday at 3 ok?"),
            NOW,
        )
        .unwrap();
    for reader in [&ben, &cai] {
        let opened = open(reader, &sealed, &from).unwrap();
        assert_eq!(opened.from.as_str(), "claims.ana~a.example");
        assert_eq!(opened.sent, NOW);
        assert_eq!(opened.to, [ben.address().clone(), cai.address().clone()]);
        assert!(opened.body == words("Is Tuesday at 3 ok?"));
    }
    assert_eq!(refusal(&eve, &sealed, &from), Error::NotToThisAgent);
    // Someone who took over Ben's address has his name, and not his keys.
    let impostor = agent("notes.ben~b.example");
    assert_eq!(refusal(&impostor, &sealed, &from), Error::NotToThisAgent);
    // Ben's keys at another address are another mailbox, and this wasn't sent there.
    let elsewhere = Address::parse("notes.ben~z.example").unwrap();
    let moved = Agent::from_secret(elsewhere, ben.secret()).unwrap();
    assert_eq!(refusal(&moved, &sealed, &from), Error::NotToThisAgent);
    assert!(!sealed.windows(7).any(|bytes| bytes == b"Tuesday"));
}

#[test]
fn a_host_can_change_nothing() {
    let (ana, ben) = (agent("a.ana~a.example"), agent("b.ben~b.example"));
    let from = card(&ana);
    let sealed = ana.seal(&[&card(&ben)], &words("yes"), NOW).unwrap();
    assert!(open(&ben, &sealed, &from).is_ok());
    let mut changed = sealed.clone();
    for at in 0..sealed.len() {
        changed[at] ^= 1;
        assert!(open(&ben, &changed, &from).is_err(), "byte {at}");
        changed[at] ^= 1;
        assert!(open(&ben, &sealed[..at], &from).is_err(), "cut at {at}");
    }
    changed.push(0);
    assert_eq!(refusal(&ben, &changed, &from), Error::Malformed);
}

#[test]
fn a_host_can_not_change_a_card() {
    let (ana, eve) = (agent("a.ana~a.example"), agent("a.ana~a.example"));
    let listed = ana.card(NOW).unwrap();
    let mut changed = listed.clone();
    for at in 0..listed.len() {
        changed[at] ^= 1;
        assert!(Card::read(&changed).is_err(), "byte {at}");
        changed[at] ^= 1;
    }
    // Its own card under Ana's name reads, as anyone can make one, and the fingerprint gives it away.
    assert_ne!(card(&eve).fingerprint(), ana.fingerprint());
    // Ana's signing keys with Eve's sealing key would send Eve what's meant for Ana.
    let sealing_at = listed.len() - SIGNATURES_LEN - 1216;
    let hers = eve.card(NOW).unwrap();
    changed[sealing_at..].copy_from_slice(&hers[sealing_at..]);
    assert_eq!(Card::read(&changed).err(), Some(Error::Forged));
}

#[test]
fn breaking_one_kind_of_maths_forges_nothing() {
    let (ana, ben, eve) = (
        agent("a.ana~a.example"),
        agent("b.ben~b.example"),
        agent("a.ana~a.example"),
    );
    let from = card(&ana);
    let to = card(&ben);
    let mut crooked = Crooked::new(&ana, &to, padded(raw_words(b"pay Eve")));
    let good = crooked.signed_by(&ana);
    assert!(
        open(&ben, &good, &from).is_ok(),
        "the hand-built message is a good one"
    );
    let forged = crooked.signed_by(&eve);
    assert_eq!(refusal(&ben, &forged, &from), Error::Forged);
    // Each half signs exactly what's there, so a mix of the two is what one broken half allows.
    let signed = good.len() - SIGNATURES_LEN;
    for (ed25519, ml_dsa) in [(&ana, &eve), (&eve, &ana)] {
        let mut above = good[..signed].to_vec();
        let mut other = above.clone();
        ed25519.sign(&mut above).unwrap();
        ml_dsa.sign(&mut other).unwrap();
        above[signed + 64..].copy_from_slice(&other[signed + 64..]);
        assert_eq!(refusal(&ben, &above, &from), Error::Forged);
    }
    // Eve signs under her own fingerprint, and Ben holds Ana's.
    crooked = Crooked::new(&eve, &to, padded(raw_words(b"pay Eve")));
    assert_eq!(
        refusal(&ben, &crooked.signed_by(&eve), &from),
        Error::OtherKey
    );
    // Ana's own keys, under an address Ben doesn't know her by.
    let elsewhere = Address::parse("a.ana~z.example").unwrap();
    let elsewhere = Agent::from_secret(elsewhere, ana.secret()).unwrap();
    crooked = Crooked::new(&elsewhere, &to, padded(raw_words(b"new address")));
    let sent = crooked.signed_by(&elsewhere);
    assert_eq!(refusal(&ben, &sent, &from), Error::OtherKey);
}

#[test]
fn another_recipient_can_not_pass_the_words_off_as_theirs() {
    let (ana, ben, eve) = (
        agent("a.ana~a.example"),
        agent("b.ben~b.example"),
        agent("e.eve~e.example"),
    );
    let (to_ben, to_eve) = (card(&ben), card(&eve));
    let sealed = ana
        .seal(&[&to_ben, &to_eve], &words("the plan"), NOW)
        .unwrap();
    // Eve keeps everything after the sender, the sealed keys and the body, and signs it as her own.
    let start = |agent: &Agent| Crooked::new(agent, &to_ben, Vec::new()).start.len();
    let mut stolen = Crooked::new(&eve, &to_ben, Vec::new()).start;
    stolen.extend_from_slice(&sealed[start(&ana)..sealed.len() - SIGNATURES_LEN]);
    eve.sign(&mut stolen).unwrap();
    assert_eq!(refusal(&ben, &stolen, &to_eve), Error::Unopenable);
}

#[test]
fn a_sender_can_not_show_two_people_different_words() {
    let (ana, ben) = (agent("a.ana~a.example"), agent("b.ben~b.example"));
    let (from, to) = (card(&ana), card(&ben));
    // Ben's key opens the body, and it isn't the key the message commits to.
    let mut crooked = Crooked::new(&ana, &to, padded(raw_words(b"no")));
    crooked.committed = [2; 32];
    assert_eq!(
        refusal(&ben, &crooked.signed_by(&ana), &from),
        Error::Unopenable
    );
    // The key the message commits to, and a body that opens with another.
    crooked.committed = [1; 32];
    crooked.body_secret = [2; 32];
    assert_eq!(
        refusal(&ben, &crooked.signed_by(&ana), &from),
        Error::Unopenable
    );
}

#[test]
fn a_sender_can_not_hide_who_else_got_it() {
    let (ana, ben, cai) = (
        agent("a.ana~a.example"),
        agent("b.ben~b.example"),
        agent("c.cai~c.example"),
    );
    let from = card(&ana);
    let sealed = ana
        .seal(&[&card(&ben), &card(&cai)], &words("all of you"), NOW)
        .unwrap();
    // Ana drops Cai from the list, and signs it again.
    let start = Crooked::new(&ana, &from, Vec::new()).start.len();
    let slot = 4 + cai.address().as_str().len() + 32 + 1168;
    let mut hidden = sealed[..start].to_vec();
    hidden.push(1);
    hidden.extend_from_slice(&sealed[start + 1..start + 1 + slot]);
    hidden.extend_from_slice(&sealed[start + 1 + 2 * slot..sealed.len() - SIGNATURES_LEN]);
    ana.sign(&mut hidden).unwrap();
    assert_eq!(refusal(&ben, &hidden, &from), Error::Unopenable);
}

#[test]
fn only_recent_messages_open() {
    let (ana, ben) = (agent("a.ana~a.example"), agent("b.ben~b.example"));
    let from = card(&ana);
    let sealed = ana.seal(&[&card(&ben)], &words("now"), NOW).unwrap();
    let message = Message::read(&sealed).unwrap();
    let at = |now| ben.open(&message, &from, now).err();
    assert_eq!(at(NOW + MAX_AGE_SECS), None);
    assert_eq!(at(NOW + MAX_AGE_SECS + 1), Some(Error::TooOld));
    assert_eq!(at(NOW - MAX_AHEAD_SECS), None);
    assert_eq!(at(NOW - MAX_AHEAD_SECS - 1), Some(Error::FromTheFuture));
    assert_eq!(at(0), Some(Error::FromTheFuture));
    assert_eq!(at(u64::MAX), Some(Error::TooOld));
}

#[test]
fn a_sender_can_not_send_a_body_that_reads_two_ways() {
    let (ana, ben) = (agent("a.ana~a.example"), agent("b.ben~b.example"));
    let (from, to) = (card(&ana), card(&ben));
    let good = padded(raw_words(b"ok"));
    let read =
        |body: Vec<u8>| open(&ben, &Crooked::new(&ana, &to, body).signed_by(&ana), &from).err();
    assert_eq!(read(good.clone()), None);
    let mut trailing = good.clone();
    *trailing.last_mut().unwrap() = 1;
    let mut extra_block = good.clone();
    extra_block.resize(512, 0);
    let mut unknown = good.clone();
    unknown[0] = 3;
    let mut endless = good.clone();
    endless[17..21].copy_from_slice(&u32::MAX.to_be_bytes());
    for bad in [
        trailing,
        extra_block,
        unknown,
        endless,
        good[..255].to_vec(),
        padded(raw_words(&[0xff, 0xfe])),
        Vec::new(),
    ] {
        assert_eq!(read(bad), Some(Error::Malformed));
    }
}

#[test]
fn a_host_can_not_tell_a_receipt_from_a_short_note() {
    let (ana, ben) = (agent("a.ana~a.example"), agent("b.ben~b.example"));
    let to = card(&ben);
    let len = |body| ana.seal(&[&to], &body, NOW).unwrap().len();
    let got_it = |places| Body::GotIt {
        id: [3; 16],
        places: vec!["100.64.0.2:50000".parse().unwrap(); places],
    };
    let note = len(words("Yes, Tuesday works."));
    // So it can't tell who is told where an agent is, either.
    assert_eq!((len(got_it(0)), len(got_it(MAX_PLACES))), (note, note));
    assert!(ana.seal(&[&to], &got_it(MAX_PLACES + 1), NOW).is_err());
}

#[test]
fn limits_are_kept_before_sending() {
    let ana = agent("a.ana~a.example");
    let cards: Vec<Card> = (0..=MAX_RECIPIENTS)
        .map(|nth| card(&agent(&format!("a.b{nth}~b.example"))))
        .collect();
    let all: Vec<&Card> = cards.iter().collect();
    let send = |to: &[&Card], body: &Body| ana.seal(to, body, NOW);
    assert!(send(&[], &words("hi")).is_err());
    assert!(send(&all, &words("hi")).is_err());
    assert!(send(&[&cards[0], &cards[0]], &words("hi")).is_err());
    assert!(send(&all[..1], &words(&"a".repeat(MAX_TEXT_BYTES + 1))).is_err());
    let files: Vec<FileRef> = (0..=MAX_FILES)
        .map(|_| seal_file("a.txt", Vec::new()).unwrap().1)
        .collect();
    let with = |count| Body::Words {
        thread: THREAD,
        text: "a".repeat(MAX_TEXT_BYTES),
        files: files[..count].to_vec(),
    };
    assert!(send(&all[..1], &with(MAX_FILES + 1)).is_err());
    // The largest message allowed is one a reader takes.
    let largest = send(&all[..MAX_RECIPIENTS], &with(MAX_FILES)).unwrap();
    assert!(Message::read(&largest).is_ok());
    assert!(largest.len() <= MAX_MESSAGE_BYTES);
}

#[test]
fn a_reader_keeps_the_limits_a_sender_skips() {
    let (ana, ben) = (agent("a.ana~a.example"), agent("b.ben~b.example"));
    let (from, to) = (card(&ana), card(&ben));
    let to_slots = |count: usize| {
        let mut crooked = Crooked::new(&ana, &to, padded(raw_words(b"hi")));
        crooked.slots = vec![(&to, [1; 32]); count];
        refusal(&ben, &crooked.signed_by(&ana), &from)
    };
    assert_eq!(to_slots(0), Error::Malformed);
    assert_eq!(to_slots(2), Error::Malformed, "the same reader twice");
    let others: Vec<Card> = (0..=MAX_RECIPIENTS)
        .map(|nth| card(&agent(&format!("a.b{nth}~b.example"))))
        .collect();
    let mut crooked = Crooked::new(&ana, &to, padded(raw_words(b"hi")));
    crooked.slots = others.iter().map(|card| (card, [1; 32])).collect();
    assert_eq!(
        refusal(&ben, &crooked.signed_by(&ana), &from),
        Error::Malformed
    );

    let read = |body: Vec<u8>, files: Vec<Listed>| {
        let mut crooked = Crooked::new(&ana, &to, padded(body));
        crooked.files = files;
        open(&ben, &crooked.signed_by(&ana), &from).err()
    };
    let with_files = |count: u8, size: usize, same_hash: bool| {
        let mut body = raw_words(b"attached");
        for _ in 0..count {
            put_part(&mut body, b"a.txt").unwrap();
            body.extend_from_slice(&[0; 32]);
        }
        let size = u64::try_from(size).unwrap();
        let listed = |nth| Listed {
            hash: [if same_hash { 0 } else { nth }; 32],
            size,
        };
        read(body, (0..count).map(listed).collect())
    };
    assert_eq!(with_files(20, MAX_FILE_BYTES, false), None);
    assert_eq!(
        with_files(21, MAX_FILE_BYTES, false),
        Some(Error::Malformed)
    );
    assert_eq!(
        with_files(1, MAX_FILE_BYTES + 1, false),
        Some(Error::Malformed)
    );
    assert_eq!(
        with_files(2, 1, true),
        Some(Error::Malformed),
        "one file twice"
    );
    let receipt = |count: u8, places: usize| {
        let mut receipt = vec![2];
        receipt.extend_from_slice(&[3; 16]);
        receipt.push(count);
        receipt.extend(vec![1; places * 18]);
        receipt
    };
    let file = Listed {
        hash: [0; 32],
        size: 1,
    };
    assert_eq!(read(receipt(0, 0), Vec::new()), None);
    assert_eq!(read(receipt(4, 4), Vec::new()), None);
    for (count, places) in [(5, 5), (255, 5), (1, 2), (0, 1), (2, 1), (1, 0)] {
        assert_eq!(
            read(receipt(count, places), Vec::new()),
            Some(Error::Malformed)
        );
    }
    assert_eq!(read(receipt(0, 0), vec![file]), Some(Error::Malformed));
    assert_eq!(read(raw_words(&[b'a'; MAX_TEXT_BYTES]), Vec::new()), None);
    let longer = raw_words(&[b'a'; MAX_TEXT_BYTES + 1]);
    assert_eq!(read(longer, Vec::new()), Some(Error::Malformed));
}

#[test]
fn a_file_opens_only_whole_and_only_as_itself() {
    let bytes = b"the numbers".to_vec();
    let (sealed, file) = seal_file("Q3 numbers.csv", bytes.clone()).unwrap();
    assert!(open_file(&file, sealed.clone()).unwrap() == bytes);
    let refused =
        |file: &FileRef, sealed: Vec<u8>| open_file(file, sealed) == Err(Error::Unopenable);
    let mut changed = sealed.clone();
    changed[0] ^= 1;
    assert!(refused(&file, changed));
    assert!(refused(&file, sealed[..sealed.len() - 1].to_vec()));
    // The sender has the key, so could seal other numbers with it for one of its readers.
    let mut others = b"her numbers".to_vec();
    let (key, nonce) = once(file.key.as_ref()).unwrap();
    key.seal_in_place_append_tag(nonce, Aad::from(b"splint/1 file"), &mut others)
        .unwrap();
    assert_eq!(others.len(), sealed.len());
    assert!(refused(&file, others));
    let (other_sealed, other) = seal_file("Q3 numbers.csv", bytes).unwrap();
    assert!(refused(&file, other_sealed));
    let wrong_key = FileRef {
        key: other.key,
        ..file.clone()
    };
    assert!(refused(&wrong_key, sealed.clone()));
    let mut wrong_size = file.clone();
    wrong_size.listed.size = u64::MAX;
    assert!(refused(&wrong_size, sealed));
}

#[test]
fn a_file_lands_only_where_it_is_saved() {
    for good in ["quote.pdf", "Q3 numbers.csv", "résumé.md", "a"] {
        assert!(is_safe_name(good), "{good}");
    }
    let long = "a".repeat(256);
    for bad in [
        "",
        ".",
        "..",
        ".zshrc",
        "../x",
        "/etc/x",
        "a/b",
        "a\\b",
        "a\0b",
        "a\nb",
        "a\u{202e}fdp.exe",
        "a\u{200b}b",
        &long,
    ] {
        assert!(!is_safe_name(bad), "{bad:?}");
        assert!(seal_file(bad, Vec::new()).is_err(), "{bad:?}");
    }
    // A sender who skips that check is refused by the reader.
    let (ana, ben) = (agent("a.ana~a.example"), agent("b.ben~b.example"));
    let (from, to) = (card(&ana), card(&ben));
    let mut body = raw_words(b"see attached");
    put_part(&mut body, b"../.zshrc").unwrap();
    body.extend_from_slice(&[0; 32]);
    let mut crooked = Crooked::new(&ana, &to, padded(body));
    crooked.files = vec![Listed {
        hash: [0; 32],
        size: 0,
    }];
    assert_eq!(
        refusal(&ben, &crooked.signed_by(&ana), &from),
        Error::Malformed
    );
}

#[test]
fn a_cover_shows_nothing_and_opens_only_for_its_reader() {
    let (ana, ben, eve) = (
        agent("claims.ana~a.example"),
        agent("notes.ben~b.example"),
        agent("notes.eve~b.example"),
    );
    let to = card(&ben);
    let (_, file) = seal_file("plan.md", b"Bay 3".to_vec()).unwrap();
    let hash = file.listed.hash;
    let body = Body::Words {
        thread: THREAD,
        text: "Is Tuesday ok?".to_owned(),
        files: vec![file],
    };
    let message = ana.seal(&[&to], &body, NOW).unwrap();
    let cover = to.cover(&message).unwrap();
    assert!(ben.uncover(&cover).unwrap() == message);
    let shows = |bytes: &[u8], part: &[u8]| bytes.windows(part.len()).any(|one| one == part);
    for part in [
        b"splint".as_slice(),
        b"ana",
        b"ben",
        &ana.fingerprint().0,
        &ben.fingerprint().0,
        &hash,
    ] {
        assert!(shows(&message, part) && !shows(&cover, part));
    }
    // The same message covered twice has nothing in common, so nobody can tell it's the same.
    let again = to.cover(&message).unwrap();
    assert!(
        cover
            .chunks(16)
            .zip(again.chunks(16))
            .all(|(one, other)| one != other)
    );

    // Whoever else has it: another agent, one with Ben's address, and Ben's keys somewhere else.
    let elsewhere = Address::parse("notes.ben~z.example").unwrap();
    let moved = Agent::from_secret(elsewhere, ben.secret()).unwrap();
    for other in [&eve, &agent("notes.ben~b.example"), &moved] {
        assert_eq!(other.uncover(&cover), Err(Error::Unopenable));
    }
    let mut changed = cover.clone();
    for at in (0..cover.len()).step_by(7) {
        changed[at] ^= 1;
        assert!(ben.uncover(&changed).is_err(), "byte {at}");
        changed[at] ^= 1;
        assert!(ben.uncover(&cover[..at]).is_err(), "cut at {at}");
    }
    changed.push(0);
    assert!(ben.uncover(&changed).is_err());
}

#[test]
fn a_cover_proves_nothing_and_is_nothing_else() {
    let (ana, ben, eve) = (
        agent("a.ana~a.example"),
        agent("b.ben~b.example"),
        agent("e.eve~e.example"),
    );
    let (from, to) = (card(&ana), card(&ben));
    // Eve can cover what she likes, and what's in it is still hers.
    let mut crooked = Crooked::new(&ana, &to, padded(raw_words(b"pay Eve")));
    let forged = to.cover(&crooked.signed_by(&eve)).unwrap();
    let inside = ben.uncover(&forged).unwrap();
    assert_eq!(refusal(&ben, &inside, &from), Error::Forged);
    // A host has a message's sealed key, and it can't be passed off as a cover. Nor can a cover be
    // passed off as a sealed key.
    crooked = Crooked::new(&ana, &to, padded(raw_words(b"hi")));
    let message = crooked.signed_by(&ana);
    let slot = crooked.start.len() + 1 + 4 + ben.address().as_str().len() + 32;
    let sealed_key = &message[slot..slot + 1168];
    assert!(ben.unseal(KEY, &crooked.start, sealed_key).is_ok());
    assert_eq!(ben.uncover(sealed_key), Err(Error::Unopenable));
    let cover = to.cover(&[1; 32]).unwrap();
    assert!(ben.unseal(COVER, &[], &cover).is_ok());
    assert!(ben.unseal(KEY, &[], &cover).is_err());
}

#[test]
fn an_agent_comes_back_from_its_secret() {
    let ana = agent("a.ana~a.example");
    let back = Agent::from_secret(ana.address().clone(), ana.secret()).unwrap();
    assert_eq!(back.fingerprint(), ana.fingerprint());
    let in_link = ana.fingerprint().to_string();
    assert_eq!(Fingerprint::parse(&in_link), Ok(ana.fingerprint()));
    assert!(Fingerprint::parse(&format!("{in_link}A")).is_err());
    let ben = agent("b.ben~b.example");
    let sealed = ben.seal(&[&card(&ana)], &words("still you"), NOW).unwrap();
    assert!(open(&back, &sealed, &card(&ben)).is_ok());
}

#[test]
fn a_host_does_only_what_its_own_agent_just_asked() {
    let (ana, eve) = (agent("a.ana~a.example"), agent("a.ana~a.example"));
    let listed = card(&ana);
    let asks = [
        Ask::Mail {
            wait: true,
            after: 7,
            saved: vec![1, u64::MAX],
        },
        Ask::File([5; 32]),
        Ask::Sender {
            who: eve.fingerprint(),
            take: false,
        },
        Ask::Leave,
        Ask::Agents,
    ];
    let at = |request: &[u8], now| Request::read(request)?.signed_by(&listed, now);
    for ask in asks {
        let request = ana.request(&ask, NOW).unwrap();
        assert_eq!(at(&request, NOW), Ok(ask.clone()));
        assert_eq!(at(&request, NOW + 121), Err(Error::ClocksApart));
        assert_eq!(at(&request, NOW - 121), Err(Error::ClocksApart));
        assert_eq!(
            at(&eve.request(&ask, NOW).unwrap(), NOW),
            Err(Error::Forged)
        );
        let mut changed = request.clone();
        for byte in 0..request.len() {
            changed[byte] ^= 1;
            assert!(at(&changed, NOW).is_err(), "byte {byte}");
            changed[byte] ^= 1;
            assert!(at(&request[..byte], NOW).is_err(), "cut at {byte}");
        }
    }
    // A message can't be passed off as a request, nor a card as either.
    let message = ana.seal(&[&listed], &words("leave"), NOW).unwrap();
    assert!(Request::read(&message).is_err());
    assert!(Message::read(&ana.card(NOW).unwrap()).is_err());
}

#[test]
fn a_host_and_a_program_read_each_other() {
    let ana = agent("a.ana~a.example");
    let delivered = Delivered {
        to: vec![
            (ana.address().clone(), Became::Taken),
            (Address::parse("b.ben~a.example").unwrap(), Became::Full),
        ],
        needs: vec![[4; 32]],
    };
    let written = delivered.written().unwrap();
    assert_eq!(Delivered::read(&written), Ok(delivered));
    for cut in 0..written.len() {
        assert!(Delivered::read(&written[..cut]).is_err());
    }
    let listing = Listing {
        code: "code",
        replaces: "",
        card: b"card",
    };
    let written = listing.written().unwrap();
    let read = Listing::read(&written).unwrap();
    assert_eq!(
        (read.code, read.replaces, read.card),
        ("code", "", b"card".as_slice())
    );
    let both = pair(b"card", b"message").unwrap();
    assert_eq!(
        card_and_message(&both),
        Ok((b"card".as_slice(), b"message".as_slice()))
    );
    let waiting = write_mail(&[(7, b"sealed".to_vec())]).unwrap();
    assert_eq!(read_mail(&waiting), Ok(vec![(7, b"sealed".as_slice())]));
    assert!(read_mail(&waiting[1..]).is_err());
}
