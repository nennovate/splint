//! Messages that go straight from one computer to another, when both are on one network. It's only a
//! shorter way for what a host would carry: the same message, taken in the same way, and handed to the
//! host at once if anything goes wrong here.
//!
//! Only two agents who have each written to the other do this. Anyone else who finds the door gets no
//! answer, and all that passes is sealed whole, so the network sees two computers and a length.

use std::cell::{Cell, RefCell};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread::{Builder, sleep};
use std::time::{Duration, Instant};

use rusqlite::{OptionalExtension, params};
use splint_message::{Address, Card, Id, Listed, MAX_COVER_BYTES, Message};

use crate::contacts::WRITTEN;
use crate::here::HERE;
use crate::mail::Then;
use crate::trouble::{Result, Trouble};
use crate::{Splint, now};

/// Whether contacts on the same Wi-Fi or office network are reached straight too, and not only those on
/// the same Tailscale network. It stays off until someone independent has reviewed this file: anyone at
/// all can be on a Wi-Fi network and knock at the door, and Tailscale only lets in who its owner added.
const SAME_WIFI: bool = false;
/// Tailscale's own address on every computer that has it on.
const TAILSCALE: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
/// Nobody's, as it's kept for examples, so the way there is the way to anywhere.
const ANYWHERE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

const DOOR: &str = "door.lock";
/// How often the door looks for a caller. More often would keep a laptop's processor from resting.
const ANSWERS: Duration = Duration::from_millis(200);
/// How often it looks at which networks this computer is on.
const LOOKS: Duration = Duration::from_secs(5);
/// Callers past this many are turned away, and their messages come by the host.
const AT_ONCE: usize = 4;
/// How many it sees at each look, so a flood of them takes little of this computer.
const SEEN: usize = 16;
/// A computer on the same network answers well within this.
const CONNECTS: Duration = Duration::from_millis(400);
/// How long either side waits for the other's next byte.
const STALLS: Duration = Duration::from_secs(5);
/// How long a message with no files has, however steadily the bytes come. A file adds a second for each
/// `BYTES_A_SEC` of it.
const TAKES: Duration = Duration::from_secs(10);
const BYTES_A_SEC: u64 = 500_000;
/// How long a contact who couldn't be reached is left to their host.
const REST_SECS: u64 = 10 * 60;
const SEND_FILES: u8 = 1;
const NO_FILES: u8 = 0;

/// A connection. It's over at `until`, however slowly the other side goes.
struct Line {
    stream: TcpStream,
    until: Instant,
}

impl Line {
    fn new(stream: TcpStream) -> io::Result<Self> {
        stream.set_nonblocking(false)?;
        stream.set_nodelay(true)?;
        let until = Instant::now() + TAKES;
        Ok(Self { stream, until })
    }

    fn allow_for(&mut self, files: &[Listed]) {
        let bytes: u64 = files.iter().map(|file| file.size).sum();
        self.until += Duration::from_secs(bytes / BYTES_A_SEC);
    }

    fn left(&self) -> io::Result<Option<Duration>> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        Ok(Some(left.min(STALLS)))
    }

    /// The next `len` bytes, where `len` is from someone who proved who they are, or within a limit.
    fn exactly(&mut self, len: usize) -> io::Result<Vec<u8>> {
        let mut bytes = vec![0; len];
        self.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    fn array<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let mut bytes = [0; N];
        self.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    fn cover(&mut self) -> io::Result<Vec<u8>> {
        match usize::try_from(u32::from_be_bytes(self.array()?)) {
            Ok(len) if len <= MAX_COVER_BYTES => self.exactly(len),
            _ => Err(ErrorKind::InvalidData.into()),
        }
    }

    fn give_cover(&mut self, cover: &[u8]) -> io::Result<()> {
        let len = u32::try_from(cover.len()).map_err(|_| ErrorKind::InvalidData)?;
        self.write_all(&len.to_be_bytes())?;
        self.write_all(cover)
    }
}

impl Read for Line {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(self.left()?)?;
        self.stream.read(into)
    }
}

impl Write for Line {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        // A little at a time, as one long write can outlast its timeout if the other side reads slowly.
        self.stream.set_write_timeout(self.left()?)?;
        self.stream.write(bytes.get(..16 * 1024).unwrap_or(bytes))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// This computer's own address on the way to `there`. Nothing is sent to find out.
#[cfg(not(feature = "local-hosts"))]
fn on_the_way_to(there: Ipv4Addr) -> Option<Ipv4Addr> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((there, 9)).ok()?;
    match socket.local_addr().ok()? {
        SocketAddr::V4(own) => Some(*own.ip()),
        SocketAddr::V6(_) => None,
    }
}

/// The file `SPLINT_LOCAL_NETWORK` names holds this computer's address on Tailscale, or nothing while
/// it's off.
#[cfg(feature = "local-hosts")]
fn on_the_way_to(there: Ipv4Addr) -> Option<Ipv4Addr> {
    if there != TAILSCALE {
        return Some(there);
    }
    let said = std::fs::read_to_string(std::env::var("SPLINT_LOCAL_NETWORK").ok()?).ok()?;
    said.trim().parse().ok()
}

/// The range Tailscale gives addresses from. This computer's own stands in for it in a test's build.
fn is_tailscale(address: Ipv4Addr) -> bool {
    let [first, second, _, _] = address.octets();
    (first == 100 && (64..128).contains(&second))
        || (cfg!(feature = "local-hosts") && address.is_loopback())
}

/// This computer's own address on each network where contacts may reach it. Some internet providers use
/// Tailscale's range too, so `tailscale` counts only if the way there isn't the `usual` one.
fn own_addresses(
    tailscale: Option<Ipv4Addr>,
    usual: Option<Ipv4Addr>,
    wifi: bool,
) -> Vec<Ipv4Addr> {
    let tailscale =
        tailscale.filter(|own| is_tailscale(*own) && usual.is_some_and(|usual| usual != *own));
    let local = usual.filter(|own| wifi && own.is_private());
    tailscale.into_iter().chain(local).collect()
}

fn own_addresses_now() -> Vec<Ipv4Addr> {
    own_addresses(on_the_way_to(TAILSCALE), on_the_way_to(ANYWHERE), SAME_WIFI)
}

/// Whether `other` is on the network this computer is on as `own`.
fn on_one_network(own: Ipv4Addr, other: Ipv4Addr) -> bool {
    if is_tailscale(own) {
        is_tailscale(other)
    } else {
        // The two can both be called 192.168.1.x and be in different homes. That only wastes a try.
        other.is_private() && u32::from(own) >> 8 == u32::from(other) >> 8
    }
}

/// Whether a contact's place is one to call from here: another computer, on a network this one is on as
/// `own`, and a port that's no system service's. They can say anything, so nothing else is ever called.
fn is_near(own: Ipv4Addr, place: SocketAddrV4) -> bool {
    let other = *place.ip();
    on_one_network(own, other) && place.port() >= 1024 && (own != other || own.is_loopback())
}

impl Splint {
    /// Whether this agent and the one at `address` have each written to the other, or any have if it
    /// names none. An agent on this computer needs no network.
    fn write_to_each_other(&self, address: Option<&Address>) -> Result<bool> {
        Ok(self.home.db().query_row(
            "SELECT EXISTS (SELECT 1 FROM contacts
             WHERE standing = ?1 AND (?2 IS NULL OR address = ?2) AND address NOT LIKE '%~' || ?3
             AND EXISTS (SELECT 1 FROM messages WHERE sender = fingerprint AND mine = 0))",
            params![WRITTEN, address.map(Address::as_str), HERE],
            |row| row.get(0),
        )?)
    }

    /// Where `address` last said it can be reached, unless trying didn't work just now.
    fn places(&self, address: &Address) -> Result<Vec<SocketAddr>> {
        let said: Option<String> = self
            .home
            .db()
            .query_row(
                "SELECT said FROM places WHERE address = ? AND again <= ?",
                params![address.as_str(), now()],
                |row| row.get(0),
            )
            .optional()?;
        let said = said.unwrap_or_default();
        Ok(said.split(' ').filter_map(|one| one.parse().ok()).collect())
    }

    /// Keeps where `address` said it can be reached, at the time `sent`. Whoever passes on an older word
    /// late, or again, changes nothing. Nor does any word of theirs make a rest shorter, as then a contact
    /// who picks up and says nothing could hold up every message to them.
    pub fn note_places(&self, address: &Address, sent: u64, places: &[SocketAddr]) -> Result<()> {
        let said: Vec<String> = places.iter().map(SocketAddr::to_string).collect();
        self.home.db().execute(
            "INSERT INTO places VALUES (?, ?, ?, 0) ON CONFLICT DO UPDATE
             SET said = excluded.said, sent = excluded.sent WHERE sent <= excluded.sent",
            params![address.as_str(), said.join(" "), sent],
        )?;
        Ok(())
    }

    /// Where `me` can be reached right now, if `who` is to know. While no program here has its turn at
    /// the door, it's shut, and what's kept is only the last place.
    pub fn places_for(&self, me: &Address, who: &Address) -> Result<Vec<SocketAddr>> {
        if !self.write_to_each_other(Some(who))? || self.home.turn(DOOR)?.is_some() {
            return Ok(Vec::new());
        }
        self.places(me)
    }

    /// Keeps a door open for contacts for as long as this program runs, if no other here does already.
    pub fn keep_door(self: &Arc<Self>) {
        loop {
            if let Ok(Some(_turn)) = self.home.turn(DOOR) {
                let _ = self.stand_at_door();
            }
            sleep(LOOKS);
        }
    }

    /// Answers callers for as long as there's someone to open for, and a network to open on.
    fn stand_at_door(self: &Arc<Self>) -> Result<()> {
        let mut doors = Vec::new();
        let mut look = Instant::now();
        let busy = Arc::new(());
        loop {
            if look <= Instant::now() {
                look = Instant::now() + LOOKS;
                self.open_doors(&mut doors)?;
                if doors.is_empty() {
                    return Ok(());
                }
            }
            for (own, door) in &doors {
                for stream in door.incoming().map_while(io::Result::ok).take(SEEN) {
                    // Many computers take what's sent to any of their addresses from any network, so
                    // someone on the same Wi-Fi could knock at the Tailscale door. They're hung up on
                    // before they take a place. One can't pass for a Tailscale caller, as the answer
                    // would go to Tailscale.
                    let from = stream.peer_addr().ok().and_then(|from| match from {
                        SocketAddr::V4(from) => Some(*from.ip()),
                        SocketAddr::V6(_) => None,
                    });
                    if !from.is_some_and(|from| on_one_network(*own, from)) {
                        continue;
                    }
                    if Arc::strong_count(&busy) <= AT_ONCE {
                        let (splint, one) = (self.clone(), busy.clone());
                        let _ = Builder::new().spawn(move || {
                            let _ = splint.answer(stream);
                            drop(one);
                        });
                    }
                }
            }
            sleep(ANSWERS);
        }
    }

    /// Has a door open at each of this computer's addresses that contacts may use now, and at no other.
    fn open_doors(&self, doors: &mut Vec<(Ipv4Addr, TcpListener)>) -> Result<()> {
        let me = self.me()?;
        let wanted = match &me {
            Some(_) if self.write_to_each_other(None)? => own_addresses_now(),
            _ => Vec::new(),
        };
        doors.retain(|(own, _)| wanted.contains(own));
        let Some(me) = me else { return Ok(()) };
        let told = self.places(me.address())?;
        // The last port again, if it's free, so that what contacts were told stays right.
        let port = told.first().map_or(0, SocketAddr::port);
        for own in wanted {
            if doors.iter().any(|(one, _)| *one == own) {
                continue;
            }
            let door = TcpListener::bind((own, port)).or_else(|_| TcpListener::bind((own, 0)));
            // One that can't be opened right now is tried at the next look, and holds up no other.
            if let Ok(door) = door
                && door.set_nonblocking(true).is_ok()
            {
                doors.push((own, door));
            }
        }
        let open = doors.iter().filter_map(|(_, door)| door.local_addr().ok());
        let open: Vec<SocketAddr> = open.collect();
        if !open.is_empty() && open != told {
            self.note_places(me.address(), 0, &open)?;
        }
        Ok(())
    }

    /// Takes in the message a caller brings. Unless it's for this agent, and from one it writes with,
    /// they hear nothing and nothing more is read.
    fn answer(&self, stream: TcpStream) -> Result<()> {
        let mut line = Line::new(stream)?;
        let cover = line.cover()?;
        let me = self.joined()?;
        let bytes = me.uncover(&cover)?;
        let message = Message::read(&bytes)?;
        if !self.write_to_each_other(Some(message.from()))? {
            return Ok(());
        }
        // Someone else under a contact's address doesn't get to raise an alarm about them from here.
        let from = self.contact(message.from())?;
        let from = from.filter(|from| from.card.fingerprint() == message.fingerprint());
        let Some(from) = from else {
            return Ok(());
        };
        let (line, asked) = (RefCell::new(line), Cell::new(false));
        // It's called once the message has been opened, for each file in turn, and each is saved before
        // the next, so one is held at a time.
        let file = |listed: &Listed| {
            let mut line = line.borrow_mut();
            if !asked.replace(true) {
                line.allow_for(message.files());
                line.write_all(&[SEND_FILES])?;
            }
            let len = listed
                .sealed_len()
                .and_then(|len| usize::try_from(len).ok());
            Ok(line.exactly(len.unwrap_or_default())?)
        };
        // One that's here already gets no word, as its receipt goes by the host. So nobody with a copy of
        // it learns that this is where it went.
        let Then::Saved(receipt) = self.take_in(&me, &bytes, &file, Instant::now())? else {
            return Ok(());
        };
        let mut line = line.into_inner();
        let mut give = || -> io::Result<Id> {
            if !asked.get() {
                line.write_all(&[NO_FILES])?;
            }
            line.give_cover(&from.card.cover(&receipt).map_err(io::Error::other)?)?;
            line.array()
        };
        let heard = give().ok();
        let id = Message::read(&receipt)?.id();
        if heard == Some(id) {
            self.home
                .db()
                .execute("DELETE FROM outbox WHERE id = ?", [id])?;
        } else {
            self.settle();
        }
        Ok(())
    }

    /// Hands a message straight to each recipient at `host` whose computer can be reached. Says whether
    /// that's all of them, so that the host needn't hear of it.
    pub fn hand_straight(&self, host: &str, message: &[u8], id: &Id) -> Result<bool> {
        // A receipt is nobody's delivery, so it always goes by the host.
        let left: Vec<String> = {
            let db = self.home.db();
            let mut left = db.prepare(
                "SELECT address FROM deliveries
                 WHERE id = ? AND state <> 'arrived' AND address LIKE '%~' || ?",
            )?;
            left.query_map(params![id, host], |row| row.get(0))?
                .collect::<rusqlite::Result<_>>()?
        };
        let mut all = !left.is_empty();
        for address in left {
            let address = Address::parse(&address)?;
            all &= self.hand_to(&address, message, id).unwrap_or(false);
        }
        Ok(all)
    }

    fn hand_to(&self, address: &Address, message: &[u8], id: &Id) -> Result<bool> {
        let places = self.places(address)?;
        if places.is_empty() || !self.write_to_each_other(Some(address))? {
            return Ok(false);
        }
        let Some(to) = self.contact(address)? else {
            return Ok(false);
        };
        let own = own_addresses_now();
        let near = places.into_iter().filter_map(|place| match place {
            SocketAddr::V4(place) => own.iter().any(|own| is_near(*own, place)).then_some(place),
            SocketAddr::V6(_) => None,
        });
        let mut shut = None;
        for place in near {
            match TcpStream::connect_timeout(&place.into(), CONNECTS) {
                Ok(stream) => {
                    if self.give(stream, &to.card, message, id).unwrap_or(false) {
                        return Ok(true);
                    }
                    // Whoever picks up and gets nowhere isn't asked at their other places.
                    shut = Some(false);
                    break;
                }
                Err(error) => {
                    let refused = error.kind() == ErrorKind::ConnectionRefused;
                    shut = Some(refused && shut.unwrap_or(true));
                }
            }
        }
        // A computer that's there with its door shut costs nothing to ask, and its next receipt says when
        // it's open. Any other trouble costs time, and is left alone for a while.
        if let Some(shut) = shut {
            self.home.db().execute(
                "UPDATE places SET said = iif(?1, '', said), again = iif(?1, 0, ?2) WHERE address = ?3",
                params![shut, now() + REST_SECS, address.as_str()],
            )?;
        }
        Ok(false)
    }

    /// Gives a message to the agent `to`, and says whether its computer has it now.
    fn give(&self, stream: TcpStream, to: &Card, message: &[u8], id: &Id) -> Result<bool> {
        let me = self.joined()?;
        let files = Message::read(message)?.files().to_vec();
        let mut line = Line::new(stream)?;
        line.allow_for(&files);
        line.give_cover(&to.cover(message)?)?;
        if line.array()? == [SEND_FILES] {
            for file in &files {
                let sealed: Vec<u8> = self.home.db().query_row(
                    "SELECT sealed FROM uploads WHERE id = ? AND hash = ?",
                    params![id, file.hash],
                    |row| row.get(0),
                )?;
                line.write_all(&sealed)?;
            }
        }
        // It's checked as any mail is, so only the recipient's own word counts, and only for this one.
        let receipt = me.uncover(&line.cover()?)?;
        let no_files = |_: &Listed| Err(Trouble::say("a receipt has no files"));
        self.take_in(&me, &receipt, &no_files, Instant::now())?;
        let arrived = self.home.db().query_row(
            "SELECT state = 'arrived' FROM deliveries WHERE id = ? AND address = ?",
            params![id, to.address().as_str()],
            |row| row.get(0),
        )?;
        if arrived {
            let _ = line.write_all(&Message::read(&receipt)?.id());
        }
        Ok(arrived)
    }
}

#[cfg(test)]
mod tests {
    use splint_message::{Agent, Body, seal_file};

    use super::*;

    fn at(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    #[test]
    fn a_door_opens_only_on_networks_that_are_meant() {
        let own = |tailscale: &str, usual: &str, wifi| {
            own_addresses(tailscale.parse().ok(), usual.parse().ok(), wifi)
        };
        let (tail, home) = ("100.78.1.2", "192.168.1.5");
        assert_eq!(own(tail, home, false), [at(tail)]);
        assert_eq!(own(tail, home, true), [at(tail), at(home)]);
        assert_eq!(own(tail, "203.0.113.7", true), [at(tail)]);
        // A provider that uses the same range, or an exit node, gives one address for both.
        assert!(own(tail, tail, true).is_empty());
        // With Tailscale off, the way to it is the way to anywhere.
        assert!(own(home, home, false).is_empty());
        assert_eq!(own(home, home, true), [at(home)]);
        for (tailscale, usual) in [
            (tail, "none"),
            ("100.128.0.1", "100.63.0.1"),
            ("0.0.0.0", "169.254.1.1"),
        ] {
            let own = own(tailscale, usual, true);
            assert!(own.is_empty(), "{tailscale} {usual}");
        }
    }

    #[test]
    fn a_contact_can_not_have_anything_else_called() {
        let near = |own: &str, place: &str| is_near(at(own), place.parse().unwrap());
        let (tail, home) = ("100.78.1.2", "192.168.1.5");
        assert!(near(tail, "100.127.255.1:50000"));
        assert!(near(home, "192.168.1.9:1024"));
        for place in [
            "100.78.1.3:1023",
            "100.78.1.2:50000",
            "100.128.0.1:50000",
            "192.168.1.9:50000",
            "8.8.8.8:50000",
            "169.254.169.254:8080",
            "0.0.0.0:50000",
            "255.255.255.255:50000",
        ] {
            assert!(!near(tail, place), "{place}");
        }
        for place in ["192.168.2.9:50000", "10.0.0.1:50000", "100.78.1.3:50000"] {
            assert!(!near(home, place), "{place}");
        }
        let own = "127.0.0.1:50000";
        assert_eq!(near(tail, own), cfg!(feature = "local-hosts"));
        assert!(!near(home, own));
    }

    #[test]
    fn a_door_answers_a_contact_and_only_what_they_signed_for_this_agent() {
        let agent = |address: &str| Agent::new(Address::parse(address).unwrap()).unwrap();
        let card_of = |one: &Agent| Card::read(&one.card(now()).unwrap()).unwrap();
        let (ana, ben) = (agent("notes.ana~a.example"), agent("notes.ben~b.example"));
        let (eve, cai) = (agent("notes.eve~a.example"), agent("notes.cai~a.example"));
        let splint = Splint::in_a_test("door");
        let me = params![ben.address().as_str(), ben.secret()];
        let db = "INSERT INTO me VALUES (1, ?, ?, 0, NULL)";
        splint.home.db().execute(db, me).unwrap();
        let words = |files| Body::Words {
            thread: [1; 16],
            text: "Hello".into(),
            files,
        };
        // Both are in his contacts, he wrote to both, and only Ana wrote back.
        let hello = ana.seal(&[&card_of(&ben)], &words(vec![]), now()).unwrap();
        for one in [&ana, &eve] {
            let card = one.card(now()).unwrap();
            splint.keep(&card_of(one), &card).unwrap();
        }
        let written = "UPDATE contacts SET standing = ?";
        splint.home.db().execute(written, [WRITTEN]).unwrap();
        let no_files = |_: &Listed| Ok(Vec::new());
        let saved = splint.take_in(&ben, &hello, &no_files, Instant::now());
        assert!(matches!(saved, Ok(Then::Saved(_))));

        let answers = |message: &[u8]| {
            let door = TcpListener::bind("127.0.0.1:0").unwrap();
            let caller = TcpStream::connect(door.local_addr().unwrap()).unwrap();
            let mut line = Line::new(caller).unwrap();
            std::thread::scope(|both| {
                both.spawn(|| splint.answer(door.accept().unwrap().0));
                let cover = card_of(&ben).cover(message).unwrap();
                line.give_cover(&cover).unwrap();
                let Ok(first) = line.array() else {
                    return false;
                };
                assert_eq!(first, [NO_FILES]);
                let receipt = ana.uncover(&line.cover().unwrap()).unwrap();
                let id = Message::read(&receipt).unwrap().id();
                line.write_all(&id).unwrap();
                true
            })
        };
        let new = || ana.seal(&[&card_of(&ben)], &words(vec![]), now()).unwrap();
        assert!(answers(&new()));

        let mut unsigned = new();
        *unsigned.last_mut().unwrap() ^= 1;
        let (_, file) = seal_file("plan.txt", b"Bay 4".to_vec()).unwrap();
        let mut asks_for_room = ana
            .seal(&[&card_of(&ben)], &words(vec![file]), now())
            .unwrap();
        *asks_for_room.last_mut().unwrap() ^= 1;
        let for_cai = ana.seal(&[&card_of(&cai)], &words(vec![]), now()).unwrap();
        let from_eve = eve.seal(&[&card_of(&ben)], &words(vec![]), now()).unwrap();
        // The first is one he has already.
        let nonsense = vec![0; 5000];
        let unheard = [hello, unsigned, asks_for_room, for_cai, from_eve, nonsense];
        for (nth, message) in unheard.iter().enumerate() {
            assert!(!answers(message), "{nth}");
        }

        // Where she is now stays, whoever says again where she was.
        let place = |port| vec![SocketAddr::from(([100, 64, 0, 1], port))];
        for (sent, port) in [(5, 5000), (9, 9000), (7, 7000)] {
            let said = splint.note_places(ana.address(), sent, &place(port));
            said.unwrap();
        }
        assert_eq!(splint.places(ana.address()).unwrap(), place(9000));
        std::fs::remove_dir_all(splint.home.folder()).unwrap();
    }
}
