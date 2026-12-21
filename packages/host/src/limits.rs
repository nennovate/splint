//! How much a host takes, and from whom. Set high enough that only spam or a mistake meets one.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};

use splint_message::Address;

/// What one agent can have waiting, with its files.
pub const MAILBOX_BYTES: u64 = 500 * 1024 * 1024;
pub const MAILBOX_MESSAGES: u64 = 2_000;
/// The sealed body of a stranger's message: about 2,000 characters.
pub const STRANGER_BODY_BYTES: usize = 2_048 + 16;
/// How many strangers can have a message waiting for one agent.
pub const STRANGERS_WAITING: u64 = 50;
pub const AGENTS_EACH: u64 = 20;
/// Most mail in one answer, so neither side holds a whole mailbox in memory.
pub const MAIL_BYTES: u64 = 4 * 1024 * 1024;
pub const CODE_LASTS_SECS: u64 = 24 * 60 * 60;
/// How long a message waits for its files.
pub const FILES_LATE_SECS: u64 = 24 * 60 * 60;

const FROM_ONE_PLACE: u32 = 5;
const HOUR_SECS: u64 = 60 * 60;
/// Past this many in an hour, strangers wait for the next one, so the count can't fill memory.
const PLACES: usize = 200_000;

/// How many strangers' messages each internet address has left for each agent this hour. It's only in
/// memory.
#[derive(Default)]
pub struct Strangers(Mutex<Hour>);

#[derive(Default)]
struct Hour {
    since: u64,
    left: HashMap<(IpAddr, Address), u32>,
}

impl Strangers {
    /// Whether one more from here is fine, counting it if so.
    pub fn take(&self, from: IpAddr, to: &Address, now: u64) -> bool {
        let hour = now / HOUR_SECS;
        let mut counts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if counts.since != hour {
            *counts = Hour {
                since: hour,
                left: HashMap::new(),
            };
        }
        let place = (network(from), to.clone());
        if counts.left.len() >= PLACES && !counts.left.contains_key(&place) {
            return false;
        }
        let count = counts.left.entry(place).or_default();
        let fine = *count < FROM_ONE_PLACE;
        *count += u32::from(fine);
        fine
    }
}

/// One household has a whole /64 of IPv6 addresses, so it counts as one place.
fn network(from: IpAddr) -> IpAddr {
    match from.to_canonical() {
        IpAddr::V6(address) => IpAddr::V6(Ipv6Addr::from_bits(address.to_bits() >> 64 << 64)),
        address => address,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_place_leaves_a_few_an_hour() {
        let strangers = Strangers::default();
        let ana = Address::parse("a.ana~a.example").unwrap();
        let ben = Address::parse("b.ben~a.example").unwrap();
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        for nth in 0..5 {
            assert!(strangers.take(ip(&format!("2001:db8::{nth}")), &ana, 0));
        }
        assert!(!strangers.take(ip("2001:db8::ffff"), &ana, 3599));
        assert!(strangers.take(ip("2001:db8::ffff"), &ben, 3599));
        assert!(strangers.take(ip("2001:db8:0:1::1"), &ana, 3599));
        assert!(strangers.take(ip("2001:db8::ffff"), &ana, 3600));
        for _ in 0..5 {
            assert!(strangers.take(ip("192.0.2.1"), &ana, 3600));
        }
        assert!(!strangers.take(ip("::ffff:192.0.2.1"), &ana, 3600));
    }
}
