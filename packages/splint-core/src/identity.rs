use std::fmt;

use aws_lc_rs::agreement::{self, ECDH_P256, ParsedPublicKey, UnparsedPublicKey};
use aws_lc_rs::digest;
use serde::{Deserialize, Serialize};

use crate::{Error, PublicKey, SigningKey, jws};

const EVENT_VERSION: u8 = 4;
const ALG: &str = "ES256";
const ID_PREFIX: &str = "splint1";
const SHA256_HEX_LEN: usize = 64;
const RECOVERY_TYPE: &str = "splint-recovery";
const RECOVERY_VERSION: u8 = 2;
/// What a stand-in ID commits to in place of a backup: the hex SHA-256 of these bytes and then its
/// key's 65. It's longer than a key, so no backup key can hash to it, and anyone can work it out from
/// the key alone. A stand-in's key was only ever its own, so its ID takes no key statement. Nothing
/// here makes one, and one made elsewhere reads as it always has.
const UNCONFIRMED_OWNER_TAG: &[u8] = b"splint-unconfirmed-owner";
/// What an ID made without a recovery code commits to, the same way: no backup key can hash to it,
/// and a [`StatementKind::RecoveryRule`] by a key that counts sets the real one later.
const RECOVERY_LATER_TAG: &[u8] = b"splint-recovery-later";
/// An identity travels with every message, so its history can't grow without limit. Past this an ID
/// can't be recovered again, and its holder starts a new one.
pub const MAX_RECOVERIES: usize = 8;
const KEY_ADD_TYPE: &str = "splint-key-add";
const KEY_REMOVE_TYPE: &str = "splint-key-remove";
/// A key statement's version also names its kind, apart from a recovery's.
const KEY_ADD_VERSION: u8 = 4;
const KEY_REMOVE_VERSION: u8 = 6;
/// Sets the recovery rule of an ID that was made without one, once.
const RECOVERY_RULE_TYPE: &str = "splint-recovery-rule";
const RECOVERY_RULE_VERSION: u8 = 7;
/// The most keys an ID has at once.
pub const MAX_KEYS: usize = 4;
/// The most keys an ID adds between one recovery and the next. A recovery starts the count again, so a
/// thief holding a stolen key who spends them all leaves the ID's holder nothing worse than recovering.
pub const MAX_ADDITIONS: usize = 8;
/// Past this nothing is worth parsing. Key statements stop short of it by [`RECOVERY_ROOM`] for each
/// recovery the ID has left, so whatever a thief adds and removes, every recovery still fits.
const MAX_ENCODED_CHARS: usize = 80 * 1024;
/// Room for one recovery in an encoded ID, its separator included, with plenty to spare. It's part of
/// what every reader holds an ID to, so it doesn't change.
const RECOVERY_ROOM: usize = 1600;
/// Isn't in base64url or a JWS, so an encoded identity splits one way.
const STATEMENT_SEPARATOR: char = '~';
/// A statement's `issued_at` fits a signed 64-bit integer, as every reader can hold one.
const MAX_ISSUED_AT: u64 = i64::MAX.unsigned_abs();

/// A permanent ID: the hash of the raw identity event, so nobody has to hand it out. Agents and hosts
/// all have this one kind.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SplintId(String);

impl fmt::Display for SplintId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl SplintId {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is shaped like an ID: the prefix, maybe a `g`, then a lowercase hex SHA-256. The
    /// `g` marked a kind of ID nothing here reads, and the shape stays as it was, so what an envelope
    /// may name doesn't change. It says nothing about whether such an ID exists.
    pub fn is_well_formed(&self) -> bool {
        self.0.strip_prefix(ID_PREFIX).is_some_and(|rest| {
            let hash = rest.strip_prefix('g').unwrap_or(rest);
            is_sha256_hex(hash)
        })
    }
}

/// Whether `text` is a SHA-256 hash in its one spelling: 64 lowercase hex.
pub fn is_sha256_hex(text: &str) -> bool {
    text.len() == SHA256_HEX_LEN
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A statement's signing input: its header and payload, without its signature, or an addition's two.
/// An ES256 signature can be respelled without the key, so nothing may turn on its exact bytes, or a
/// host could make one real recovery look like two.
fn signed_part(statement: &str) -> &str {
    statement
        .match_indices('.')
        .nth(1)
        .and_then(|(at, _)| statement.get(..at))
        .unwrap_or(statement)
}

fn id_of(raw_event: &[u8]) -> SplintId {
    SplintId(format!("{ID_PREFIX}{}", sha256_hex(raw_event)))
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, bytes).as_ref())
}

/// What it takes to name this ID's next key. An ID commits to one of these, and each recovery names
/// the next, so a new method can be added here later and an ID can move to it without changing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case", deny_unknown_fields)]
pub enum RecoveryRule {
    /// Whoever holds the key whose public half hashes to this.
    BackupKey { commitment: String },
}

impl RecoveryRule {
    pub fn backup_key(backup: &PublicKey) -> Self {
        Self::BackupKey {
            commitment: commitment_to(backup),
        }
    }

    fn check(&self) -> Result<(), Error> {
        match self {
            Self::BackupKey { commitment } if is_sha256_hex(commitment) => Ok(()),
            Self::BackupKey { .. } => Err(Error::Malformed),
        }
    }

    /// The rule [`UNCONFIRMED_OWNER_TAG`] names for `key`: no backup key can satisfy it, so an ID that
    /// commits to it can never be recovered, and anyone can tell one from the key.
    fn unconfirmed_owner(key: &PublicKey) -> Self {
        let mut bytes = UNCONFIRMED_OWNER_TAG.to_vec();
        bytes.extend_from_slice(key.as_bytes());
        Self::BackupKey {
            commitment: sha256_hex(&bytes),
        }
    }

    /// What an ID made without a recovery code commits to until a key that counts sets one: no
    /// backup can satisfy it, and anyone can tell one from the key the event or a recovery names.
    pub fn later(key: &PublicKey) -> Self {
        let mut bytes = RECOVERY_LATER_TAG.to_vec();
        bytes.extend_from_slice(key.as_bytes());
        Self::BackupKey {
            commitment: sha256_hex(&bytes),
        }
    }

    /// Whether this backup key satisfies the rule.
    pub fn accepts(&self, backup: &PublicKey) -> bool {
        match self {
            Self::BackupKey { commitment } => commitment_to(backup) == *commitment,
        }
    }

    /// The key that signs day to day can't also be the one that replaces it, or stealing one would
    /// be stealing both.
    fn check_apart_from(&self, key: &PublicKey) -> Result<(), Error> {
        if self.accepts(key) {
            return Err(Error::Malformed);
        }
        Ok(())
    }
}

pub(crate) fn commitment_to(key: &PublicKey) -> String {
    sha256_hex(key.as_bytes())
}

/// An identity event.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityEvent {
    v: u8,
    alg: String,
    key: String,
    /// What others would seal to, apart from the key that signs.
    seal: String,
    recovery: RecoveryRule,
}

/// Names an ID's next key and next rule, signed by the backup key its current rule commits to. It's
/// the only thing that can change an ID's key, so a thief holding the current key can't.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryPayload {
    v: u8,
    id: SplintId,
    seq: usize,
    /// The hash of what this follows, so a statement fits only one place in one history.
    prev: String,
    backup: String,
    key: String,
    seal: String,
    recovery: RecoveryRule,
    issued_at: u64,
}

/// Adds a key to an ID, signed by a key that counts now and by the key it adds, over the same signing
/// input. A host rotates its key with one, and then a [`KeyRemovePayload`] of the old key.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyAddPayload {
    v: u8,
    id: SplintId,
    seq: usize,
    prev: String,
    /// The name of the key that signed, which is the only one the signature is checked under.
    by: String,
    key: String,
    issued_at: u64,
}

/// Takes a key out of the ones that count, signed by any key that counts now, that one included.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyRemovePayload {
    v: u8,
    id: SplintId,
    seq: usize,
    prev: String,
    by: String,
    /// The name of the key that stops counting.
    key: String,
    issued_at: u64,
}

/// Sets the recovery rule of an ID made without one, signed by any key that counts now. It's taken
/// once, while the rule is still [`RecoveryRule::later`], so a key that counts can't move a recovery
/// code that's set, and the code is made only when the person saves it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryRulePayload {
    v: u8,
    id: SplintId,
    seq: usize,
    prev: String,
    by: String,
    recovery: RecoveryRule,
    issued_at: u64,
}

/// One of an ID's keys, which signs ES256.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerKey {
    point: PublicKey,
}

impl OwnerKey {
    pub fn point(&self) -> &PublicKey {
        &self.point
    }

    /// What a key statement calls it: the lowercase hex SHA-256 of its 65-byte point.
    pub fn name(&self) -> String {
        commitment_to(&self.point)
    }

    /// The name a key statement would give `point`.
    pub fn name_of(point: &PublicKey) -> String {
        commitment_to(point)
    }
}

/// What an ID's event or one recovery named, and every key added while it was the newest.
#[derive(Clone, Debug)]
struct Epoch {
    key: OwnerKey,
    seal: SealPublicKey,
    rule: RecoveryRule,
    /// Every key added in this epoch, whether or not it was removed since.
    added: Vec<OwnerKey>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StatementKind {
    Recovery,
    KeyAdd,
    KeyRemove,
    RecoveryRule,
}

impl StatementKind {
    /// A statement's kind is its header's `typ`, and nothing else, so its `v` is held to that kind. An
    /// addition carries the added key's signature after the one its header names, and one without it
    /// is no statement at all.
    fn of(statement: &str) -> Result<Self, Error> {
        if let Some((signed, _)) = statement.rsplit_once('.')
            && jws::parse(signed, KEY_ADD_TYPE).is_ok()
        {
            return Ok(Self::KeyAdd);
        }
        [
            (RECOVERY_TYPE, Self::Recovery),
            (KEY_REMOVE_TYPE, Self::KeyRemove),
            (RECOVERY_RULE_TYPE, Self::RecoveryRule),
        ]
        .into_iter()
        .find(|(typ, _)| jws::parse(statement, typ).is_ok())
        .map(|(_, kind)| kind)
        .ok_or(Error::Malformed)
    }
}

#[derive(Clone, Debug)]
struct Statement {
    compact: String,
    kind: StatementKind,
}

/// An ID's event and each statement since, all checked. Anyone can check one with nothing but itself,
/// so a host's word adds nothing: it can only show an older one, which is why a reader keeps the
/// newest it has seen with [`Self::newest_of`].
#[derive(Clone, Debug)]
pub struct Identity {
    raw: Vec<u8>,
    id: SplintId,
    current: Epoch,
    earlier: Vec<Epoch>,
    /// The keys that count now, in order: the current epoch's key unless it was removed, then each
    /// added key still counting.
    keys: Vec<OwnerKey>,
    statements: Vec<Statement>,
}

impl Identity {
    pub fn create(
        key: &SigningKey,
        seal: &SealPublicKey,
        recovery: RecoveryRule,
    ) -> Result<Self, Error> {
        let raw = serde_json::to_vec(&IdentityEvent {
            v: EVENT_VERSION,
            alg: ALG.to_owned(),
            key: jws::encode(key.public_key().as_bytes()),
            seal: seal.encoded(),
            recovery,
        })
        .map_err(|_| Error::Malformed)?;
        Self::parse(&raw)
    }

    fn starting(raw: &[u8], id: SplintId, epoch: Epoch) -> Self {
        Self {
            raw: raw.to_vec(),
            id,
            keys: vec![epoch.key.clone()],
            current: epoch,
            earlier: Vec::new(),
            statements: Vec::new(),
        }
    }

    /// An event with nothing after it. Only the exact bytes `create` writes are valid, so a key has
    /// one ID and every event is the same small size. A sender's identity travels with each of its
    /// messages, so one it could pad would make every message larger than it needs to be.
    pub fn parse(raw: &[u8]) -> Result<Self, Error> {
        let event: IdentityEvent = serde_json::from_slice(raw).map_err(|_| Error::Malformed)?;
        if event.v != EVENT_VERSION || event.alg != ALG {
            return Err(Error::Malformed);
        }
        event.recovery.check()?;
        let key = PublicKey::from_bytes(&jws::decode(&event.key)?)?;
        event.recovery.check_apart_from(&key)?;
        let seal = sealing_key_apart(&event.seal, &key)?;
        if serde_json::to_vec(&event).map_err(|_| Error::Malformed)? != raw {
            return Err(Error::Malformed);
        }
        let epoch = Epoch {
            key: OwnerKey { point: key },
            seal,
            rule: event.recovery,
            added: Vec::new(),
        };
        Ok(Self::starting(raw, id_of(raw), epoch))
    }

    /// Whether this ID's event commits to [`UNCONFIRMED_OWNER_TAG`] and nothing came after it: no
    /// backup anyone holds satisfies its rule, so it was never recovered and never can be.
    fn is_unconfirmed_owner(&self) -> bool {
        self.statements.is_empty()
            && self.current.rule == RecoveryRule::unconfirmed_owner(&self.current.key.point)
    }

    /// Whether this ID has no recovery code yet: its rule is still [`RecoveryRule::later`], so nothing
    /// can recover it until a key that counts sets one.
    pub fn recovery_is_later(&self) -> bool {
        self.current.rule == RecoveryRule::later(&self.current.key.point)
    }

    /// Whether whoever holds `key` began this ID's history: its event names `key`, and its first
    /// statement is one only a key that counts signs, which at that point is `key` alone.
    /// Nothing in an event is signed, so anyone can make one naming any key under a rule of their own,
    /// and a first statement that's a recovery is signed by that rule's backup, which says nothing of
    /// `key`. So is an event with nothing after it.
    pub fn rooted_in(&self, key: &PublicKey) -> bool {
        let event = self.earlier.first().unwrap_or(&self.current);
        event.key.point == *key
            && self
                .statements
                .first()
                .is_some_and(|first| first.kind != StatementKind::Recovery)
    }

    fn has_key_statements(&self) -> bool {
        self.statements
            .iter()
            .any(|statement| statement.kind != StatementKind::Recovery)
    }

    /// What an agent signs is refused from an ID that added or removed a key, whatever key signed it.
    /// Only a host's ID rotates its key that way, and a host signs no message as an agent.
    fn signs_as_an_agent(&self) -> Result<(), Error> {
        if self.has_key_statements() {
            return Err(Error::WrongSigner);
        }
        Ok(())
    }

    pub fn from_encoded(text: &str) -> Result<Self, Error> {
        if text.len() > MAX_ENCODED_CHARS {
            return Err(Error::Malformed);
        }
        let mut parts = text.split(STATEMENT_SEPARATOR);
        let event = parts.next().ok_or(Error::Malformed)?;
        let mut identity = Self::parse(&jws::decode(event)?)?;
        for statement in parts {
            identity.take_statement(statement)?;
        }
        Ok(identity)
    }

    /// The ID an encoded identity names, from its event's bytes alone, before any of it is checked.
    /// It's only for finding what to check it against, so a lookup that finds nothing ends it with no
    /// signature checked. It's the ID [`Self::from_encoded`] gives, whenever that succeeds.
    pub fn claimed_id(text: &str) -> Result<SplintId, Error> {
        if text.len() > MAX_ENCODED_CHARS {
            return Err(Error::Malformed);
        }
        let event = text
            .split(STATEMENT_SEPARATOR)
            .next()
            .ok_or(Error::Malformed)?;
        Ok(id_of(&jws::decode(event)?))
    }

    pub fn encoded(&self) -> String {
        let mut text = jws::encode(&self.raw);
        for statement in &self.statements {
            text.push(STATEMENT_SEPARATOR);
            text.push_str(&statement.compact);
        }
        text
    }

    pub fn id(&self) -> &SplintId {
        &self.id
    }

    /// The keys that count now, the event's or newest recovery's first unless it was removed.
    pub fn keys(&self) -> &[OwnerKey] {
        &self.keys
    }

    /// The one key that counts now, for an ID that has one: every agent's, and a host's but halfway
    /// through a rotation. An ID with more than one is `WrongSigner`, so code that assumes one key
    /// fails rather than picking one.
    pub fn sole_key(&self) -> Result<&PublicKey, Error> {
        match self.keys.as_slice() {
            [only] => Ok(&only.point),
            _ => Err(Error::WrongSigner),
        }
    }

    /// The event's and each recovery's, oldest first.
    fn epochs(&self) -> impl Iterator<Item = &Epoch> {
        self.earlier.iter().chain([&self.current])
    }

    /// Every key this copy's chain has had, oldest first: each epoch's own, then what it added.
    fn every_key(&self) -> impl Iterator<Item = &OwnerKey> {
        self.epochs()
            .flat_map(|epoch| std::iter::once(&epoch.key).chain(&epoch.added))
    }

    /// Whether this ID's key is, or ever was, this one, so a key one job uses can't be given another.
    fn has_had_key(&self, key: &PublicKey) -> bool {
        self.every_key().any(|had| &had.point == key)
    }

    /// The payload of something this ID signed as an agent, under the keys that count now. Anything
    /// arriving now is checked with this.
    pub(crate) fn verify(&self, compact: &str, typ: &str) -> Result<Vec<u8>, Error> {
        self.signs_as_an_agent()?;
        let parts = jws::parse(compact, typ)?;
        signed_by_one_of(&parts, &self.keys)?;
        Ok(parts.payload)
    }

    /// The seal key this ID names now.
    pub fn seal_key(&self) -> &SealPublicKey {
        &self.current.seal
    }

    pub fn rule(&self) -> &RecoveryRule {
        &self.current.rule
    }

    pub fn recoveries(&self) -> usize {
        self.count(StatementKind::Recovery)
    }

    /// How many more keys this ID can add before its next recovery.
    pub fn additions_left(&self) -> usize {
        MAX_ADDITIONS.saturating_sub(self.current.added.len())
    }

    /// Every statement after the event, of any kind.
    pub fn statements(&self) -> usize {
        self.statements.len()
    }

    fn count(&self, kind: StatementKind) -> usize {
        self.statements
            .iter()
            .filter(|statement| statement.kind == kind)
            .count()
    }

    /// Whether a backup key is the one this ID's rule commits to. An untested backup isn't recovery.
    pub fn check_backup(&self, backup: &PublicKey) -> Result<(), Error> {
        if self.current.rule.accepts(backup) {
            Ok(())
        } else {
            Err(Error::ProofMismatch)
        }
    }

    /// Names this ID's next key and rule. It's signed by the backup key, and the result is checked
    /// the way a reader will check it, so a key that isn't the backup gets nothing.
    pub fn recover(
        &self,
        backup: &SigningKey,
        key: &PublicKey,
        seal: &SealPublicKey,
        recovery: RecoveryRule,
        now: u64,
    ) -> Result<Self, Error> {
        let payload = serde_json::to_vec(&RecoveryPayload {
            v: RECOVERY_VERSION,
            id: self.id.clone(),
            seq: self.next_seq(),
            prev: self.head_hash(),
            backup: jws::encode(backup.public_key().as_bytes()),
            key: jws::encode(key.as_bytes()),
            seal: seal.encoded(),
            recovery,
            issued_at: now,
        })
        .map_err(|_| Error::Malformed)?;
        self.with_statement(&jws::sign(backup, RECOVERY_TYPE, &payload)?)
    }

    /// What adding `key` signs.
    fn key_add_payload(&self, by: &OwnerKey, key: &PublicKey, now: u64) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(&KeyAddPayload {
            v: KEY_ADD_VERSION,
            id: self.id.clone(),
            seq: self.next_seq(),
            prev: self.head_hash(),
            by: by.name(),
            key: jws::encode(key.as_bytes()),
            issued_at: now,
        })
        .map_err(|_| Error::Malformed)
    }

    /// What removing the key named `key` signs.
    fn key_remove_payload(&self, by: &OwnerKey, key: &str, now: u64) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(&KeyRemovePayload {
            v: KEY_REMOVE_VERSION,
            id: self.id.clone(),
            seq: self.next_seq(),
            prev: self.head_hash(),
            by: by.name(),
            key: key.to_owned(),
            issued_at: now,
        })
        .map_err(|_| Error::Malformed)
    }

    /// Adds the key `key`, signed by `signer`, a key that counts now, and by `key` itself.
    pub fn add_key(&self, signer: &SigningKey, key: &SigningKey, now: u64) -> Result<Self, Error> {
        let by = self.counting(signer)?;
        let payload = self.key_add_payload(by, &key.public_key(), now)?;
        let signed = jws::sign(signer, KEY_ADD_TYPE, &payload)?;
        let added = jws::signature_over(key, signed_part(&signed))?;
        self.with_statement(&format!("{signed}.{added}"))
    }

    /// What setting the recovery rule signs.
    fn recovery_rule_payload(
        &self,
        by: &OwnerKey,
        recovery: &RecoveryRule,
        now: u64,
    ) -> Result<Vec<u8>, Error> {
        serde_json::to_vec(&RecoveryRulePayload {
            v: RECOVERY_RULE_VERSION,
            id: self.id.clone(),
            seq: self.next_seq(),
            prev: self.head_hash(),
            by: by.name(),
            recovery: recovery.clone(),
            issued_at: now,
        })
        .map_err(|_| Error::Malformed)
    }

    /// Sets the recovery rule of an ID made without one, signed by `signer`, a key that counts.
    pub fn set_recovery_rule(
        &self,
        signer: &SigningKey,
        recovery: &RecoveryRule,
        now: u64,
    ) -> Result<Self, Error> {
        let by = self.counting(signer)?;
        let payload = self.recovery_rule_payload(by, recovery, now)?;
        self.with_statement(&jws::sign(signer, RECOVERY_RULE_TYPE, &payload)?)
    }

    /// Removes the key named `key`, signed by `signer`, a key that counts now.
    pub fn remove_key(&self, signer: &SigningKey, key: &str, now: u64) -> Result<Self, Error> {
        let by = self.counting(signer)?;
        let payload = self.key_remove_payload(by, key, now)?;
        self.with_statement(&jws::sign(signer, KEY_REMOVE_TYPE, &payload)?)
    }

    /// The key that counts now that `signer` holds, which signs this ID's next key statement. An
    /// agent's key, as its host holds it, signs none, so nothing that asks a host to sign as an agent
    /// can add, remove or set anything for the agent's ID.
    fn counting(&self, signer: &SigningKey) -> Result<&OwnerKey, Error> {
        if signer.is_agents() {
            return Err(Error::WrongSigner);
        }
        let point = signer.public_key();
        self.keys
            .iter()
            .find(|key| key.point == point)
            .ok_or(Error::WrongSigner)
    }

    /// This ID with one more statement, of any kind, checked as a reader checks it.
    fn with_statement(&self, compact: &str) -> Result<Self, Error> {
        let mut next = self.clone();
        next.take_statement(compact)?;
        Ok(next)
    }

    fn next_seq(&self) -> usize {
        self.statements.len().saturating_add(1)
    }

    /// The hash of its newest statement, which names this copy of an ID among any others that part ways.
    fn head_hash(&self) -> String {
        match self.statements.last() {
            Some(statement) => sha256_hex(signed_part(&statement.compact).as_bytes()),
            None => sha256_hex(&self.raw),
        }
    }

    fn take_statement(&mut self, statement: &str) -> Result<(), Error> {
        match StatementKind::of(statement)? {
            StatementKind::Recovery => self.take_recovery(statement),
            StatementKind::KeyAdd => self.take_key_add(statement),
            StatementKind::KeyRemove => self.take_key_remove(statement),
            StatementKind::RecoveryRule => self.take_recovery_rule(statement),
        }
    }

    /// Whether a statement names this ID and follows this copy's newest, which every kind has to.
    fn follows(&self, id: &SplintId, seq: usize, prev: &str) -> Result<(), Error> {
        if id != &self.id || seq != self.next_seq() || prev != self.head_hash() {
            return Err(Error::ProofMismatch);
        }
        Ok(())
    }

    /// Whether a key statement leaves room in the encoded ID for every recovery it has left, so adding
    /// and removing sign-ins, however often a thief does it, never fills an ID its owner can't recover.
    fn leaves_room_after(&self, statement: &str) -> Result<(), Error> {
        let left = MAX_RECOVERIES.saturating_sub(self.recoveries());
        let used = self
            .statements
            .iter()
            .fold(jws::encode(&self.raw).len(), |sum, one| {
                sum.saturating_add(one.compact.len()).saturating_add(1)
            });
        let after = used
            .saturating_add(statement.len())
            .saturating_add(1)
            .saturating_add(left.saturating_mul(RECOVERY_ROOM));
        if after > MAX_ENCODED_CHARS {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    fn push(&mut self, statement: &str, kind: StatementKind) {
        self.statements.push(Statement {
            compact: statement.to_owned(),
            kind,
        });
    }

    fn take_recovery(&mut self, statement: &str) -> Result<(), Error> {
        if self.recoveries() >= MAX_RECOVERIES {
            return Err(Error::Malformed);
        }
        let claimed = jws::unverified_payload(statement, RECOVERY_TYPE)?;
        let payload: RecoveryPayload =
            serde_json::from_slice(&claimed).map_err(|_| Error::Malformed)?;
        if serde_json::to_vec(&payload).map_err(|_| Error::Malformed)? != claimed {
            return Err(Error::Malformed);
        }
        if payload.issued_at > MAX_ISSUED_AT {
            return Err(Error::Malformed);
        }
        if payload.v != RECOVERY_VERSION {
            return Err(Error::Malformed);
        }
        self.follows(&payload.id, payload.seq, &payload.prev)?;
        let backup = PublicKey::from_encoded(&payload.backup)?;
        if !self.current.rule.accepts(&backup) {
            return Err(Error::WrongSigner);
        }
        jws::verify(statement, &backup, RECOVERY_TYPE)?;
        payload.recovery.check()?;
        let key = PublicKey::from_encoded(&payload.key)?;
        payload.recovery.check_apart_from(&key)?;
        // Whoever recovers holds the code, so the next rule is a real one: only an ID's event goes
        // without, which keeps a rule statement to one per ID.
        if payload.recovery == RecoveryRule::later(&key) {
            return Err(Error::Malformed);
        }
        let seal = sealing_key_apart(&payload.seal, &key)?;
        // A key replaced because it was lost or stolen went with the sealing key beside it, so a new
        // signing key needs a sealing key this ID has never had, or a thief could still read what's
        // sealed to it. A transfer keeping the signing key may keep the sealing key too. Both are read
        // against the key the event or the newest recovery named, whatever was added since.
        let new_signer = key != self.current.key.point;
        if new_signer && self.epochs().any(|epoch| epoch.seal == seal) {
            return Err(Error::Malformed);
        }
        // A backup key has shown its public half, and might have been copied while it was in use,
        // so each recovery has to name one this ID has never had.
        if self.epochs().any(|epoch| epoch.rule == payload.recovery) {
            return Err(Error::Malformed);
        }
        // Nor commit to a key this ID has had, or seal to one, so a key's name and a commitment never
        // mean the same key, and a device that held a key never holds the backup or the sealing key.
        if self.every_key().any(|had| {
            payload.recovery.accepts(&had.point) || had.point.as_bytes() == seal.as_bytes()
        }) {
            return Err(Error::Malformed);
        }
        let key = OwnerKey { point: key };
        let next = Epoch {
            key: key.clone(),
            seal,
            rule: payload.recovery,
            added: Vec::new(),
        };
        // The backup overrides every key: only the one it names counts after it.
        self.earlier
            .push(std::mem::replace(&mut self.current, next));
        self.keys = vec![key];
        self.push(statement, StatementKind::Recovery);
        Ok(())
    }

    /// The key that counts now that a key statement names as its signer, checked under that key alone.
    fn signer_of(&self, statement: &str, typ: &str, by: &str) -> Result<&OwnerKey, Error> {
        // A stand-in's key was only ever its own, and nobody else signed for it.
        if self.is_unconfirmed_owner() {
            return Err(Error::Malformed);
        }
        let signer = self
            .keys
            .iter()
            .find(|key| key.name() == by)
            .ok_or(Error::WrongSigner)?;
        let parts = jws::parse(statement, typ)?;
        signer
            .point
            .verify(parts.signing_input.as_bytes(), &parts.signature)?;
        Ok(signer)
    }

    fn take_key_add(&mut self, statement: &str) -> Result<(), Error> {
        // The key that counts signs as any statement's does, and the added key signs the same input.
        let (signed, added_signature) = statement.rsplit_once('.').ok_or(Error::Malformed)?;
        let claimed = jws::unverified_payload(signed, KEY_ADD_TYPE)?;
        let payload: KeyAddPayload =
            serde_json::from_slice(&claimed).map_err(|_| Error::Malformed)?;
        if serde_json::to_vec(&payload).map_err(|_| Error::Malformed)? != claimed
            || !is_sha256_hex(&payload.by)
            || payload.issued_at > MAX_ISSUED_AT
        {
            return Err(Error::Malformed);
        }
        if payload.v != KEY_ADD_VERSION {
            return Err(Error::Malformed);
        }
        let point = PublicKey::from_encoded(&payload.key)?;
        // The same curve check a seal key gets: a signing key that isn't on the curve verifies
        // nothing, and an ID shouldn't carry one.
        SealPublicKey::from_bytes(point.as_bytes())?;
        self.follows(&payload.id, payload.seq, &payload.prev)?;
        self.signer_of(signed, KEY_ADD_TYPE, &payload.by)?;
        // Nobody adds a key they don't hold. A key that counts alone could add any point, an agent's
        // own key among them, which anyone can read; this way only whoever holds that key can, and an
        // agent's key, as its host holds it, signs no input made elsewhere.
        let added = jws::signature_segment(added_signature)?;
        point.verify(signed_part(signed).as_bytes(), &added)?;
        // A point this ID has had, or the backup it commits to now, would give one key two jobs.
        let sealed_to = self
            .epochs()
            .any(|epoch| epoch.seal.as_bytes() == point.as_bytes());
        if self.has_had_key(&point) || sealed_to || self.current.rule.accepts(&point) {
            return Err(Error::Malformed);
        }
        if self.keys.len() >= MAX_KEYS || self.current.added.len() >= MAX_ADDITIONS {
            return Err(Error::Malformed);
        }
        self.leaves_room_after(statement)?;
        let key = OwnerKey { point };
        self.current.added.push(key.clone());
        self.keys.push(key);
        self.push(statement, StatementKind::KeyAdd);
        Ok(())
    }

    fn take_key_remove(&mut self, statement: &str) -> Result<(), Error> {
        let claimed = jws::unverified_payload(statement, KEY_REMOVE_TYPE)?;
        let payload: KeyRemovePayload =
            serde_json::from_slice(&claimed).map_err(|_| Error::Malformed)?;
        if serde_json::to_vec(&payload).map_err(|_| Error::Malformed)? != claimed
            || payload.v != KEY_REMOVE_VERSION
            || !is_sha256_hex(&payload.by)
            || !is_sha256_hex(&payload.key)
            || payload.issued_at > MAX_ISSUED_AT
        {
            return Err(Error::Malformed);
        }
        self.follows(&payload.id, payload.seq, &payload.prev)?;
        self.signer_of(statement, KEY_REMOVE_TYPE, &payload.by)?;
        let at = self
            .keys
            .iter()
            .position(|key| key.name() == payload.key)
            .ok_or(Error::Malformed)?;
        if self.keys.len() < 2 {
            return Err(Error::Malformed);
        }
        self.leaves_room_after(statement)?;
        self.keys.remove(at);
        self.push(statement, StatementKind::KeyRemove);
        Ok(())
    }

    fn take_recovery_rule(&mut self, statement: &str) -> Result<(), Error> {
        let claimed = jws::unverified_payload(statement, RECOVERY_RULE_TYPE)?;
        let payload: RecoveryRulePayload =
            serde_json::from_slice(&claimed).map_err(|_| Error::Malformed)?;
        if serde_json::to_vec(&payload).map_err(|_| Error::Malformed)? != claimed
            || payload.v != RECOVERY_RULE_VERSION
            || !is_sha256_hex(&payload.by)
            || payload.issued_at > MAX_ISSUED_AT
        {
            return Err(Error::Malformed);
        }
        payload.recovery.check()?;
        self.follows(&payload.id, payload.seq, &payload.prev)?;
        self.signer_of(statement, RECOVERY_RULE_TYPE, &payload.by)?;
        // Once, while there's none: a key that counts can't move a recovery code that's set, or a
        // thief holding one could take the ID from the owner for good.
        if !self.recovery_is_later() {
            return Err(Error::Malformed);
        }
        // Nor commit to a rule this ID has had, a key it has had or a key it seals to, so a device
        // that held a key never holds the backup, as a recovery's next rule can't.
        let commits_to = |bytes: &[u8]| matches!(&payload.recovery, RecoveryRule::BackupKey { commitment } if *commitment == sha256_hex(bytes));
        if self
            .epochs()
            .any(|epoch| epoch.rule == payload.recovery || commits_to(epoch.seal.as_bytes()))
            || self.every_key().any(|had| commits_to(had.point.as_bytes()))
        {
            return Err(Error::Malformed);
        }
        self.leaves_room_after(statement)?;
        self.current.rule = payload.recovery;
        self.push(statement, StatementKind::RecoveryRule);
        Ok(())
    }

    /// Whether this is `older`, or `older` with more statements after it.
    fn extends(&self, older: &Self) -> bool {
        self.id == older.id
            && self.statements.len() >= older.statements.len()
            && self.shared_with(older) == older.statements.len()
    }

    /// How many statements two copies share before they part ways.
    fn shared_with(&self, other: &Self) -> usize {
        self.statements
            .iter()
            .zip(&other.statements)
            .take_while(|(a, b)| signed_part(&a.compact) == signed_part(&b.compact))
            .count()
    }

    fn recovered_after(&self, shared: usize) -> bool {
        self.statements
            .iter()
            .skip(shared)
            .any(|statement| statement.kind == StatementKind::Recovery)
    }

    /// Whether a reader holding `held` takes this copy in its place: it extends `held`, or parts ways
    /// with it and has the only recovery since. The same copy changes nothing. One `held` extends is
    /// `Stale`, as it names a key given up or leaves one out. One that parts ways with `held` and
    /// doesn't win is `Forked`, which a host answers with a conflict, keeping what it holds, until it's
    /// signed again on top of that or a recovery settles it.
    pub fn replaces(&self, held: &Self) -> Result<bool, Error> {
        if self.id != held.id {
            return Err(Error::ProofMismatch);
        }
        if held.extends(self) {
            return if self.statements.len() == held.statements.len() {
                Ok(false)
            } else {
                Err(Error::Stale)
            };
        }
        if self.extends(held) {
            return Ok(true);
        }
        let shared = self.shared_with(held);
        match (self.recovered_after(shared), held.recovered_after(shared)) {
            (true, false) => Ok(true),
            (false, true) | (true, true) | (false, false) => Err(Error::Forked),
        }
    }

    /// Which of two copies of one ID to believe. An older copy changes nothing, so a host can't bring
    /// a stolen key back by showing one. Of two that part ways, the one with a recovery after they
    /// part wins, as the backup overrides any key. Otherwise nothing here can say which is real: two
    /// recoveries took the backup, and two branches of key statements took two of the ID's keys.
    pub fn newest_of(&self, other: &Self) -> Result<Self, Error> {
        if self.id != other.id {
            return Err(Error::ProofMismatch);
        }
        if other.extends(self) {
            return Ok(other.clone());
        }
        if self.extends(other) {
            return Ok(self.clone());
        }
        let shared = self.shared_with(other);
        match (self.recovered_after(shared), other.recovered_after(shared)) {
            (true, false) => Ok(self.clone()),
            (false, true) => Ok(other.clone()),
            (true, true) | (false, false) => Err(Error::Forked),
        }
    }
}

/// Whether one of the keys that count made this signature: each is tried in turn.
fn signed_by_one_of(parts: &jws::Parts<'_>, keys: &[OwnerKey]) -> Result<(), Error> {
    let input = parts.signing_input.as_bytes();
    if keys
        .iter()
        .any(|key| key.point.verify(input, &parts.signature).is_ok())
    {
        return Ok(());
    }
    Err(Error::BadSignature)
}

/// The key an ID names for sealing to it, apart from the key that signs: a P-256 point, uncompressed
/// and on the curve. The ID commits to it, so nobody can swap in another without the ID changing.
/// Nothing is sealed to an ID now, so the one an ID is made with is [`Self::fresh`], whose private
/// half nobody keeps, and sealing can come later without a new ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealPublicKey(Vec<u8>);

impl SealPublicKey {
    /// The public half of a fresh P-256 key, whose private half is dropped here.
    pub fn fresh() -> Result<Self, Error> {
        let private = agreement::PrivateKey::generate(&ECDH_P256).map_err(|_| Error::Crypto)?;
        let public = private.compute_public_key().map_err(|_| Error::Crypto)?;
        Self::from_bytes(public.as_ref())
    }

    /// Refuses anything that isn't an uncompressed point on the curve: 65 bytes, the tag 4, and both
    /// coordinates below the field's prime.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        PublicKey::from_bytes(bytes)?;
        ParsedPublicKey::try_from(&UnparsedPublicKey::new(&ECDH_P256, bytes))
            .map_err(|_| Error::Malformed)?;
        Ok(Self(bytes.to_vec()))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn encoded(&self) -> String {
        jws::encode(&self.0)
    }

    pub fn from_encoded(text: &str) -> Result<Self, Error> {
        Self::from_bytes(&jws::decode(text)?)
    }
}

/// A seal key that isn't the signing key's own point, so one key never does both jobs.
fn sealing_key_apart(encoded: &str, key: &PublicKey) -> Result<SealPublicKey, Error> {
    let seal = SealPublicKey::from_encoded(encoded)?;
    if seal.as_bytes() == key.as_bytes() {
        return Err(Error::Malformed);
    }
    Ok(seal)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_793_750_400;

    struct Holder {
        key: SigningKey,
        backup: SigningKey,
        identity: Identity,
    }

    fn holder() -> Holder {
        let key = SigningKey::generate().unwrap();
        let backup = SigningKey::generate().unwrap();
        let rule = RecoveryRule::backup_key(&backup.public_key());
        let identity = Identity::create(&key, &crate::test_seal(), rule).unwrap();
        Holder {
            key,
            backup,
            identity,
        }
    }

    fn fresh_rule() -> RecoveryRule {
        RecoveryRule::backup_key(&SigningKey::generate().unwrap().public_key())
    }

    /// A host looks an ID up by what it claims before checking anything, so the claim has to be the
    /// ID a check gives, recoveries and all, or a real agent would go unfound.
    #[test]
    fn the_id_an_identity_claims_is_the_one_it_checks_out_as() {
        let ana = holder();
        let recovered = ana
            .identity
            .recover(
                &ana.backup,
                &SigningKey::generate().unwrap().public_key(),
                &crate::test_seal(),
                fresh_rule(),
                NOW,
            )
            .unwrap();
        for identity in [&ana.identity, &recovered] {
            let text = identity.encoded();
            assert_eq!(&Identity::claimed_id(&text).unwrap(), identity.id());
            assert_eq!(Identity::from_encoded(&text).unwrap().id(), identity.id());
        }
        // It's only a claim: a recovery nobody's backup signed leaves it, and fails the check.
        let forged = format!("{}~{}", ana.identity.encoded(), jws::encode(b"not signed"));
        assert_eq!(&Identity::claimed_id(&forged).unwrap(), ana.identity.id());
        assert!(Identity::from_encoded(&forged).is_err());
    }

    /// A stand-in ID can't be recovered by anyone, even whoever holds its key, and takes no key
    /// statement, so one made elsewhere reads as it always has.
    #[test]
    fn an_unconfirmed_owner_is_known_by_its_key_alone_and_never_changes() {
        let key = SigningKey::generate().unwrap();
        let rule = RecoveryRule::unconfirmed_owner(&key.public_key());
        let stand_in = Identity::create(&key, &crate::test_seal(), rule).unwrap();
        assert!(stand_in.is_unconfirmed_owner());
        assert!(!holder().identity.is_unconfirmed_owner());
        let read_back = Identity::from_encoded(&stand_in.encoded()).unwrap();
        assert!(read_back.is_unconfirmed_owner());
        // Someone else's tag names nobody's stand-in, and is just a backup nobody holds.
        let other = SigningKey::generate().unwrap().public_key();
        let borrowed = RecoveryRule::unconfirmed_owner(&other);
        let not_one = Identity::create(&key, &crate::test_seal(), borrowed).unwrap();
        assert!(!not_one.is_unconfirmed_owner());
        for signer in [&key, &SigningKey::generate().unwrap()] {
            let tried = stand_in.recover(
                signer,
                &key.public_key(),
                stand_in.seal_key(),
                fresh_rule(),
                NOW,
            );
            assert_eq!(tried.err(), Some(Error::WrongSigner));
        }
        let laptop = SigningKey::generate().unwrap();
        assert_eq!(
            stand_in.add_key(&key, &laptop, NOW).err(),
            Some(Error::Malformed)
        );
        // Control: the ID that borrowed the tag isn't one, and takes the same addition.
        assert!(not_one.add_key(&key, &laptop, NOW).is_ok());
    }

    /// Whoever took a key may hold the sealing key beside it, so replacing one replaces both.
    #[test]
    fn a_new_key_needs_a_new_sealing_key_and_a_transfer_may_keep_both() {
        let ana = holder();
        let old_seal = ana.identity.seal_key().clone();
        let new_key = SigningKey::generate().unwrap().public_key();
        assert_eq!(
            ana.identity
                .recover(&ana.backup, &new_key, &old_seal, fresh_rule(), NOW)
                .err(),
            Some(Error::Malformed)
        );
        let new_seal = crate::test_seal();
        let recovered = ana
            .identity
            .recover(&ana.backup, &new_key, &new_seal, fresh_rule(), NOW)
            .unwrap();
        assert_eq!(recovered.seal_key(), &new_seal);
        assert_eq!(recovered.id(), ana.identity.id());
        let kept = ana
            .identity
            .recover(
                &ana.backup,
                ana.identity.sole_key().unwrap(),
                &old_seal,
                fresh_rule(),
                NOW,
            )
            .unwrap();
        assert_eq!(kept.seal_key(), &old_seal);
        // Read back from what travels, the same holds.
        let swapped = Identity::from_encoded(&recovered.encoded()).unwrap();
        assert_eq!(swapped.seal_key(), &new_seal);
    }

    #[test]
    fn a_stolen_key_cant_recover() {
        let ana = holder();
        let thief = SigningKey::generate().unwrap();
        for signer in [&ana.key, &thief] {
            assert_eq!(
                ana.identity
                    .recover(
                        signer,
                        &thief.public_key(),
                        &crate::test_seal(),
                        fresh_rule(),
                        NOW
                    )
                    .err(),
                Some(Error::WrongSigner)
            );
        }
    }

    #[test]
    fn a_backup_works_once_and_the_next_rule_takes_over() {
        let ana = holder();
        let next_backup = SigningKey::generate().unwrap();
        let new_key = SigningKey::generate().unwrap();
        let once = ana
            .identity
            .recover(
                &ana.backup,
                &new_key.public_key(),
                &crate::test_seal(),
                RecoveryRule::backup_key(&next_backup.public_key()),
                NOW,
            )
            .unwrap();
        assert_eq!(
            once.recover(
                &ana.backup,
                &new_key.public_key(),
                &crate::test_seal(),
                fresh_rule(),
                NOW
            )
            .err(),
            Some(Error::WrongSigner)
        );
        let twice = once
            .recover(
                &next_backup,
                &new_key.public_key(),
                &crate::test_seal(),
                fresh_rule(),
                NOW,
            )
            .unwrap();
        assert_eq!(twice.recoveries(), 2);

        let same_rule = RecoveryRule::backup_key(&next_backup.public_key());
        assert_eq!(
            once.recover(
                &next_backup,
                &new_key.public_key(),
                &crate::test_seal(),
                same_rule,
                NOW
            )
            .err(),
            Some(Error::Malformed)
        );
    }

    #[test]
    fn an_older_copy_cant_undo_a_recovery_and_a_fork_is_refused() {
        let ana = holder();
        let (first, second) = (
            SigningKey::generate().unwrap().public_key(),
            SigningKey::generate().unwrap().public_key(),
        );
        let recovered = ana
            .identity
            .recover(&ana.backup, &first, &crate::test_seal(), fresh_rule(), NOW)
            .unwrap();
        let older = Identity::from_encoded(&ana.identity.encoded()).unwrap();
        assert_eq!(
            recovered.newest_of(&older).unwrap().sole_key().unwrap(),
            &first
        );
        assert_eq!(
            older.newest_of(&recovered).unwrap().sole_key().unwrap(),
            &first
        );
        assert!(recovered.extends(&older) && !older.extends(&recovered));

        let forked = ana
            .identity
            .recover(&ana.backup, &second, &crate::test_seal(), fresh_rule(), NOW)
            .unwrap();
        assert_eq!(recovered.newest_of(&forked).err(), Some(Error::Forked));
        let other = holder();
        assert_eq!(
            recovered.newest_of(&other.identity).err(),
            Some(Error::ProofMismatch)
        );
    }

    #[test]
    fn an_id_can_be_recovered_only_so_many_times() {
        let ana = holder();
        let mut backup = ana.backup;
        let mut identity = ana.identity;
        let key = SigningKey::generate().unwrap().public_key();
        for _ in 0..MAX_RECOVERIES {
            let next = SigningKey::generate().unwrap();
            identity = identity
                .recover(
                    &backup,
                    &key,
                    &crate::test_seal(),
                    RecoveryRule::backup_key(&next.public_key()),
                    NOW,
                )
                .unwrap();
            backup = next;
        }
        assert_eq!(
            identity
                .recover(&backup, &key, &crate::test_seal(), fresh_rule(), NOW)
                .err(),
            Some(Error::Malformed)
        );
        let text = identity.encoded();
        assert!(text.len() < MAX_ENCODED_CHARS, "{}", text.len());
        assert!(Identity::from_encoded(&text).is_ok());
    }

    #[test]
    fn the_key_that_signs_cant_also_be_the_backup() {
        let key = SigningKey::generate().unwrap();
        assert_eq!(
            Identity::create(
                &key,
                &crate::test_seal(),
                RecoveryRule::backup_key(&key.public_key())
            )
            .err(),
            Some(Error::Malformed)
        );
        let ana = holder();
        let next = SigningKey::generate().unwrap().public_key();
        assert_eq!(
            ana.identity
                .recover(
                    &ana.backup,
                    &next,
                    &crate::test_seal(),
                    RecoveryRule::backup_key(&next),
                    NOW
                )
                .err(),
            Some(Error::Malformed)
        );
    }

    fn counts_now(identity: &Identity, key: &SigningKey) -> bool {
        identity
            .keys()
            .iter()
            .any(|counting| counting.point() == &key.public_key())
    }

    fn owner_key_of(identity: &Identity, key: &SigningKey) -> OwnerKey {
        identity
            .keys()
            .iter()
            .find(|counting| counting.point() == &key.public_key())
            .unwrap()
            .clone()
    }

    /// An addition signed by any key at all, with no builder's check first, as a reader takes it.
    fn addition(
        identity: &Identity,
        signer: &SigningKey,
        by: &OwnerKey,
        key: &SigningKey,
    ) -> Result<Identity, Error> {
        let payload = identity
            .key_add_payload(by, &key.public_key(), NOW)
            .unwrap();
        let signed = jws::sign(signer, KEY_ADD_TYPE, &payload).unwrap();
        let added = jws::signature_over(key, signed_part(&signed)).unwrap();
        identity.with_statement(&format!("{signed}.{added}"))
    }

    /// A key added by one that counts signs at once, everywhere the copy travels, and a removed key
    /// stops counting. An ID that added or removed a key signs nothing as an agent.
    #[test]
    fn an_added_key_counts_at_once_and_a_removed_one_only_reads_back() {
        let ana = holder();
        let laptop = SigningKey::generate().unwrap();
        let added = ana.identity.add_key(&ana.key, &laptop, NOW).unwrap();
        let read = Identity::from_encoded(&added.encoded()).unwrap();
        assert!(counts_now(&read, &ana.key) && counts_now(&read, &laptop));
        assert_eq!(read.sole_key().err(), Some(Error::WrongSigner));
        let envelope = jws::sign(&ana.key, crate::envelope::ENVELOPE_TYPE, b"{}").unwrap();
        assert_eq!(
            read.verify(&envelope, crate::envelope::ENVELOPE_TYPE).err(),
            Some(Error::WrongSigner)
        );
        // Control: the same envelope's signature checks out under the ID before the addition.
        assert!(
            ana.identity
                .verify(&envelope, crate::envelope::ENVELOPE_TYPE)
                .is_ok()
        );

        let first = owner_key_of(&read, &ana.key).name();
        let removed = read.remove_key(&laptop, &first, NOW).unwrap();
        let read = Identity::from_encoded(&removed.encoded()).unwrap();
        assert!(!counts_now(&read, &ana.key) && counts_now(&read, &laptop));
        assert_eq!(read.sole_key().unwrap(), &laptop.public_key());
        assert_eq!(read.recoveries(), 0);
        assert_eq!(read.statements(), 2);
        // Nor can it sign another statement: it names a key that doesn't count.
        let gone = owner_key_of(&added, &ana.key);
        let stranger = SigningKey::generate().unwrap();
        assert_eq!(
            addition(&read, &ana.key, &gone, &stranger).err(),
            Some(Error::WrongSigner)
        );
        // And a key that counts can't sign as another one that does.
        let laptops = owner_key_of(&added, &laptop);
        assert_eq!(
            addition(&added, &ana.key, &laptops, &stranger).err(),
            Some(Error::BadSignature)
        );
    }

    /// The backup overrides every key: after a recovery only the key it names counts, its `seq` counts
    /// the key statements before it, and keys added after it count again.
    #[test]
    fn a_recovery_drops_every_added_key() {
        let ana = holder();
        let laptop = SigningKey::generate().unwrap();
        let added = ana.identity.add_key(&ana.key, &laptop, NOW).unwrap();
        let new_key = SigningKey::generate().unwrap();
        let recovered = added
            .recover(
                &ana.backup,
                &new_key.public_key(),
                &crate::test_seal(),
                fresh_rule(),
                NOW,
            )
            .unwrap();
        let read = Identity::from_encoded(&recovered.encoded()).unwrap();
        assert_eq!(read.keys().len(), 1);
        assert!(counts_now(&read, &new_key) && !counts_now(&read, &laptop));
        assert_eq!((read.recoveries(), read.statements()), (1, 2));
        let again = read.add_key(&new_key, &laptop, NOW).err();
        assert_eq!(again, Some(Error::Malformed), "a key this ID had");
        let phone = SigningKey::generate().unwrap();
        let back = read.add_key(&new_key, &phone, NOW).unwrap();
        assert!(counts_now(&back, &phone));
    }

    #[test]
    fn keys_are_limited_at_once_and_between_recoveries_and_one_always_counts() {
        let ana = holder();
        let mut identity = ana.identity.clone();
        for _ in 1..MAX_KEYS {
            identity = identity
                .add_key(&ana.key, &SigningKey::generate().unwrap(), NOW)
                .unwrap();
        }
        let fifth = SigningKey::generate().unwrap();
        assert_eq!(
            identity.add_key(&ana.key, &fifth, NOW).err(),
            Some(Error::Malformed)
        );
        // Removing makes room, and removals never count against the additions.
        let names: Vec<String> = identity.keys().iter().map(OwnerKey::name).collect();
        for name in names.iter().skip(1) {
            identity = identity.remove_key(&ana.key, name, NOW).unwrap();
        }
        let last = names.first().unwrap();
        assert_eq!(
            identity.remove_key(&ana.key, last, NOW).err(),
            Some(Error::Malformed)
        );
        // A thief holding a stolen sign-in spends every addition left until the next recovery.
        for _ in MAX_KEYS..=MAX_ADDITIONS {
            let key = SigningKey::generate().unwrap();
            identity = identity.add_key(&ana.key, &key, NOW).unwrap();
            let name = identity.keys().last().unwrap().name();
            identity = identity.remove_key(&ana.key, &name, NOW).unwrap();
        }
        assert_eq!(
            identity.add_key(&ana.key, &fifth, NOW).err(),
            Some(Error::Malformed)
        );
        // The bug: additions were counted over the ID's life, so a recovery left them
        // spent and no new phone could ever be added. A recovery starts the count again.
        let new_key = SigningKey::generate().unwrap();
        identity = identity
            .recover(
                &ana.backup,
                &new_key.public_key(),
                &crate::test_seal(),
                fresh_rule(),
                NOW,
            )
            .unwrap();
        let phone = identity.add_key(&new_key, &fifth, NOW).unwrap();
        assert!(Identity::from_encoded(&phone.encoded()).is_ok());
    }

    /// Two branches of key statements took two of the ID's keys, so nothing says which is real
    /// until a recovery settles it, whichever copy a reader held first.
    #[test]
    fn key_branches_stay_forked_until_a_recovery_after_the_split() {
        let ana = holder();
        let laptop = SigningKey::generate().unwrap();
        let both = ana.identity.add_key(&ana.key, &laptop, NOW).unwrap();
        // The removed key's branch: the laptop removes the first key, while it adds a key of its own.
        let first = owner_key_of(&both, &ana.key).name();
        let laptops = both.remove_key(&laptop, &first, NOW).unwrap();
        let thiefs = both
            .add_key(&ana.key, &SigningKey::generate().unwrap(), NOW)
            .unwrap();
        assert_eq!(laptops.newest_of(&thiefs).err(), Some(Error::Forked));
        assert_eq!(thiefs.newest_of(&laptops).err(), Some(Error::Forked));
        assert_eq!(laptops.newest_of(&both).unwrap().statements(), 2);

        let new_key = SigningKey::generate().unwrap();
        let recovered = thiefs
            .recover(
                &ana.backup,
                &new_key.public_key(),
                &crate::test_seal(),
                fresh_rule(),
                NOW,
            )
            .unwrap();
        for (held, shown) in [(&laptops, &recovered), (&recovered, &laptops)] {
            let newest = held.newest_of(shown).unwrap();
            assert_eq!(newest.head_hash(), recovered.head_hash());
            assert!(!counts_now(&newest, &laptop));
        }
        // Two recoveries took the backup, and stay forked as they always have.
        let other = laptops
            .recover(
                &ana.backup,
                &new_key.public_key(),
                &crate::test_seal(),
                fresh_rule(),
                NOW,
            )
            .unwrap();
        assert_eq!(recovered.newest_of(&other).err(), Some(Error::Forked));
    }

    /// Nobody adds a key they don't hold: an addition carries the added key's own signature over the
    /// same signing input. An agent's key is public, so without this a thief with one key that counts
    /// could add it. An agent's key, as its host holds it, signs no input made elsewhere and no key
    /// statement, so nothing that asks a host to sign as an agent gets either signature.
    #[test]
    fn an_addition_needs_the_added_keys_own_signature() {
        let ana = holder();
        let by = owner_key_of(&ana.identity, &ana.key);
        let laptop = SigningKey::generate().unwrap();
        let payload = ana
            .identity
            .key_add_payload(&by, &laptop.public_key(), NOW)
            .unwrap();
        let signed = jws::sign(&ana.key, KEY_ADD_TYPE, &payload).unwrap();
        assert_eq!(
            ana.identity.with_statement(&signed).err(),
            Some(Error::Malformed),
            "without it"
        );
        let by_signer_again = jws::signature_over(&ana.key, signed_part(&signed)).unwrap();
        assert_eq!(
            ana.identity
                .with_statement(&format!("{signed}.{by_signer_again}"))
                .err(),
            Some(Error::BadSignature),
            "the signer's again"
        );
        let proof = jws::signature_over(&laptop, signed_part(&signed)).unwrap();
        assert!(
            ana.identity
                .with_statement(&format!("{signed}.{proof}"))
                .is_ok()
        );

        let agents = SigningKey::generate_for_agent().unwrap();
        let payload = ana
            .identity
            .key_add_payload(&by, &agents.public_key(), NOW)
            .unwrap();
        let signed = jws::sign(&ana.key, KEY_ADD_TYPE, &payload).unwrap();
        assert_eq!(
            jws::signature_over(&agents, signed_part(&signed)).err(),
            Some(Error::WrongSigner)
        );
        // Nor does it sign a statement of its own ID's, though its key is the one that counts there.
        let agent = Identity::create(&agents, &crate::test_seal(), fresh_rule()).unwrap();
        assert_eq!(
            agent.add_key(&agents, &laptop, NOW).err(),
            Some(Error::WrongSigner)
        );
        let later = Identity::create(
            &agents,
            &crate::test_seal(),
            RecoveryRule::later(&agents.public_key()),
        )
        .unwrap();
        assert_eq!(
            later.set_recovery_rule(&agents, &fresh_rule(), NOW).err(),
            Some(Error::WrongSigner)
        );
        // Control: the same key, kept and opened as any other key, signs both.
        let keeping = crate::KeepingKey::generate().unwrap();
        let kept = agents.kept_under(&keeping, "an agent").unwrap();
        let plain = SigningKey::from_kept(&keeping, &kept, "an agent").unwrap();
        assert_eq!(plain.public_key(), agents.public_key());
        assert!(agent.add_key(&plain, &laptop, NOW).is_ok());
        assert!(later.set_recovery_rule(&plain, &fresh_rule(), NOW).is_ok());
    }

    /// An ID made without a recovery code, as a host's is, sets one later, once, with any key that
    /// counts, and only then can recover. A thief holding a key can't move a code that's set.
    #[test]
    fn a_recovery_code_set_later_works_once_and_only_then() {
        let key = SigningKey::generate().unwrap();
        let later = RecoveryRule::later(&key.public_key());
        let ana = Identity::create(&key, &crate::test_seal(), later).unwrap();
        assert!(ana.recovery_is_later() && !ana.is_unconfirmed_owner());
        let backup = SigningKey::generate().unwrap();
        let next = SigningKey::generate().unwrap();
        assert_eq!(
            ana.recover(
                &backup,
                &next.public_key(),
                &crate::test_seal(),
                fresh_rule(),
                NOW
            )
            .err(),
            Some(Error::WrongSigner),
            "no backup recovers an ID with none yet"
        );
        let rule = RecoveryRule::backup_key(&backup.public_key());
        let set = ana.set_recovery_rule(&key, &rule, NOW).unwrap();
        let read = Identity::from_encoded(&set.encoded()).unwrap();
        assert!(!read.recovery_is_later());
        assert_eq!(read.rule(), &rule);
        assert_eq!(
            read.set_recovery_rule(&key, &fresh_rule(), NOW).err(),
            Some(Error::Malformed),
            "once"
        );
        let recovered = read
            .recover(
                &backup,
                &next.public_key(),
                &crate::test_seal(),
                fresh_rule(),
                NOW,
            )
            .unwrap();
        assert!(counts_now(&recovered, &next) && !counts_now(&recovered, &key));
        // Nor does a rule commit to a key the ID has, so a device that held a key never holds the backup.
        let own = RecoveryRule::backup_key(&key.public_key());
        assert_eq!(
            ana.set_recovery_rule(&key, &own, NOW).err(),
            Some(Error::Malformed)
        );
        // An ID with a backup from the start has nothing to set.
        let ben = holder();
        assert_eq!(
            ben.identity
                .set_recovery_rule(&ben.key, &fresh_rule(), NOW)
                .err(),
            Some(Error::Malformed)
        );
    }

    /// What a host holding one copy does with another. Taking an older copy would bring a removed key
    /// back, and taking a copy that parted ways with keys alone would let either key undo the other,
    /// so only a longer copy or one with the only recovery since replaces what's held.
    #[test]
    fn only_a_later_copy_or_a_recovery_since_replaces_the_one_held() {
        let ana = holder();
        let laptop = SigningKey::generate().unwrap();
        let added = ana.identity.add_key(&ana.key, &laptop, NOW).unwrap();
        let removed = added
            .remove_key(&laptop, &owner_key_of(&added, &ana.key).name(), NOW)
            .unwrap();
        assert_eq!(removed.replaces(&added), Ok(true));
        assert_eq!(removed.replaces(&removed), Ok(false));
        assert_eq!(added.replaces(&removed), Err(Error::Stale));
        let tablet = SigningKey::generate().unwrap();
        let branch = added.add_key(&ana.key, &tablet, NOW).unwrap();
        assert_eq!(branch.replaces(&removed), Err(Error::Forked));
        let recovered = branch
            .recover(
                &ana.backup,
                &SigningKey::generate().unwrap().public_key(),
                &crate::test_seal(),
                fresh_rule(),
                NOW,
            )
            .unwrap();
        assert_eq!(recovered.replaces(&removed), Ok(true));
        assert_eq!(removed.replaces(&recovered), Err(Error::Forked));
    }

    #[test]
    fn a_point_off_the_curve_isnt_a_seal_key() {
        let mut bytes = SealPublicKey::fresh().unwrap().as_bytes().to_vec();
        if let Some(last) = bytes.last_mut() {
            *last ^= 1;
        }
        assert_eq!(SealPublicKey::from_bytes(&bytes), Err(Error::Malformed));
        assert_eq!(SealPublicKey::from_bytes(&[4; 64]), Err(Error::Malformed));
        // x as x + p, the same point written past the field's prime, and the hybrid form of a point
        // that is on the curve, each 65 bytes.
        let x_0 = "66485c780e2f83d72433bd5d84a06bb6541c2af31dae871728bf856a174f93f4";
        let past_the_prime = hex_bytes(&format!(
            "04ffffffff00000001000000000000000000000000ffffffffffffffffffffffff{x_0}"
        ));
        let hybrid = hex_bytes(&format!("06{}{x_0}", "00".repeat(32)));
        for refused in [past_the_prime, hybrid] {
            assert_eq!(SealPublicKey::from_bytes(&refused), Err(Error::Malformed));
        }
        // Control: the point with x = 0, written the one way, is on the curve.
        let on_it = hex_bytes(&format!("04{}{x_0}", "00".repeat(32)));
        assert!(SealPublicKey::from_bytes(&on_it).is_ok());
    }

    fn hex_bytes(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    /// Bug caught: seal keys checked some other way than the old one, so the IDs hosts and accounts
    /// already hold, whose seal keys came from HPKE's key derivation, stop reading, and so does
    /// everything they sign. This ID and envelope were made by that code, with a seal key in the event
    /// and another in a recovery.
    #[test]
    fn an_id_whose_seal_keys_came_from_hpke_still_reads_and_verifies() {
        const IDENTITY: &str = include_str!("../testdata/hpke-seal-key-identity.txt");
        const ENVELOPE: &str = include_str!("../testdata/hpke-seal-key-envelope.txt");
        const ID: &str = "splint19a578f79ea8dfe664a2849ef76f47d44b62fb17543ad2b2e7a6004589ea93d58";
        let identity = Identity::from_encoded(IDENTITY.trim()).unwrap();
        assert_eq!(identity.id().as_str(), ID);
        assert_eq!(identity.recoveries(), 1);
        let envelope = crate::VerifiedEnvelope::verify(ENVELOPE.trim(), &identity, NOW).unwrap();
        assert_eq!(envelope.sender().as_str(), ID);
        assert_eq!(envelope.body(), "made by the old code");
    }
}
