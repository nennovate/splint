//! Runs the shared vectors in `spec/vectors/` against this crate.
//!
//! The vectors are written by a separate tool from the spec's formats, so a passing run shows this
//! code and the spec agree. A `pending` vector is for code that doesn't exist yet, and names the issue
//! that builds it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::host_id::PublishedHost;
use crate::recovery_code::RecoveryCode;
use crate::{
    DeliveryFailure, DeliveryProof, Error, Identity, MessageId, PublicKey, RecoveryRule,
    VerifiedEnvelope, claimed_sender, jws, parse_address,
};

/// Every check this crate can run. A pending vector naming one of these has code waiting for it, so
/// the run fails until the vector is marked checked.
const CHECKS: [&str; 14] = [
    "address.parse",
    "delivery_failure.parse",
    "delivery_proof.verify",
    "envelope.verify",
    "host_id.follows",
    "host_id.verify",
    "identity.check_backup",
    "identity.keys",
    "identity.newest",
    "identity.newest_keys",
    "identity.parse",
    "identity.read",
    "protocol.choose",
    "recovery_code.backup",
];

#[derive(Deserialize)]
struct VectorFile {
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    name: String,
    status: String,
    case: String,
    check: String,
    input: Value,
    expect: Value,
    issue: Option<u32>,
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors")
}

fn all_vectors() -> Vec<(String, Vector)> {
    let mut all = Vec::new();
    for entry in fs::read_dir(vectors_dir()).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        let is_vector_file = path.extension().is_some_and(|ext| ext == "json")
            && !name.starts_with("keys")
            && !name.starts_with("manifest");
        if is_vector_file {
            let file: VectorFile = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            all.extend(
                file.vectors
                    .into_iter()
                    .map(|vector| (name.clone(), vector)),
            );
        }
    }
    assert!(!all.is_empty(), "no vectors found");
    all
}

fn text<'a>(input: &'a Value, field: &str) -> &'a str {
    input[field].as_str().unwrap()
}

fn number(input: &Value, field: &str) -> u64 {
    input[field].as_u64().unwrap()
}

fn refused(error: &Error) -> Value {
    let reason = match error {
        Error::Malformed | Error::OldAddressForm => "malformed",
        Error::BadSignature => "bad_signature",
        Error::WrongSigner => "wrong_signer",
        Error::Expired => "expired",
        Error::FromTheFuture => "from_the_future",
        Error::Stale => "stale",
        Error::ProofMismatch => "proof_mismatch",
        Error::Forked => "forked",
        Error::CantOpen => "cant_open",
        Error::Crypto | Error::KeyStorage => "local_failure",
    };
    json!({"ok": false, "reason": reason})
}

fn outcome(result: Result<Value, Error>) -> Value {
    result.unwrap_or_else(|error| refused(&error))
}

fn check_identity(input: &Value) -> Result<Value, Error> {
    let identity = Identity::parse(&jws::decode(text(input, "raw"))?)?;
    Ok(json!({"ok": true, "id": identity.id()}))
}

fn check_identity_read(input: &Value) -> Result<Value, Error> {
    let identity = Identity::from_encoded(text(input, "identity"))?;
    Ok(json!({
        "ok": true,
        "id": identity.id(),
        "key": identity.sole_key()?.encoded(),
        "recoveries": identity.recoveries(),
    }))
}

fn check_identity_newest(input: &Value) -> Result<Value, Error> {
    let pinned = Identity::from_encoded(text(input, "pinned"))?;
    let claimed = Identity::from_encoded(text(input, "claimed"))?;
    let newest = pinned.newest_of(&claimed)?;
    Ok(json!({"ok": true, "key": newest.sole_key()?.encoded()}))
}

/// The keys an ID counts now, in order, as points.
fn points(identity: &Identity) -> Vec<String> {
    identity
        .keys()
        .iter()
        .map(|key| key.point().encoded())
        .collect()
}

fn check_identity_keys(input: &Value) -> Result<Value, Error> {
    let identity = Identity::from_encoded(text(input, "identity"))?;
    Ok(json!({
        "ok": true,
        "id": identity.id(),
        "keys": points(&identity),
        "recoveries": identity.recoveries(),
        "statements": identity.statements(),
    }))
}

fn check_identity_newest_keys(input: &Value) -> Result<Value, Error> {
    let pinned = Identity::from_encoded(text(input, "pinned"))?;
    let claimed = Identity::from_encoded(text(input, "claimed"))?;
    Ok(json!({"ok": true, "keys": points(&pinned.newest_of(&claimed)?)}))
}

fn check_backup(input: &Value) -> Result<Value, Error> {
    Identity::from_encoded(text(input, "identity"))?
        .check_backup(&PublicKey::from_encoded(text(input, "backup_key"))?)?;
    Ok(json!({"ok": true}))
}

fn check_recovery_code(input: &Value) -> Result<Value, Error> {
    let code = RecoveryCode::parse(text(input, "code"))?;
    if let Some(bytes) = input.get("bytes").and_then(Value::as_str) {
        let shown = text(input, "code");
        // The code as a page shows it, for the vectors that give it as shown.
        if !shown.contains(' ') {
            assert_eq!(code.spelled(), shown, "{bytes}");
        }
    }
    let backup = code.backup_key()?.public_key();
    let RecoveryRule::BackupKey { commitment } = RecoveryRule::backup_key(&backup);
    Ok(json!({"ok": true, "backup": backup.encoded(), "commitment": commitment}))
}

fn check_envelope(input: &Value) -> Result<Value, Error> {
    let compact = text(input, "compact");
    let sender = Identity::from_encoded(text(input, "sender_identity"))?;
    let envelope = VerifiedEnvelope::verify(compact, &sender, number(input, "now"))?;
    assert_eq!(&claimed_sender(compact)?, envelope.sender());
    Ok(json!({
        "ok": true,
        "id": envelope.id(),
        "sender": envelope.sender(),
        "recipient": envelope.recipient(),
        "body": envelope.body(),
        "created_at": envelope.created_at(),
        "expires_at": envelope.expires_at(),
    }))
}

fn check_delivery_proof(input: &Value) -> Result<Value, Error> {
    let message: MessageId = serde_json::from_value(input["message"].clone()).unwrap();
    DeliveryProof::verify(
        text(input, "compact"),
        &PublicKey::from_encoded(text(input, "host_key"))?,
        &message,
        text(input, "from_host"),
        text(input, "to_host"),
        number(input, "now"),
    )?;
    Ok(json!({"ok": true}))
}

fn published_host(input: &Value) -> Result<PublishedHost, Error> {
    PublishedHost::verify(
        text(input, "domain"),
        &PublicKey::from_encoded(text(input, "key"))?,
        text(input, "identity"),
        text(input, "proof"),
    )
}

fn check_host_id(input: &Value) -> Result<Value, Error> {
    let host = published_host(input)?;
    Ok(json!({"ok": true, "id": host.identity().id()}))
}

fn check_host_id_follows(input: &Value) -> Result<Value, Error> {
    let host = published_host(input)?;
    let follows = match input.get("held_identity").and_then(Value::as_str) {
        Some(held) => host.follows(&Identity::from_encoded(held)?),
        None => host.follows_bare(&PublicKey::from_encoded(text(input, "held_key"))?),
    };
    Ok(json!({"ok": true, "follows": follows}))
}

fn check_address(input: &Value) -> Result<Value, Error> {
    let (name, domain) = parse_address(text(input, "address"))?;
    Ok(json!({"ok": true, "name": name, "domain": domain}))
}

fn check_delivery_failure(input: &Value) -> Result<Value, Error> {
    serde_json::from_value::<DeliveryFailure>(input["word"].clone())
        .map(|_| json!({"ok": true}))
        .map_err(|_| Error::Malformed)
}

fn check_protocol_choose(input: &Value) -> Result<Value, Error> {
    let range = |side: &str| {
        crate::release::ProtocolRange::parse(text(input, side).as_bytes()).ok_or(Error::Malformed)
    };
    Ok(match range("ours")?.highest_shared(range("theirs")?) {
        Ok(uses) => json!({"ok": true, "uses": uses}),
        Err(crate::release::Behind::Ours) => json!({"ok": true, "behind": "ours"}),
        Err(crate::release::Behind::Theirs) => json!({"ok": true, "behind": "theirs"}),
    })
}

fn run(vector: &Vector) -> Value {
    let input = &vector.input;
    outcome(match vector.check.as_str() {
        "identity.parse" => check_identity(input),
        "identity.check_backup" => check_backup(input),
        "identity.read" => check_identity_read(input),
        "identity.newest" => check_identity_newest(input),
        "identity.keys" => check_identity_keys(input),
        "identity.newest_keys" => check_identity_newest_keys(input),
        "envelope.verify" => check_envelope(input),
        "delivery_proof.verify" => check_delivery_proof(input),
        "host_id.verify" => check_host_id(input),
        "host_id.follows" => check_host_id_follows(input),
        "address.parse" => check_address(input),
        "delivery_failure.parse" => check_delivery_failure(input),
        "protocol.choose" => check_protocol_choose(input),
        "recovery_code.backup" => check_recovery_code(input),
        other => panic!("{}: no code for check {other}", vector.name),
    })
}

#[test]
fn checked_vectors_give_the_results_the_spec_states() {
    let mut failures = Vec::new();
    for (file, vector) in all_vectors() {
        if vector.status == "checked" {
            let actual = run(&vector);
            if actual != vector.expect {
                failures.push(format!(
                    "{file}/{}: expected {}, got {actual}",
                    vector.name, vector.expect
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_check_has_valid_and_hostile_cases() {
    let mut cases: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (_, vector) in all_vectors() {
        cases
            .entry(vector.check.clone())
            .or_default()
            .insert(vector.case.clone());
    }
    for check in CHECKS {
        let found = cases
            .get(check)
            .unwrap_or_else(|| panic!("no vectors for {check}"));
        assert!(
            found.contains("valid") && found.contains("hostile"),
            "{check}: {found:?}"
        );
    }
}

#[test]
fn pending_vectors_name_their_issue_and_have_no_code_waiting() {
    for (file, vector) in all_vectors() {
        match vector.status.as_str() {
            "checked" => assert!(
                CHECKS.contains(&vector.check.as_str()),
                "{file}/{}",
                vector.name
            ),
            "pending" => {
                assert!(vector.issue.is_some(), "{file}/{}: no issue", vector.name);
                assert!(
                    !CHECKS.contains(&vector.check.as_str()),
                    "{file}/{}: this check exists now, so mark the vector checked",
                    vector.name
                );
            }
            other => panic!("{file}/{}: unknown status {other}", vector.name),
        }
    }
}

/// The runner has to be able to fail. A vector whose signature is changed must give another result.
#[test]
fn a_changed_vector_gives_a_different_result() {
    let (_, mut plain) = all_vectors()
        .into_iter()
        .find(|(file, vector)| file == "envelope.json" && vector.name == "plain")
        .unwrap();
    assert_eq!(run(&plain), plain.expect);
    let compact = text(&plain.input, "compact").to_owned();
    let (signing_input, _) = compact.rsplit_once('.').unwrap();
    plain.input["compact"] = json!(format!("{signing_input}.{}", jws::encode(&[1_u8; 64])));
    assert_eq!(run(&plain), json!({"ok": false, "reason": "bad_signature"}));
}
