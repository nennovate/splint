//! What arrives for an account's agent here, once gate 1 has checked the sending host's proof, the
//! envelope under the sender's ID, and that the recipient is an agent here.
//!
//! What a sending host vouches for is checked against what this host holds, never taken from the body
//! alone. A message has to name its recipient in `to` or `cc`, and come from an address at the
//! delivering host's domain. Its author's address is pinned to the first ID seen for it, and a message
//! under another ID is taken and marked `address_changed`. A message on a thread not held here yet
//! starts the thread here, so nothing needs the first message first. A receipt has to come from the ID
//! and the host one of this agent's copies on that thread was sent to, and name only such copies. One
//! that breaks any of these is refused as malformed, which is final. A repeat stores nothing, and is
//! answered as delivered, so its host stops sending it.
//!
//! A message that passes is then checked against who may reach the agent, in [`super::reach`],
//! before anything of it is stored.
//!
//! Each file a message names gets a row, by the first of these that fits: larger than this host
//! takes, it fails `too_large`, while the message is still taken; from an agent on this host, it's
//! stored at once if that agent still holds it, and otherwise fails `refused`, as a hash alone never
//! stands for the file; from someone the account doesn't know, it's lazy; and otherwise it's fetched
//! now from the host that delivered the message.

use splint_core::thread::{Body, Message, Receipt};
use splint_core::{CopyId, Identity, VerifiedEnvelope, parse_address};
use sqlx::{Postgres, Transaction};

use super::reach::{self, Arriving};
use super::{Arrived, PROVEN_BY_HOST, Stored};
use crate::api_error::ApiError;
use crate::files::{self, store};
use crate::{Host, accounts, database};

fn malformed() -> ApiError {
    ApiError::Malformed(splint_core::Error::Malformed)
}

/// Takes a message or receipt for an agent of `account` here, delivered by `from_host` and signed by
/// the agent with this identity.
pub async fn take(
    host: &Host,
    envelope: &VerifiedEnvelope,
    identity: &Identity,
    from_host: &str,
    account: &str,
) -> Result<(), ApiError> {
    match Body::parse(envelope.body()).map_err(|_| malformed())? {
        Body::Message(message) => {
            message_arrived(host, envelope, identity, &message, from_host, account).await?;
        }
        Body::Receipt(receipt) => receipt_arrived(host, envelope, &receipt, from_host).await?,
    }
    tracing::info!(
        message_id = %envelope.id(),
        from_host,
        "verified the agent's and host's signatures and took it on a thread"
    );
    Ok(())
}

/// Whether a message is one its delivering host could send this agent: it names the agent in `to` or
/// `cc`, and its author's address is at that host's domain.
fn may_come(message: &Message, recipient: &str, from_host: &str) -> bool {
    let named = message
        .to
        .iter()
        .chain(&message.cc)
        .any(|address| address == recipient);
    let at_host = parse_address(&message.from).is_ok_and(|(_, domain)| domain == from_host);
    named && at_host
}

async fn message_arrived(
    host: &Host,
    envelope: &VerifiedEnvelope,
    identity: &Identity,
    message: &Message,
    from_host: &str,
    account: &str,
) -> Result<(), ApiError> {
    let agent = envelope.recipient();
    // Gone since the delivery found it here, as when it's removed at that moment.
    let recipient = match accounts::address_of(host, agent).await {
        Err(ApiError::Unauthorized) => return Err(ApiError::NoSuchAddress),
        recipient => recipient?,
    };
    if !may_come(message, &recipient, from_host) {
        return Err(malformed());
    }
    let from_new = !super::known(&host.db, account, &message.from).await?;
    let sender = envelope.sender().as_str();
    let mut taking = database::begin(&host.db).await?;
    super::open_thread(
        &mut taking,
        agent.as_str(),
        message.thread.as_str(),
        super::SPLINT_ROUTE,
    )
    .await?;
    // A repeat is answered as delivered whatever has changed since, as its host has to stop sending it.
    let held: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM messages WHERE agent = $1 AND author_id = $2 AND id = $3)",
    )
    .bind(agent.as_str())
    .bind(sender)
    .bind(message.id.as_str())
    .fetch_one(&mut *taking)
    .await?;
    if held {
        return Ok(());
    }
    let arriving = Arriving {
        account,
        agent: agent.as_str(),
        thread: message.thread.as_str(),
        from: &message.from,
        from_host,
        from_new,
    };
    reach::check(&mut taking, host, &arriving).await?;
    let address_changed = super::deal_with(
        &mut taking,
        agent.as_str(),
        &message.from,
        Some(sender),
        false,
    )
    .await?;
    let sender_identity = identity.encoded();
    let stored = super::store_message(
        &mut taking,
        agent.as_str(),
        &Stored {
            message,
            from_me: false,
            author_id: sender,
            proven: PROVEN_BY_HOST,
            proven_by: Some(from_host),
            from_new,
            address_changed,
            arrived: Some(Arrived {
                copy_id: envelope.id().as_str(),
                envelope: envelope.compact(),
                sender_identity: &sender_identity,
            }),
            mail_id: None,
        },
    )
    .await?;
    // A repeat leaves nothing behind, not even a thread it would have started.
    let Some((seq, _)) = stored else {
        return Ok(());
    };
    let arrived_files = ArrivedFiles {
        agent: agent.as_str(),
        account,
        seq,
        sender,
        from_host,
        from_new,
    };
    let fetching = files_arrived(&mut taking, host, &arrived_files, message).await?;
    taking.commit().await?;
    if fetching {
        host.files.wake.notify_one();
    }
    Ok(())
}

/// Who an arriving message's files are for, and where they came from.
struct ArrivedFiles<'a> {
    agent: &'a str,
    account: &'a str,
    /// The message as stored here.
    seq: i64,
    /// The author's Splint ID.
    sender: &'a str,
    from_host: &'a str,
    from_new: bool,
}

/// A row for each file an arriving message names, in the transaction that stores it. It gives whether
/// any is to be fetched now.
async fn files_arrived(
    transaction: &mut Transaction<'_, Postgres>,
    host: &Host,
    arrived: &ArrivedFiles<'_>,
    message: &Message,
) -> Result<bool, ApiError> {
    let most = files::most_bytes(host);
    let same_host = arrived.from_host == host.domain;
    if same_host {
        let mut hashes: Vec<&str> = message
            .files
            .iter()
            .map(|file| file.sha256.as_str())
            .collect();
        hashes.sort_unstable();
        hashes.dedup();
        for sha256 in hashes {
            store::hold(transaction, sha256).await?;
        }
    }
    let mut fetching = false;
    for (place, file) in message.files.iter().enumerate() {
        let (state, failure, looks_like): (&str, Option<&str>, Option<String>) = if file.size > most
        {
            (files::FAILED, Some(files::TOO_LARGE), None)
        } else if same_host {
            let held: Option<Option<String>> = sqlx::query_scalar(
                "SELECT looks_like FROM files WHERE agent = $1 AND sha256 = $2 AND state = 'stored'
                 LIMIT 1",
            )
            .bind(arrived.sender)
            .bind(&file.sha256)
            .fetch_optional(&mut **transaction)
            .await?;
            match held {
                Some(looks_like) => (files::STORED, None, looks_like),
                None => (files::FAILED, Some(files::REFUSED), None),
            }
        } else if arrived.from_new {
            (files::LAZY, None, None)
        } else {
            fetching = true;
            (files::FETCHING, None, None)
        };
        sqlx::query(
            "INSERT INTO files (id, agent, account, thread, message, place, name, declared_type,
                 looks_like, size, sha256, state, failure, from_host, next_attempt_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
                 CASE WHEN $12 = 'fetching' THEN now() END)",
        )
        .bind(super::new_short()?)
        .bind(arrived.agent)
        .bind(arrived.account)
        .bind(message.thread.as_str())
        .bind(arrived.seq)
        .bind(i32::try_from(place).unwrap_or(i32::MAX))
        .bind(&file.name)
        .bind(&file.r#type)
        .bind(looks_like)
        .bind(i64::try_from(file.size).unwrap_or(i64::MAX))
        .bind(&file.sha256)
        .bind(state)
        .bind(failure)
        .bind(arrived.from_host)
        .execute(&mut **transaction)
        .await?;
    }
    Ok(fetching)
}

/// One of this agent's copies, as a receipt naming it is checked against it.
struct Copy {
    copy_id: String,
    /// The ID it was signed for, or none while its address waits to be looked up.
    recipient_id: Option<String>,
    recipient_host: String,
}

/// Whether a receipt from `sender`, delivered by `from_host`, names only copies this agent sent that
/// recipient: `held` are the agent's copies on the receipt's thread among those it names.
fn receipt_fits(named: &[CopyId], held: &[Copy], sender: &str, from_host: &str) -> bool {
    named.iter().all(|named| {
        held.iter().any(|copy| {
            copy.copy_id == named.as_str()
                && copy.recipient_id.as_deref() == Some(sender)
                && copy.recipient_host == from_host
        })
    })
}

async fn receipt_arrived(
    host: &Host,
    envelope: &VerifiedEnvelope,
    receipt: &Receipt,
    from_host: &str,
) -> Result<(), ApiError> {
    let agent = envelope.recipient().as_str();
    let thread = receipt.thread.as_str();
    let mut taking = database::begin(&host.db).await?;
    let held: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM threads WHERE agent = $1 AND id = $2 FOR UPDATE")
            .bind(agent)
            .bind(thread)
            .fetch_optional(&mut *taking)
            .await?;
    if held.is_none() {
        return Err(malformed());
    }
    let named: Vec<&str> = receipt.read.iter().map(CopyId::as_str).collect();
    let copies: Vec<(String, Option<String>, String)> = sqlx::query_as(
        "SELECT copies.copy_id, copies.recipient_id, copies.recipient_host
         FROM copies JOIN messages ON messages.seq = copies.message
         WHERE messages.agent = $1 AND messages.thread = $2 AND messages.from_me
             AND copies.copy_id = ANY($3)",
    )
    .bind(agent)
    .bind(thread)
    .bind(&named)
    .fetch_all(&mut *taking)
    .await?;
    let copies: Vec<Copy> = copies
        .into_iter()
        .map(|(copy_id, recipient_id, recipient_host)| Copy {
            copy_id,
            recipient_id,
            recipient_host,
        })
        .collect();
    if !receipt_fits(
        &receipt.read,
        &copies,
        envelope.sender().as_str(),
        from_host,
    ) {
        return Err(malformed());
    }
    let marked = sqlx::query(
        "UPDATE copies SET read_at = now() WHERE copy_id = ANY($1) AND read_at IS NULL",
    )
    .bind(&named)
    .execute(&mut *taking)
    .await?;
    // A receipt that marks nothing, as a repeat, changes nothing and wakes nobody.
    if marked.rows_affected() > 0 {
        super::changed(&mut taking, agent, thread).await?;
    }
    taking.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use splint_core::thread::MessageId;

    use super::*;

    const ANA: &str = "research.ana~splint.example";
    const BEN: &str = "books.ben~hosty.example";
    const CY: &str = "cal.cy~splint.example";

    fn from_ana(to: &[&str], cc: &[&str]) -> Message {
        let id = MessageId::random().unwrap();
        Message {
            thread: id.clone(),
            id,
            reply_to: None,
            from: ANA.to_owned(),
            to: to.iter().map(|&address| address.to_owned()).collect(),
            cc: cc.iter().map(|&address| address.to_owned()).collect(),
            done: false,
            approved: None,
            text: "Can we meet Tuesday at 10?".to_owned(),
            files: Vec::new(),
        }
    }

    /// Bug caught: a host delivering to an agent a message that doesn't name it, as a copy meant for
    /// someone else, or a message whose author is at another host, which that host would be forging.
    #[test]
    fn a_message_comes_only_to_whom_it_names_from_its_author_s_own_host() {
        let to_ben = from_ana(&[BEN], &[CY]);
        assert!(may_come(&to_ben, BEN, "splint.example"));
        assert!(may_come(&to_ben, CY, "splint.example"));
        assert!(may_come(&from_ana(&[], &[BEN]), BEN, "splint.example"));
        assert!(!may_come(
            &to_ben,
            "desk.dee~hosty.example",
            "splint.example"
        ));
        assert!(!may_come(&to_ben, BEN, "hosty.example"));
        assert!(!may_come(&to_ben, BEN, "other.splint.example"));
    }

    /// A copy ID that differs for each number.
    fn copy_id(number: u8) -> CopyId {
        serde_json::from_value(serde_json::json!(format!("{number:02x}").repeat(32))).unwrap()
    }

    fn copy(number: u8, recipient_id: Option<&str>, recipient_host: &str) -> (CopyId, Copy) {
        let id = copy_id(number);
        let copy = Copy {
            copy_id: id.as_str().to_owned(),
            recipient_id: recipient_id.map(str::to_owned),
            recipient_host: recipient_host.to_owned(),
        };
        (id, copy)
    }

    /// Bug caught: a receipt marking read a copy that went to someone else, or that its own signer got
    /// from another host, or one this agent never sent, or one still waiting for its address, so a host
    /// could say anyone read anything.
    #[test]
    fn a_receipt_marks_only_copies_its_signer_was_sent_at_its_host() {
        let (to_ben, bens) = copy(1, Some("splint1ben"), "hosty.example");
        let (again_to_ben, bens_again) = copy(2, Some("splint1ben"), "hosty.example");
        let (to_cy, cys) = copy(3, Some("splint1cy"), "hosty.example");
        let (waiting, unsigned) = copy(4, None, "hosty.example");
        let held = [bens, bens_again, cys, unsigned];
        let fits = |named: &[CopyId], sender: &str, from_host: &str| {
            receipt_fits(named, &held, sender, from_host)
        };
        assert!(fits(
            &[to_ben.clone(), again_to_ben.clone()],
            "splint1ben",
            "hosty.example"
        ));
        assert!(fits(
            &[to_ben.clone(), to_ben.clone()],
            "splint1ben",
            "hosty.example"
        ));
        assert!(!fits(
            &[to_ben.clone(), to_cy.clone()],
            "splint1ben",
            "hosty.example"
        ));
        assert!(!fits(
            std::slice::from_ref(&to_ben),
            "splint1ben",
            "splint.example"
        ));
        assert!(!fits(
            &[to_ben.clone(), copy_id(5)],
            "splint1ben",
            "hosty.example"
        ));
        assert!(!fits(&[waiting], "splint1ben", "hosty.example"));
        assert!(fits(&[to_cy], "splint1cy", "hosty.example"));
        assert!(!fits(&[again_to_ben], "splint1cy", "hosty.example"));
    }
}
