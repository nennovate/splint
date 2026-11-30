//! Mail that comes back. Whatever receives the mail domain's mail posts each message here, raw, and
//! anyone can write one, so nothing in it is taken on its word but what the operator's own receiving
//! server wrote at the top of it.
//!
//! 1. The reply token is found in To, Cc, Delivered-To or X-Original-To. Mail with none, or one that
//!    matches no thread, is dropped.
//! 2. The sender is judged from the topmost Authentication-Results header written under the operator's
//!    server name: a DMARC pass for the From domain, or DKIM passing for it or a parent of it, reads
//!    `mailbox`, and anything else `mail_unchecked`.
//! 3. Auto-replies, bounces and reports are `automatic`, and mail from an address none of the agent's
//!    messages on the thread went to is `different_sender`. Both are kept and count as nothing, apart
//!    from a bounce, which fails the agent's copy `bounced`, and a complaint, which stops the address
//!    and pauses the account's mail.
//! 4. Words are cut where the person's own end, and every attachment and the whole email are kept as
//!    files on the message.
//! 5. A reply of only "stop" from the thread's own address puts it on the stop list. Nothing is ever
//!    sent back in answer to mail.
//!
//! A blocked From, or mail past the thread's cap, isn't stored, and is answered as taken, so nothing
//! goes back to whoever sent it.

use aws_lc_rs::digest;
use mail_parser::{MessageParser, MimeHeaders};
use splint_core::SplintId;
use splint_core::thread::{
    MAX_BODY_BYTES, MAX_FILES, MAX_RECIPIENTS, MessageId, name_and_type_fit,
};

use super::{Mail, domain_of, email_address, strip};
use crate::api_error::ApiError;
use crate::threads::outside::{self, FromOutside, Given};
use crate::threads::{
    PROVEN_AUTOMATIC, PROVEN_DIFFERENT_SENDER, PROVEN_MAIL_UNCHECKED, PROVEN_MAILBOX,
};
use crate::{Host, accounts};

const TOKEN_PREFIX: &str = "r-";
/// What the whole email is kept as, on the message it became.
const ORIGINAL_NAME: &str = "original.eml";
const ORIGINAL_TYPE: &str = "message/rfc822";
const STOP: &str = "stop";

/// What kind of mail it is, by its headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Person,
    /// An auto-reply, or any other mail a machine sent.
    Automatic,
    /// A delivery report: the email didn't reach someone.
    Bounce,
    /// A feedback report: someone marked the email as unwanted.
    Complaint,
}

/// Takes one raw email posted to the host. It's dropped, with nothing stored, when it matches no
/// thread, has no From, or is one a block or a cap stops. An error is only the database's.
pub async fn take(host: &Host, mail: &Mail, raw: &[u8]) -> Result<(), ApiError> {
    let Some(parsed) = MessageParser::default().parse(raw) else {
        return Ok(());
    };
    let headers: Vec<(String, String)> = parsed
        .headers_raw()
        .map(|(name, value)| (name.to_ascii_lowercase(), unfolded(value)))
        .collect();
    let tokens = reply_tokens(&parsed, &headers, &mail.domain);
    let Some((agent, thread, account)) = thread_of(host, &tokens).await? else {
        return Ok(());
    };
    let Some(from) = parsed
        .from()
        .and_then(|from| from.first())
        .and_then(|from| from.address())
        .and_then(email_address)
    else {
        return Ok(());
    };
    let kind = kind_of(&parsed, &headers);
    let emailed = outside::emailed(host, &agent, &thread).await?;
    let proven = match kind {
        Kind::Person if emailed.contains(&from) => {
            let results = headers
                .iter()
                .filter(|(name, _)| name == "authentication-results")
                .map(|(_, value)| value.as_str());
            verdict(results, &mail.authserv_id, domain_of(&from))
        }
        Kind::Person => PROVEN_DIFFERENT_SENDER,
        Kind::Automatic | Kind::Bounce | Kind::Complaint => PROVEN_AUTOMATIC,
    };
    let agent_id: SplintId = serde_json::from_value(serde_json::Value::String(agent.clone()))
        .map_err(|_| ApiError::Unavailable)?;
    let me = accounts::address_of(host, &agent_id).await?;
    let reply_address = tokens
        .iter()
        .map(|token| format!("{TOKEN_PREFIX}{token}@{}", mail.domain))
        .collect::<Vec<_>>();
    let (to, cc) = addressed(&parsed, &reply_address, &me, &from);
    let text = words(&parsed);
    let stops = proven != PROVEN_AUTOMATIC
        && proven != PROVEN_DIFFERENT_SENDER
        && (text.trim().eq_ignore_ascii_case(STOP)
            || (text.trim().is_empty()
                && parsed
                    .subject()
                    .is_some_and(|subject| subject.trim().eq_ignore_ascii_case(STOP))));
    let thread_id = MessageId::parse(&thread).map_err(|_| ApiError::Unavailable)?;
    let mail_id = parsed.message_id().map(|id| format!("<{id}>"));
    let stored = outside::arrived(
        host,
        FromOutside {
            account: &account,
            agent: &agent,
            thread: &thread_id,
            id: own_id(mail_id.as_deref(), raw)?,
            reply_to: answered(&parsed, &mail.domain),
            from: &from,
            to,
            cc,
            text,
            proven,
            mail_id: mail_id.as_deref(),
            files: files_of(&parsed, raw),
        },
    )
    .await?;
    if !stored {
        return Ok(());
    }
    match kind {
        Kind::Bounce => {
            let named = named_in_report(raw, &["final-recipient", "original-recipient"]);
            let bounced = only_these(&emailed, &named);
            outside::bounced(host, &agent, &thread, &bounced).await?;
        }
        Kind::Complaint => {
            let named = named_in_report(raw, &["original-rcpt-to", "removal-recipient"]);
            for email in only_these(&emailed, &named) {
                stop(host, &email, "complaint").await?;
            }
            sqlx::query(
                "UPDATE accounts SET email_paused_at = coalesce(email_paused_at, now()) WHERE id = $1",
            )
            .bind(&account)
            .execute(&host.db)
            .await?;
            tracing::warn!(
                "an email from this host drew a complaint, so its account's email is paused until \
                 the operator resumes it with splint-host account resume-email"
            );
        }
        Kind::Person if stops => stop(host, &from, "asked").await?,
        Kind::Person | Kind::Automatic => {}
    }
    Ok(())
}

/// Puts an address on the stop list, so no agent on this host mails it again.
pub async fn stop(host: &Host, email: &str, reason: &str) -> Result<(), ApiError> {
    sqlx::query("INSERT INTO mail_stops (email, reason) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(email)
        .bind(reason)
        .execute(&host.db)
        .await?;
    Ok(())
}

/// A header's value as one line, as it was folded over several.
fn unfolded(value: &str) -> String {
    value
        .split(['\r', '\n'])
        .map(str::trim)
        .filter(|piece| !piece.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Every reply token at the mail domain in To, Cc, Delivered-To and X-Original-To.
fn reply_tokens(
    parsed: &mail_parser::Message<'_>,
    headers: &[(String, String)],
    mail_domain: &str,
) -> Vec<String> {
    let mut addresses: Vec<String> = parsed
        .to()
        .into_iter()
        .chain(parsed.cc())
        .flat_map(|list| list.iter())
        .filter_map(|addr| addr.address())
        .map(str::to_owned)
        .collect();
    for (name, value) in headers {
        if name == "delivered-to" || name == "x-original-to" {
            addresses.push(value.trim_matches(['<', '>', ' ']).to_owned());
        }
    }
    let mut tokens: Vec<String> = addresses
        .iter()
        .filter_map(|address| {
            let (local, domain) = address.rsplit_once('@')?;
            let token = local
                .to_ascii_lowercase()
                .strip_prefix(TOKEN_PREFIX)?
                .to_owned();
            let fits = domain.eq_ignore_ascii_case(mail_domain)
                && !token.is_empty()
                && token.bytes().all(|byte| byte.is_ascii_hexdigit());
            fits.then_some(token)
        })
        .collect();
    tokens.sort();
    tokens.dedup();
    tokens
}

/// The thread a reply token names: its agent, its own ID and the agent's account.
async fn thread_of(
    host: &Host,
    tokens: &[String],
) -> Result<Option<(String, String, String)>, ApiError> {
    if tokens.is_empty() {
        return Ok(None);
    }
    Ok(sqlx::query_as(
        "SELECT t.agent, t.thread, a.account FROM mail_threads AS t
         JOIN account_agents AS a ON a.id = t.agent
         WHERE t.reply_token = ANY($1) ORDER BY t.created_at LIMIT 1",
    )
    .bind(tokens)
    .fetch_optional(&host.db)
    .await?)
}

/// Mail a machine sent: any Auto-Submitted but `no`, a report, a Precedence of bulk mail, or an
/// auto-reply's own header. A report says which kind it is.
fn kind_of(parsed: &mail_parser::Message<'_>, headers: &[(String, String)]) -> Kind {
    if let Some(kind) = parsed.content_type().filter(|kind| {
        kind.ctype().eq_ignore_ascii_case("multipart")
            && kind
                .subtype()
                .is_some_and(|subtype| subtype.eq_ignore_ascii_case("report"))
    }) {
        return match kind
            .attribute("report-type")
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("delivery-status") => Kind::Bounce,
            Some("feedback-report") => Kind::Complaint,
            _ => Kind::Automatic,
        };
    }
    let first_word = |value: &str| {
        value
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
    };
    let automatic = headers.iter().any(|(name, value)| match name.as_str() {
        "auto-submitted" => first_word(value) != "no",
        "precedence" => matches!(
            first_word(value).as_str(),
            "auto_reply" | "bulk" | "list" | "junk"
        ),
        "x-autoreply" | "x-autorespond" => true,
        _ => false,
    });
    if automatic {
        Kind::Automatic
    } else {
        Kind::Person
    }
}

/// How the sender of mail from `from_domain` was proven, from the topmost Authentication-Results
/// header whose server name is `authserv_id`, as RFC 8601 writes one. One lower down, or under another
/// name, is anyone's to write. `mailbox` takes a DMARC pass for the From domain, or a DKIM pass for
/// it or a domain it's under, as long as that's more than a top-level domain.
fn verdict<'a>(
    results: impl Iterator<Item = &'a str>,
    authserv_id: &str,
    from_domain: &str,
) -> &'static str {
    let from_domain = from_domain.to_ascii_lowercase();
    let Some(ours) = results.map(without_comments).find(|value| {
        value
            .split(';')
            .next()
            .and_then(|id| id.split_whitespace().next())
            .is_some_and(|id| id.eq_ignore_ascii_case(authserv_id))
    }) else {
        return PROVEN_MAIL_UNCHECKED;
    };
    let passes = ours.split(';').skip(1).any(|result| {
        let mut words = result.split_whitespace();
        let Some((method, outcome)) = words.next().and_then(|word| word.split_once('=')) else {
            return false;
        };
        let method = method
            .split('/')
            .next()
            .unwrap_or(method)
            .to_ascii_lowercase();
        if !outcome.eq_ignore_ascii_case("pass") {
            return false;
        }
        let property = |wanted: &str| {
            result.split_whitespace().skip(1).find_map(|word| {
                let (name, value) = word.split_once('=')?;
                name.eq_ignore_ascii_case(wanted)
                    .then(|| value.trim_matches('"').to_ascii_lowercase())
            })
        };
        match method.as_str() {
            "dmarc" => property("header.from").is_some_and(|domain| domain == from_domain),
            "dkim" => property("header.d").is_some_and(|domain| {
                domain.contains('.')
                    && (domain == from_domain || from_domain.ends_with(&format!(".{domain}")))
            }),
            _ => false,
        }
    });
    if passes {
        PROVEN_MAILBOX
    } else {
        PROVEN_MAIL_UNCHECKED
    }
}

/// A header's value with its comments, in parentheses and nested or not, taken out.
fn without_comments(value: &str) -> String {
    let mut depth = 0_usize;
    let mut kept = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => kept.push(c),
            _ => {}
        }
    }
    kept
}

/// The reply's To and Cc as its `to` and `cc`, each in its one spelling: the reply address becomes the
/// agent, which is in `to` whenever the reply address isn't in either, and the sender is left out.
fn addressed(
    parsed: &mail_parser::Message<'_>,
    reply_addresses: &[String],
    me: &str,
    from: &str,
) -> (Vec<String>, Vec<String>) {
    let mut seen: Vec<String> = vec![from.to_owned()];
    let mut list = |header: Option<&mail_parser::Address<'_>>| -> Vec<String> {
        let mut named = Vec::new();
        for addr in header.into_iter().flat_map(|list| list.iter()) {
            let Some(email) = addr.address().and_then(email_address) else {
                continue;
            };
            let address = if reply_addresses.contains(&email) {
                me.to_owned()
            } else {
                email
            };
            if seen.len() <= MAX_RECIPIENTS && !seen.contains(&address) {
                seen.push(address.clone());
                named.push(address);
            }
        }
        named
    };
    let mut to = list(parsed.to());
    let cc = list(parsed.cc());
    if !to.iter().chain(&cc).any(|address| address == me) {
        to.insert(0, me.to_owned());
    }
    (to, cc)
}

/// The person's own words, cut where their mail app's quote of the email they answered starts, in a
/// message's limit and with nothing a database can't hold.
fn words(parsed: &mail_parser::Message<'_>) -> String {
    let text = parsed.body_text(0).unwrap_or_default();
    let mut words = strip::reply_words(&text).replace('\0', "");
    if words.len() > MAX_BODY_BYTES {
        words = words
            .chars()
            .scan(0_usize, |size, c| {
                *size += c.len_utf8();
                (*size <= MAX_BODY_BYTES).then_some(c)
            })
            .collect();
    }
    words
}

/// A message's own ID for mail, from its Message-ID, or from its bytes when it has none, so the same
/// email posted again is the same message.
fn own_id(mail_id: Option<&str>, raw: &[u8]) -> Result<MessageId, ApiError> {
    let from = match mail_id {
        Some(id) => [b"splint mail id\0".as_slice(), id.as_bytes()].concat(),
        None => [b"splint mail bytes\0".as_slice(), raw].concat(),
    };
    let hex: String = digest::digest(&digest::SHA256, &from)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    MessageId::parse(&hex).map_err(|_| ApiError::Unavailable)
}

/// The agent's message the email answers, when its In-Reply-To names one of this host's emails.
fn answered(parsed: &mail_parser::Message<'_>, mail_domain: &str) -> Option<MessageId> {
    let answers = parsed.in_reply_to().as_text_list()?.first()?.to_string();
    let (id, domain) = answers.trim_matches(['<', '>']).rsplit_once('@')?;
    if !domain.eq_ignore_ascii_case(mail_domain) {
        return None;
    }
    MessageId::parse(id).ok()
}

/// Every attachment, a forwarded email among them, and the whole email, as files for the message.
fn files_of(parsed: &mail_parser::Message<'_>, raw: &[u8]) -> Vec<Given> {
    let mut files: Vec<Given> = parsed
        .attachments()
        .take(MAX_FILES.saturating_sub(1))
        .map(|part| {
            let name = part
                .attachment_name()
                .map(file_name)
                .unwrap_or_else(|| "attachment".to_owned());
            let r#type = part
                .content_type()
                .map(|kind| match kind.subtype() {
                    Some(subtype) => format!("{}/{subtype}", kind.ctype()),
                    None => kind.ctype().to_owned(),
                })
                .filter(|kind| name_and_type_fit("a", kind))
                .unwrap_or_else(|| "application/octet-stream".to_owned());
            Given {
                name,
                r#type: r#type.to_ascii_lowercase(),
                bytes: part.contents().to_vec(),
            }
        })
        .collect();
    files.push(Given {
        name: ORIGINAL_NAME.to_owned(),
        r#type: ORIGINAL_TYPE.to_owned(),
        bytes: raw.to_vec(),
    });
    files
}

/// A file name a message may carry: no folder in it and nothing that breaks a line, at most 255
/// characters.
fn file_name(given: &str) -> String {
    let name: String = given
        .chars()
        .map(|c| {
            if matches!(c, '/' | '\\') || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .take(255)
        .collect();
    if name_and_type_fit(&name, "a/b") {
        name
    } else {
        "attachment".to_owned()
    }
}

/// The addresses a report names in these fields, such as a delivery report's Final-Recipient, as
/// `rfc822; bob@example.com` writes one.
fn named_in_report(raw: &[u8], fields: &[&str]) -> Vec<String> {
    String::from_utf8_lossy(raw)
        .lines()
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            let name = name.trim().to_ascii_lowercase();
            if !fields.contains(&name.as_str()) {
                return None;
            }
            let address = value.rsplit(';').next().unwrap_or(value);
            email_address(address.trim().trim_matches(['<', '>']))
        })
        .collect()
}

/// Those of the thread's people a report names, or all of them when it names none of them.
fn only_these(emailed: &[String], named: &[String]) -> Vec<String> {
    let these: Vec<String> = emailed
        .iter()
        .filter(|email| named.contains(email))
        .cloned()
        .collect();
    if these.is_empty() {
        emailed.to_vec()
    } else {
        these
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OURS: &str = "mx.mail.example";

    fn judged(headers: &[&str], from_domain: &str) -> &'static str {
        verdict(headers.iter().copied(), OURS, from_domain)
    }

    /// Bug caught: a sender trusted on a header anyone can write, one lower down or under another
    /// server's name, a DKIM pass for an unrelated domain or a whole top-level domain taken as the
    /// sender's, or a real pass missed for a comment or a quoted value.
    #[test]
    fn only_the_topmost_header_from_our_own_server_proves_a_mailbox() {
        let pass = "mx.mail.example; dmarc=pass header.from=example.com";
        let fail = "mx.mail.example; dmarc=fail header.from=example.com";
        for (headers, from_domain, proven) in [
            (vec![pass], "example.com", PROVEN_MAILBOX),
            (vec![fail], "example.com", PROVEN_MAIL_UNCHECKED),
            // A forged pass below our server's own fail.
            (vec![fail, pass], "example.com", PROVEN_MAIL_UNCHECKED),
            (vec![pass, fail], "example.com", PROVEN_MAILBOX),
            (
                vec!["other.example; dmarc=pass header.from=example.com"],
                "example.com",
                PROVEN_MAIL_UNCHECKED,
            ),
            (
                vec!["other.example; dmarc=pass header.from=example.com", pass],
                "example.com",
                PROVEN_MAILBOX,
            ),
            (vec![pass], "evil.example", PROVEN_MAIL_UNCHECKED),
            (vec![], "example.com", PROVEN_MAIL_UNCHECKED),
            (
                vec!["mx.mail.example 1; spf=pass smtp.mailfrom=example.com"],
                "example.com",
                PROVEN_MAIL_UNCHECKED,
            ),
            (
                vec![
                    "MX.Mail.Example (our server); dkim=pass (good signature) header.d=\"Example.com\"",
                ],
                "example.com",
                PROVEN_MAILBOX,
            ),
            (
                vec!["mx.mail.example; dkim=pass header.d=example.com"],
                "mail.example.com",
                PROVEN_MAILBOX,
            ),
            (
                vec!["mx.mail.example; dkim=pass header.d=com"],
                "example.com",
                PROVEN_MAIL_UNCHECKED,
            ),
            (
                vec!["mx.mail.example; dkim=pass header.d=other.example"],
                "example.com",
                PROVEN_MAIL_UNCHECKED,
            ),
            (
                vec!["mx.mail.example; dkim=pass header.d=ample.com"],
                "example.com",
                PROVEN_MAIL_UNCHECKED,
            ),
            (
                vec!["mx.mail.example; spf=pass; dkim/1=pass header.d=example.com; dmarc=fail"],
                "example.com",
                PROVEN_MAILBOX,
            ),
        ] {
            assert_eq!(
                judged(&headers, from_domain),
                proven,
                "{headers:?} for {from_domain}"
            );
        }
    }
}
