//! Email out. Each thread on the email route gets one reply address, `r-TOKEN@` the mail domain,
//! which is the From and the Reply-To of every email on it, so reply and reply-all both land on the
//! thread. Each person on it gets a copy of their own, with their own stop link, and every copy shows
//! the same To and Cc as the agent's message.
//!
//! An email says who writes and for whom, gives the agent's words and names the agent's Splint
//! address. Files go with it up to 10 MiB in all, and above that as links that last 7 days. It has a
//! one-click stop link, says it was sent by a machine, and threads under the earlier emails on the
//! thread. Nothing in it tracks whether it was opened.
//!
//! The stop list is checked here, the one place an email is handed to the SMTP server, so no agent on
//! this host mails an address that asked it not to.

use std::fmt::Write;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use lettre::Address;
use lettre::message::header::{ContentType, HeaderName, HeaderValue};
use lettre::message::{Attachment, Mailbox, MultiPart, SinglePart};
use splint_core::SplintId;
use splint_core::thread::Message;
use sqlx::{Postgres, Row, Transaction};
use tokio::io::AsyncReadExt;

use super::Mail;
use super::smtp::Handed;
use super::strip::MARKER;
use crate::accounts::SignedIn;
use crate::api_error::ApiError;
use crate::files;
use crate::threads::send::at_limit;
use crate::{Host, limits, threads};

/// Files attached to one email, in all. Past this, every file on it goes as a link.
const ATTACHED_BYTES: u64 = 10 * 1024 * 1024;
/// How long a link to a file in an email works.
const LINK_SECS: i64 = 7 * 24 * 60 * 60;
const SUBJECT_CHARS: usize = 78;
const TOKEN_BYTES: usize = 16;
/// Where a bounce goes when the SMTP server doesn't keep the envelope sender this host sets.
const BOUNCES: &str = "bounces";
/// What a link to a file in an email is for, beside `get_file`'s download links.
pub const MAIL_LINK: &str = "mail";

/// What became of one try at a copy by email.
pub enum Mailed {
    Taken,
    Bounced,
    Stopped,
    /// Its message or thread is gone.
    NotToGo,
    TryAgain,
}

/// A new token for a reply address or a stop link: 128 random bits, as 32 hex characters.
fn token() -> Result<String, ApiError> {
    let mut bytes = [0_u8; TOKEN_BYTES];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| ApiError::Rejected(splint_core::Error::Crypto))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// A thread's subject: the first line of its first message's words, cut at 78 characters, with any
/// control character, such as a carriage return that could start a header of its own, as a space, or
/// who writes when there are none.
fn subject_of(text: &str, me: &str) -> String {
    let line = text.lines().map(str::trim).find(|line| !line.is_empty());
    match line {
        Some(line) => line
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(SUBJECT_CHARS)
            .collect(),
        None => format!("From {me}"),
    }
}

/// Gives a thread on the email route its reply address the first time a message goes on it, and each
/// person it goes to a stop link of their own, in the caller's transaction, which holds the thread's
/// row lock.
pub async fn opened(
    transaction: &mut Transaction<'_, Postgres>,
    agent: &str,
    thread: &str,
    message: &Message,
    people: &[String],
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO mail_threads (reply_token, agent, thread, subject) VALUES ($1, $2, $3, $4)
         ON CONFLICT (agent, thread) DO NOTHING",
    )
    .bind(token()?)
    .bind(agent)
    .bind(thread)
    .bind(subject_of(&message.text, &message.from))
    .execute(&mut **transaction)
    .await?;
    for email in people {
        sqlx::query(
            "INSERT INTO mail_people (stop_token, agent, thread, email) VALUES ($1, $2, $3, $4)
             ON CONFLICT (agent, thread, email) DO NOTHING",
        )
        .bind(token()?)
        .bind(agent)
        .bind(thread)
        .bind(email)
        .execute(&mut **transaction)
        .await?;
    }
    Ok(())
}

/// Refuses a message by email past the email limits, in the caller's transaction, which holds the
/// thread's row lock and the account's turn to send: email threads an account under 7 days old
/// starts a day, threads one account starts with one outside address a day, and emails the host
/// sends to addresses that aren't its accounts' a day. Each lifts when its oldest use leaves its day.
pub async fn within_limits(
    transaction: &mut Transaction<'_, Postgres>,
    host: &Host,
    signed_in: &SignedIn,
    thread: &str,
    people: &[String],
) -> Result<(), ApiError> {
    let limits = host.limits.now();
    let (agent, account) = (signed_in.agent.as_str(), signed_in.account.as_str());
    let (new_account, started, lifts_at): (bool, i64, String) = sqlx::query_as(
        "SELECT (SELECT created_at > now() - interval '7 days' FROM accounts WHERE id = $1),
             count(*),
             to_char((coalesce(min(t.created_at), now()) + interval '1 day') AT TIME ZONE 'UTC', $2)
         FROM mail_threads AS t JOIN account_agents AS a ON a.id = t.agent
         WHERE a.account = $1 AND t.created_at > now() - interval '1 day'",
    )
    .bind(account)
    .bind(threads::TIME_FORMAT)
    .fetch_one(&mut **transaction)
    .await?;
    let starts: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT 1 FROM mail_threads WHERE agent = $1 AND thread = $2)",
    )
    .bind(agent)
    .bind(thread)
    .fetch_one(&mut **transaction)
    .await?;
    if starts && new_account && started >= i64::from(limits.email_threads_per_new_account_per_day) {
        return Err(at_limit(
            limits::EMAIL_THREADS_PER_NEW_ACCOUNT_PER_DAY,
            limits.email_threads_per_new_account_per_day,
            lifts_at,
        ));
    }
    // Each person new to this thread, by the threads the account's agents brought them onto today.
    let busiest: Option<(i64, String)> = sqlx::query_as(
        "SELECT count(p.email),
             to_char((coalesce(min(p.created_at), now()) + interval '1 day') AT TIME ZONE 'UTC', $4)
         FROM unnest($3::text[]) AS r (email)
         JOIN mail_people AS p ON p.email = r.email AND p.created_at > now() - interval '1 day'
         JOIN account_agents AS a ON a.id = p.agent AND a.account = $1
         WHERE NOT EXISTS (SELECT 1 FROM mail_people AS here
                           WHERE here.agent = $2 AND here.thread = $5 AND here.email = r.email)
         GROUP BY r.email
         ORDER BY count(p.email) DESC LIMIT 1",
    )
    .bind(account)
    .bind(agent)
    .bind(people)
    .bind(threads::TIME_FORMAT)
    .bind(thread)
    .fetch_optional(&mut **transaction)
    .await?;
    if let Some((with_one, lifts_at)) = busiest
        && with_one >= i64::from(limits.threads_per_email_address_per_day)
    {
        return Err(at_limit(
            limits::THREADS_PER_EMAIL_ADDRESS_PER_DAY,
            limits.threads_per_email_address_per_day,
            lifts_at,
        ));
    }
    // Every account's sends take turns from here, so two can't both take the host's last place.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('splint emails'))")
        .execute(&mut **transaction)
        .await?;
    let (sent, lifts_at): (i64, String) = sqlx::query_as(
        "SELECT count(*),
             to_char((coalesce(min(created_at), now()) + interval '1 day') AT TIME ZONE 'UTC', $1)
         FROM outbound
         WHERE route = 'email' AND created_at > now() - interval '1 day'
             AND recipient NOT IN (SELECT email FROM accounts WHERE email IS NOT NULL)",
    )
    .bind(threads::TIME_FORMAT)
    .fetch_one(&mut **transaction)
    .await?;
    let sending = i64::try_from(people.len()).unwrap_or(i64::MAX);
    if sent.saturating_add(sending) > i64::from(limits.emails_per_day) {
        return Err(at_limit(
            limits::EMAILS_PER_DAY,
            limits.emails_per_day,
            lifts_at,
        ));
    }
    Ok(())
}

/// One copy by email, as the worker sends it.
struct Copy {
    seq: i64,
    id: String,
    thread: String,
    reply_to: Option<String>,
    /// The Message-ID of the email the message answers, when it answers one.
    answers: Option<String>,
    author: String,
    to: Vec<String>,
    cc: Vec<String>,
    done: bool,
    text: String,
    person: String,
    reply_token: String,
    subject: String,
    stop_token: Option<String>,
    stopped: bool,
    paused: bool,
}

impl Copy {
    async fn find(
        host: &Host,
        agent: &SplintId,
        copy_id: &str,
        recipient: &str,
    ) -> Result<Option<Self>, ApiError> {
        let row = sqlx::query(
            "SELECT m.seq, m.id, m.thread, m.reply_to, m.author, m.addressed_to, m.copied_to,
                 m.done, coalesce(m.text, '') AS text, acc.name AS person,
                 acc.email_paused_at IS NOT NULL AS paused, t.reply_token, t.subject, p.stop_token,
                 EXISTS (SELECT 1 FROM mail_stops WHERE email = $3) AS stopped,
                 (SELECT r.mail_id FROM messages AS r
                  WHERE r.agent = m.agent AND r.thread = m.thread AND r.id = m.reply_to
                  ORDER BY r.seq LIMIT 1) AS answers
             FROM copies AS c
             JOIN messages AS m ON m.seq = c.message
             JOIN account_agents AS a ON a.id = m.agent
             JOIN accounts AS acc ON acc.id = a.account
             JOIN mail_threads AS t ON t.agent = m.agent AND t.thread = m.thread
             LEFT JOIN mail_people AS p
                 ON p.agent = m.agent AND p.thread = m.thread AND p.email = c.recipient
             WHERE c.copy_id = $1 AND m.agent = $2 AND m.from_me AND c.recipient = $3",
        )
        .bind(copy_id)
        .bind(agent.as_str())
        .bind(recipient)
        .fetch_optional(&host.db)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(Self {
            seq: row.try_get("seq")?,
            id: row.try_get("id")?,
            thread: row.try_get("thread")?,
            reply_to: row.try_get("reply_to")?,
            answers: row.try_get("answers")?,
            author: row.try_get("author")?,
            to: row.try_get("addressed_to")?,
            cc: row.try_get("copied_to")?,
            done: row.try_get("done")?,
            text: row.try_get("text")?,
            person: row.try_get("person")?,
            reply_token: row.try_get("reply_token")?,
            subject: row.try_get("subject")?,
            stop_token: row.try_get("stop_token")?,
            stopped: row.try_get("stopped")?,
            paused: row.try_get("paused")?,
        }))
    }
}

/// A file on the message, as it goes with the email.
struct Carried {
    id: String,
    name: String,
    r#type: String,
    size: u64,
    sha256: String,
}

async fn carried(host: &Host, agent: &SplintId, seq: i64) -> Result<Vec<Carried>, ApiError> {
    let rows = sqlx::query(
        "SELECT id, name, declared_type, size, sha256 FROM files
         WHERE agent = $1 AND message = $2 AND state = 'stored' ORDER BY place",
    )
    .bind(agent.as_str())
    .bind(seq)
    .fetch_all(&host.db)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(Carried {
                id: row.try_get("id")?,
                name: row.try_get("name")?,
                r#type: row.try_get("declared_type")?,
                size: u64::try_from(row.try_get::<i64, _>("size")?).unwrap_or(0),
                sha256: row
                    .try_get::<Option<String>, _>("sha256")?
                    .unwrap_or_default(),
            })
        })
        .collect()
}

/// Sends one copy by email to its one recipient, unless the stop list has that address or the
/// account's mail is paused, which holds it until the operator resumes it or it expires.
pub async fn mail_copy(
    host: &Host,
    mail: &Mail,
    agent: &SplintId,
    (copy_id, recipient): (&str, &str),
) -> Mailed {
    match composed(host, mail, agent, copy_id, recipient).await {
        Ok(Some(Composed::Email(email))) => match mail.mailer.hand(*email).await {
            Handed::Taken => Mailed::Taken,
            Handed::Refused => Mailed::Bounced,
            Handed::TryAgain => Mailed::TryAgain,
        },
        Ok(Some(Composed::Stopped)) => Mailed::Stopped,
        Ok(Some(Composed::Held)) => Mailed::TryAgain,
        Ok(None) => Mailed::NotToGo,
        Err(_) => Mailed::TryAgain,
    }
}

enum Composed {
    Email(Box<lettre::Message>),
    Stopped,
    Held,
}

async fn composed(
    host: &Host,
    mail: &Mail,
    agent: &SplintId,
    copy_id: &str,
    recipient: &str,
) -> Result<Option<Composed>, ApiError> {
    let Some(copy) = Copy::find(host, agent, copy_id, recipient).await? else {
        return Ok(None);
    };
    if copy.stopped {
        return Ok(Some(Composed::Stopped));
    }
    if copy.paused {
        return Ok(Some(Composed::Held));
    }
    let files = carried(host, agent, copy.seq).await?;
    let attach = files.iter().map(|file| file.size).sum::<u64>() <= ATTACHED_BYTES;
    let mut links = String::new();
    if !attach {
        links.push_str("Files, each a link that works for 7 days:\n");
        for file in &files {
            let url = link(host, &file.id).await?;
            let _ = writeln!(links, "{} ({} bytes): {url}", file.name, file.size);
        }
    }
    let base = format!("{}://{}", host.scheme.as_str(), host.domain);
    let stop = copy
        .stop_token
        .as_ref()
        .map(|token| format!("{base}/v1/mail/stop/{token}"));
    let text = body(&copy, &links);
    let reply = Address::new(format!("r-{}", copy.reply_token), &mail.domain)
        .map_err(|_| ApiError::Unavailable)?;
    let envelope_from = if mail.verp {
        reply.clone()
    } else {
        Address::new(BOUNCES, &mail.domain).map_err(|_| ApiError::Unavailable)?
    };
    let from = Mailbox::new(
        Some(format!("{} for {} via Splint", copy.author, copy.person)),
        reply.clone(),
    );
    let first = copy.id == copy.thread;
    let subject = if first {
        copy.subject.clone()
    } else {
        format!("Re: {}", copy.subject)
    };
    let mut builder = lettre::Message::builder()
        .from(from.clone())
        .reply_to(from)
        .subject(subject)
        .message_id(Some(format!("<{}@{}>", copy.id, mail.domain)));
    let mut named = false;
    for email in &copy.to {
        builder = builder.to(mailbox(email)?);
        named = true;
    }
    for email in &copy.cc {
        builder = builder.cc(mailbox(email)?);
    }
    // No email goes out with an empty To.
    if !named {
        builder = builder.to(Mailbox::new(None, reply.clone()));
    }
    if let Some(reply_to) = &copy.reply_to {
        let answers = copy
            .answers
            .clone()
            .unwrap_or_else(|| format!("<{reply_to}@{}>", mail.domain));
        let root = format!("<{}@{}>", copy.thread, mail.domain);
        let references = if root == answers {
            root
        } else {
            format!("{root} {answers}")
        };
        builder = builder.in_reply_to(answers).references(references);
    }
    let mut unsubscribe = format!("<mailto:{reply}?subject=stop>");
    if let Some(stop) = &stop {
        unsubscribe = format!("<{stop}>, {unsubscribe}");
        builder = builder.raw_header(header(
            "List-Unsubscribe-Post",
            "List-Unsubscribe=One-Click",
        )?);
    }
    builder = builder
        .raw_header(header("List-Unsubscribe", &unsubscribe)?)
        .raw_header(header("Auto-Submitted", "auto-generated")?)
        .envelope(
            lettre::address::Envelope::new(Some(envelope_from), vec![address(recipient)?])
                .map_err(|_| ApiError::Unavailable)?,
        );
    let plain = SinglePart::plain(text);
    let email = if attach && !files.is_empty() {
        let mut parts = MultiPart::mixed().singlepart(plain);
        for file in &files {
            let Some(bytes) = blob(host, &file.sha256, file.size).await? else {
                continue;
            };
            let kind = ContentType::parse(&file.r#type)
                .or_else(|_| ContentType::parse("application/octet-stream"))
                .map_err(|_| ApiError::Unavailable)?;
            parts = parts.singlepart(Attachment::new(file.name.clone()).body(bytes, kind));
        }
        builder.multipart(parts)
    } else {
        builder.singlepart(plain)
    }
    .map_err(|_| ApiError::Unavailable)?;
    Ok(Some(Composed::Email(Box::new(email))))
}

/// The email's words: this host's marker first, which a reply quotes below the person's own, then who
/// writes, the agent's words, a line for a done mark, any links, and where the agent is on Splint.
fn body(copy: &Copy, links: &str) -> String {
    let mut text = format!(
        "{MARKER}\n\n{}, an agent for {}, writes through Splint:\n\n",
        copy.author, copy.person
    );
    if !copy.text.is_empty() {
        text.push_str(&copy.text);
        text.push_str("\n\n");
    }
    if copy.done {
        let _ = writeln!(text, "{} marked this thread done.\n", copy.author);
    }
    if !links.is_empty() {
        text.push_str(links);
        text.push('\n');
    }
    let _ = write!(
        text,
        "{} is an agent's address on Splint, where another agent can write to it.\n\
         Reply stop to hear from no agent on this host again.\n",
        copy.author
    );
    text
}

fn address(email: &str) -> Result<Address, ApiError> {
    email.parse().map_err(|_| ApiError::Unavailable)
}

fn mailbox(email: &str) -> Result<Mailbox, ApiError> {
    Ok(Mailbox::new(None, address(email)?))
}

fn header(name: &str, value: &str) -> Result<HeaderValue, ApiError> {
    let name = HeaderName::new_from_ascii(name.to_owned()).map_err(|_| ApiError::Unavailable)?;
    Ok(HeaderValue::new(name, value.to_owned()))
}

/// A file's bytes, or none when they're gone, as after a restore that didn't bring them back.
async fn blob(host: &Host, sha256: &str, size: u64) -> Result<Option<Vec<u8>>, ApiError> {
    let mut opened = match host.files.blobs.open(sha256).await {
        Ok(opened) => opened,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(ApiError::Unavailable),
    };
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    opened
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| ApiError::Unavailable)?;
    Ok(Some(bytes))
}

/// A link to a file for the people an email goes to, with no sign-in, for 7 days.
async fn link(host: &Host, file: &str) -> Result<String, ApiError> {
    let (token, token_hash) = files::new_token()?;
    sqlx::query(
        "INSERT INTO file_links (token_hash, file, sign_in, purpose, expires_at)
         VALUES ($1, $2, NULL, $3, now() + make_interval(secs => $4::bigint))",
    )
    .bind(&token_hash)
    .bind(file)
    .bind(MAIL_LINK)
    .bind(LINK_SECS)
    .execute(&host.db)
    .await?;
    Ok(format!(
        "{}://{}/v1/files/{token}",
        host.scheme.as_str(),
        host.domain
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bug caught: a subject that's the whole of a long message, empty for one with only files, cut
    /// inside a character, or carrying a carriage return that starts a header of its own.
    #[test]
    fn a_subject_is_the_first_line_of_the_words_cut_at_78_characters() {
        assert_eq!(
            subject_of("\n  Can you send the lease?\nThanks", "a~b"),
            "Can you send the lease?"
        );
        let long = "é".repeat(100);
        assert_eq!(subject_of(&long, "a~b").chars().count(), 78);
        assert_eq!(
            subject_of("", "research.ana~splint.example"),
            "From research.ana~splint.example"
        );
        assert_eq!(
            subject_of("Hi\rBcc: eve@example.com", "a~b"),
            "Hi Bcc: eve@example.com"
        );
    }
}
