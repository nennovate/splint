//! An agent's rules. Each matches a message from someone else by who wrote it or by a word in it, and
//! labels its thread, archives it, or both. They run in the transaction that stores each message, so
//! they work while the agent isn't running, and every rule that matches applies, so their order
//! changes nothing. Matching is plain: an exact address or email, an `@domain`, or one whole word in
//! any case, with no patterns. Rules never leave this host.

use splint_core::thread::Message;
use sqlx::{PgPool, Postgres, Transaction};

use crate::api_error::ApiError;

/// A rule the agent adds again is the one it has, so adding one twice changes nothing.
pub const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS sorting_rules (
        agent TEXT NOT NULL REFERENCES account_agents (id) ON DELETE CASCADE,
        id TEXT NOT NULL,
        kind TEXT NOT NULL,
        value TEXT NOT NULL,
        label TEXT,
        archive BOOLEAN NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        PRIMARY KEY (agent, id)
    );
    CREATE UNIQUE INDEX IF NOT EXISTS sorting_rules_once
        ON sorting_rules (agent, kind, value, coalesce(label, ''), archive);
";

/// The most rules one agent keeps. Every arriving message is checked against each. Provisional.
pub const MOST_RULES: i64 = 50;

const TOO_MANY_RULES: &str = "this agent has as many rules as a host keeps for one: remove some";

/// What a rule matches on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// The author: an exact address or email, or `@` and a domain.
    From,
    /// One whole word in the message's words, kept lowercase.
    Words,
}

impl Kind {
    pub fn word(self) -> &'static str {
        match self {
            Self::From => "from",
            Self::Words => "words",
        }
    }

    fn read(word: &str) -> Option<Self> {
        [Self::From, Self::Words]
            .into_iter()
            .find(|kind| kind.word() == word)
    }
}

/// One rule, as the agent sees it.
pub struct Rule {
    pub id: String,
    pub kind: Kind,
    pub value: String,
    pub label: Option<String>,
    pub archive: bool,
}

/// What the rules do to the thread of one arriving message.
pub(super) struct Sorted {
    pub labels: Vec<String>,
    pub archive: bool,
}

/// The domain an address or an email address is at.
fn domain_of(address: &str) -> Option<&str> {
    address
        .rsplit_once('~')
        .or_else(|| address.rsplit_once('@'))
        .map(|(_, domain)| domain)
}

/// Whether a rule matches a message by this author with these words. A word is a run of letters and
/// digits, so `invoice` matches `Invoice:` and not `invoices`.
fn matches(kind: Kind, value: &str, author: &str, text: &str) -> bool {
    match kind {
        Kind::From => match value.strip_prefix('@') {
            Some(domain) => domain_of(author) == Some(domain),
            None => author == value,
        },
        Kind::Words => text
            .split(|c: char| !c.is_alphanumeric())
            .any(|word| word.chars().flat_map(char::to_lowercase).eq(value.chars())),
    }
}

/// What the agent's rules do to an arriving message's thread, in the transaction that stores it.
pub(super) async fn apply(
    transaction: &mut Transaction<'_, Postgres>,
    agent: &str,
    message: &Message,
) -> Result<Sorted, sqlx::Error> {
    let rules: Vec<(String, String, Option<String>, bool)> =
        sqlx::query_as("SELECT kind, value, label, archive FROM sorting_rules WHERE agent = $1")
            .bind(agent)
            .fetch_all(&mut **transaction)
            .await?;
    let mut sorted = Sorted {
        labels: Vec::new(),
        archive: false,
    };
    for (kind, value, label, archive) in rules {
        let Some(kind) = Kind::read(&kind) else {
            continue;
        };
        if matches(kind, &value, &message.from, &message.text) {
            sorted.labels.extend(label);
            sorted.archive |= archive;
        }
    }
    Ok(sorted)
}

/// The agent's rules, the oldest first.
pub async fn listed(db: &PgPool, agent: &str) -> Result<Vec<Rule>, ApiError> {
    let rows: Vec<(String, String, String, Option<String>, bool)> = sqlx::query_as(
        "SELECT id, kind, value, label, archive FROM sorting_rules WHERE agent = $1
         ORDER BY created_at, id",
    )
    .bind(agent)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(id, kind, value, label, archive)| {
            Some(Rule {
                id,
                kind: Kind::read(&kind)?,
                value,
                label,
                archive,
            })
        })
        .collect())
}

/// Adds a rule, counted and added in one statement. One the agent has already is left as it is.
pub async fn add(
    db: &PgPool,
    agent: &str,
    kind: Kind,
    value: &str,
    label: Option<&str>,
    archive: bool,
) -> Result<(), ApiError> {
    let added = sqlx::query(
        "INSERT INTO sorting_rules (agent, id, kind, value, label, archive)
         SELECT $1, $2, $3, $4, $5, $6
         WHERE (SELECT count(*) FROM sorting_rules WHERE agent = $1) < $7
         ON CONFLICT DO NOTHING",
    )
    .bind(agent)
    .bind(super::new_short()?)
    .bind(kind.word())
    .bind(value)
    .bind(label)
    .bind(archive)
    .bind(MOST_RULES)
    .execute(db)
    .await?;
    if added.rows_affected() == 0 {
        let there: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM sorting_rules
                            WHERE agent = $1 AND kind = $2 AND value = $3
                                AND coalesce(label, '') = coalesce($4, '') AND archive = $5)",
        )
        .bind(agent)
        .bind(kind.word())
        .bind(value)
        .bind(label)
        .bind(archive)
        .fetch_one(db)
        .await?;
        if !there {
            return Err(ApiError::TooMany(TOO_MANY_RULES));
        }
    }
    Ok(())
}

/// Removes one of the agent's rules by its ID. Removing one that isn't there changes nothing.
pub async fn remove(db: &PgPool, agent: &str, id: &str) -> Result<(), ApiError> {
    sqlx::query("DELETE FROM sorting_rules WHERE agent = $1 AND id = $2")
        .bind(agent)
        .bind(id)
        .execute(db)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bug caught: a rule labelling mail it shouldn't, from a lookalike domain or a longer word, or
    /// missing mail it should, from the domain itself, an email address or a word in another case.
    #[test]
    fn a_rule_matches_an_exact_author_its_domain_or_a_whole_word_and_nothing_near_them() {
        let ben = "books.ben~hosty.example";
        for (kind, value, author, text, expected) in [
            (Kind::From, ben, ben, "", true),
            (Kind::From, ben, "books.ben~hosty.example.evil", "", false),
            (Kind::From, ben, "desk.ben~hosty.example", "", false),
            (Kind::From, "@hosty.example", ben, "", true),
            (Kind::From, "@hosty.example", "ana@hosty.example", "", true),
            (
                Kind::From,
                "@hosty.example",
                "books.ben~evilhosty.example",
                "",
                false,
            ),
            (
                Kind::From,
                "@hosty.example",
                "books.ben~mail.hosty.example",
                "",
                false,
            ),
            (
                Kind::From,
                "@hosty.example",
                "hosty.example.x~other.example",
                "",
                false,
            ),
            (Kind::Words, "invoice", ben, "Your Invoice: attached", true),
            (Kind::Words, "invoice", ben, "INVOICE", true),
            (Kind::Words, "invoice", ben, "invoices are late", false),
            (Kind::Words, "invoice", ben, "reinvoice", false),
            (Kind::Words, "invoice", ben, "", false),
            (Kind::Words, "größe", ben, "Die Größe passt", true),
        ] {
            assert_eq!(
                matches(kind, value, author, text),
                expected,
                "{kind:?} {value} on {author}: {text}"
            );
        }
    }
}
