//! `splint-host counts`: how many accounts, agents and other hosts use this host, for whoever runs it.
//!
//! Each figure is an exact count under a fixed label, read in one `READ ONLY` transaction from what
//! the host already keeps. It never prints an ID, name, address, domain or anything an agent wrote,
//! never opens a stored envelope, and calls out to nothing, so what it prints stays with the operator.
//! A figure drawn from a table the host caps or prunes is a lower bound, as `docs/run-a-host.md` says.

use sqlx::{PgPool, Row};

/// Every label, in the order printed. Each is a column of `COUNTS` by the same name.
const LABELS: [&str; 8] = [
    "accounts",
    "agents",
    "new_accounts_1d",
    "new_accounts_7d",
    "new_accounts_30d",
    "sent_out_7d",
    "sent_out_30d",
    "other_hosts",
];

// A host pins its own key under its own name once its agents write to each other, so `$1`, its name,
// isn't another host.
const COUNTS: &str = "
    SELECT
        (SELECT count(*) FROM accounts) AS accounts,
        (SELECT count(*) FROM account_agents) AS agents,
        (SELECT count(*) FROM accounts WHERE created_at > now() - interval '1 day')
            AS new_accounts_1d,
        (SELECT count(*) FROM accounts WHERE created_at > now() - interval '7 days')
            AS new_accounts_7d,
        (SELECT count(*) FROM accounts WHERE created_at > now() - interval '30 days')
            AS new_accounts_30d,
        (SELECT count(DISTINCT agent) FROM hosts_sent_to WHERE at > now() - interval '7 days')
            AS sent_out_7d,
        (SELECT count(DISTINCT agent) FROM hosts_sent_to WHERE at > now() - interval '30 days')
            AS sent_out_30d,
        (SELECT count(*) FROM (SELECT domain FROM peer_keys UNION SELECT host FROM hosts_sent_to)
            AS hosts (domain) WHERE domain <> $1) AS other_hosts
";

/// Each label and its count, one a line, from one snapshot of the database of the host at `domain`.
pub async fn lines(db: &PgPool, domain: &str) -> Result<String, sqlx::Error> {
    let mut reading = crate::database::begin(db).await?;
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *reading)
        .await?;
    let row = sqlx::query(COUNTS)
        .bind(domain)
        .fetch_one(&mut *reading)
        .await?;
    reading.commit().await?;
    let mut lines = Vec::with_capacity(LABELS.len());
    for label in LABELS {
        let count: i64 = row.try_get(label)?;
        lines.push(format!("{label:<16} {count}"));
    }
    Ok(lines.join("\n"))
}
