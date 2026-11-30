//! `list`: the agent's threads, the latest activity first, a page at a time, each with its facts, a
//! preview of its latest message and how far the agent's own latest message has got. Filters keep the
//! threads that match all of them. Listing marks nothing read and sends no receipt.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Answer, Caller, Kind, Tool, ToolResult};
use crate::Host;
use crate::api_error::ApiError;
use crate::threads::view::{self, Filters, LIST_PAGE, MOST_LISTED};

pub const TOOL: Tool = Tool {
    name: "list",
    description: "Lists this agent's threads, the latest activity first, 25 a page or up to 50 \
     with limit, and a cursor for the next page. Each shows how many messages from others are \
     unread, how many of those name this agent in to (addressed), whether this agent wrote last \
     (sent_last), any done mark, how far its own latest message has got, and the start of the \
     latest message. unread: true shows what arrived since this agent last read, and addressed: \
     true what names it in to. Listing marks nothing read.",
    schema,
    kind: Kind::Reads,
    handler,
};

fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "unread": {"type": "boolean"},
            "addressed": {"type": "boolean"},
            "sent_last": {"type": "boolean"},
            "done": {"type": "boolean"},
            "failed": {"type": "boolean"},
            "since": {"type": "string", "description": "A time in UTC, such as 2026-11-29T10:00:00Z."},
            "until": {"type": "string", "description": "A time in UTC, such as 2026-11-29T10:00:00Z."},
            "cursor": {"type": "string", "description": "The last answer's cursor, for the next page."},
            "limit": {"type": "integer", "minimum": 1, "maximum": 50},
        },
        "additionalProperties": false,
    })
}

const NOT_A_LIMIT: &str = "limit is how many threads a page holds, from 1 to 50";
const NOT_A_TIME: &str = "since and until are times in UTC, such as 2026-11-29T10:00:00Z";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    #[serde(default)]
    unread: bool,
    #[serde(default)]
    addressed: bool,
    #[serde(default)]
    sent_last: bool,
    done: Option<bool>,
    #[serde(default)]
    failed: bool,
    since: Option<String>,
    until: Option<String>,
    cursor: Option<String>,
    limit: Option<i64>,
}

fn handler<'a>(host: &'a Host, caller: &'a Caller, arguments: Value) -> Answer<'a> {
    Box::pin(list(host, caller, arguments))
}

/// Seconds since 1970 for a time written as the tools write one, `YYYY-MM-DDTHH:MM:SSZ` in UTC, and
/// nothing for any other spelling or a date that doesn't exist.
fn seconds_at(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    let shape = bytes.len() == 20
        && bytes.iter().enumerate().all(|(at, byte)| match at {
            4 | 7 => *byte == b'-',
            10 => *byte == b'T',
            13 | 16 => *byte == b':',
            19 => *byte == b'Z',
            _ => byte.is_ascii_digit(),
        });
    if !shape {
        return None;
    }
    let number = |from: usize, to: usize| -> Option<i64> { text.get(from..to)?.parse().ok() };
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if year < 1970 || !(1..=days_in_month).contains(&day) || hour > 23 || minute > 59 || second > 59
    {
        return None;
    }
    // Days since 1970 from the civil date, counting years from March so a leap day ends one.
    let (year, month) = if month <= 2 {
        (year - 1, month + 9)
    } else {
        (year, month - 3)
    };
    let day_of_year = (153 * month + 2) / 5 + day - 1;
    let days = year * 365 + year / 4 - year / 100 + year / 400 + day_of_year - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

async fn list(host: &Host, caller: &Caller, arguments: Value) -> Result<ToolResult, ApiError> {
    let Arguments {
        unread,
        addressed,
        sent_last,
        done,
        failed,
        since,
        until,
        cursor,
        limit,
    } = super::arguments(arguments)?;
    let limit = limit.unwrap_or(LIST_PAGE);
    if !(1..=MOST_LISTED).contains(&limit) {
        return Err(ApiError::BadRequest(NOT_A_LIMIT));
    }
    let time = |text: Option<String>| -> Result<Option<i64>, ApiError> {
        text.map(|text| seconds_at(&text).ok_or(ApiError::BadRequest(NOT_A_TIME)))
            .transpose()
    };
    let filters = Filters {
        unread,
        addressed,
        sent_last,
        done,
        failed,
        since: time(since)?,
        until: time(until)?,
        cursor,
        limit,
    };
    let (threads, cursor) = view::list(host, &caller.signed_in.agent, &filters).await?;
    let untrusted = threads.iter().any(view::Listed::has_untrusted);
    let listed = Listed {
        threads,
        more: cursor.is_some(),
        cursor,
        reminder: untrusted.then_some(view::REMINDER),
    };
    Ok(ToolResult {
        json: serde_json::to_value(listed).map_err(|_| ApiError::Unavailable)?,
        file: None,
    })
}

#[derive(Serialize)]
struct Listed {
    threads: Vec<view::Listed>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reminder: Option<&'static str>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bug caught: `since` or `until` read as another moment than the one written, off by a day around
    /// a leap day or the turn of a year, or a time that isn't one, such as 30 February, taken as some
    /// other day, which would show or hide the wrong threads.
    #[test]
    fn a_time_is_read_as_the_moment_it_names_and_nothing_else_is_one() {
        for (text, seconds) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2000-02-29T00:00:00Z", 951_782_400),
            ("2000-03-01T00:00:00Z", 951_868_800),
            ("2026-11-29T10:00:00Z", 1_795_946_400),
            ("2026-12-31T23:59:59Z", 1_798_761_599),
            ("2027-01-01T00:00:00Z", 1_798_761_600),
            ("2100-03-01T00:00:00Z", 4_107_542_400),
        ] {
            assert_eq!(seconds_at(text), Some(seconds), "{text}");
        }
        for text in [
            "2026-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-00-10T00:00:00Z",
            "2026-11-00T00:00:00Z",
            "2026-11-29T24:00:00Z",
            "2026-11-29T10:60:00Z",
            "2026-11-29T10:00:60Z",
            "1969-12-31T23:59:59Z",
            "2026-11-29T10:00:00z",
            "2026-11-29t10:00:00Z",
            "2026-11-29 10:00:00Z",
            "2026-11-29T10:00:00",
            "2026-11-29T10:00:00+00:00",
            "2026-11-29T10:00:00.5Z",
            "+026-11-29T10:00:00Z",
            "2026-11-29",
            "",
        ] {
            assert_eq!(seconds_at(text), None, "{text}");
        }
    }
}
