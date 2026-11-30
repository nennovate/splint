//! A person's own words out of a reply by email, without what their mail app quoted of the email
//! they answered. The whole email is kept as a file beside them, so nothing is lost when this cuts
//! too much.

/// The first line of every email this host sends, which a reply quotes below the person's words.
pub const MARKER: &str = "-- Reply above this line --";
/// A line some mail apps put above a quoted email.
const ORIGINAL_MESSAGE: &str = "-----original message-----";
/// Lines of a quoted email's header block that some mail apps write, the first of them `From:`.
const QUOTED_HEADERS: [&str; 4] = ["sent:", "date:", "to:", "subject:"];

/// What a person wrote above what their mail app quoted: cut at this host's marker or at a quoted
/// header block, with every line starting `>` dropped, and a trailing "On … wrote:" line, which may
/// wrap onto a second line, and blank lines at either end.
pub fn reply_words(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let end = lines
        .iter()
        .enumerate()
        .position(|(at, line)| {
            line.contains(MARKER)
                || line.trim().eq_ignore_ascii_case(ORIGINAL_MESSAGE)
                || starts_header_block(&lines, at)
        })
        .unwrap_or(lines.len());
    let mut kept: Vec<&str> = lines
        .iter()
        .take(end)
        .copied()
        .filter(|line| !line.starts_with('>'))
        .collect();
    trim_blank(&mut kept);
    if let Some(last) = kept.last().map(|line| line.trim_end())
        && last.ends_with("wrote:")
    {
        let two_lines = !last.starts_with("On ")
            && kept
                .len()
                .checked_sub(2)
                .and_then(|at| kept.get(at))
                .is_some_and(|line| line.starts_with("On "));
        let cut = if two_lines { 2 } else { 1 };
        if last.starts_with("On ") || two_lines {
            kept.truncate(kept.len().saturating_sub(cut));
        }
    }
    trim_blank(&mut kept);
    kept.join("\n")
}

/// Whether the line at `at` starts a quoted header block: `From:`, then another of its lines within
/// the next two, as a mail app writes one above the email it quotes.
fn starts_header_block(lines: &[&str], at: usize) -> bool {
    let starts = |line: &str, field: &str| {
        line.trim_start()
            .get(..field.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(field))
    };
    lines.get(at).is_some_and(|line| starts(line, "from:"))
        && lines
            .iter()
            .skip(at + 1)
            .take(2)
            .any(|line| QUOTED_HEADERS.iter().any(|field| starts(line, field)))
}

fn trim_blank(lines: &mut Vec<&str>) {
    while lines.last().is_some_and(|line| line.trim().is_empty()) {
        lines.pop();
    }
    let leading = lines
        .iter()
        .take_while(|line| line.trim().is_empty())
        .count();
    lines.drain(..leading);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bug caught: what a mail app quoted landing on the thread as the person's words, the email this
    /// host sent repeated back to its own agent, or the person's own words cut along with it.
    #[test]
    fn a_reply_keeps_the_persons_words_and_drops_what_their_app_quoted() {
        let quoted_ours = format!("{MARKER}\n\nresearch.ana~splint.example writes:\n\nThe lease?");
        for (reply, words) in [
            ("Here it is.".to_owned(), "Here it is."),
            ("\n\nHere it is.\n\n".to_owned(), "Here it is."),
            ("Here it is.\r\nThanks, Bob\r\n".to_owned(), "Here it is.\nThanks, Bob"),
            (format!("Here it is.\n\n{quoted_ours}"), "Here it is."),
            (
                format!(
                    "Here it is.\n\nOn Mon, 30 Nov 2026 at 10:00, Ana <r-1@mail.example> wrote:\n> {MARKER}\n> The lease?"
                ),
                "Here it is.",
            ),
            (
                "Here it is.\n\nOn Mon, 30 Nov 2026 at 10:00, Ana via Splint\n<r-1@mail.example> wrote:\n\n> The lease?".to_owned(),
                "Here it is.",
            ),
            (
                "Here it is.\n\nFrom: Ana <r-1@mail.example>\nSent: Monday\nTo: bob@example.com\nSubject: The lease\n\nThe lease?".to_owned(),
                "Here it is.",
            ),
            (
                "Here it is.\n-----Original Message-----\nThe lease?".to_owned(),
                "Here it is.",
            ),
            (
                "> Which page?\nPage two.\n> And the date?\nTuesday.".to_owned(),
                "Page two.\nTuesday.",
            ),
            // Words that only look like the end of a reply stay.
            ("He wrote:".to_owned(), "He wrote:"),
            ("From: the landlord, who says yes.".to_owned(), "From: the landlord, who says yes."),
            (quoted_ours, ""),
        ] {
            assert_eq!(reply_words(&reply), words, "{reply:?}");
        }
    }
}
