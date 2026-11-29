//! The one check on a name in an account, a person's or an agent's, which every way of making one goes
//! through: its shape, as `splint_core::name_fits` says, and the names kept back.
//!
//! Kept back are core's role words, any name that starts with `splint`, and the words in the
//! operator's file, `SPLINT_RESERVED_NAMES`. A name is compared after [`fold`], which reads the
//! characters people swap in to pass for a word, so `supp0rt` and `s-upport` are `support`. A name
//! one letter added, taken away or changed from a kept word of 6 letters or more is kept back too, as
//! `operater` and `everyones` are. A kept word inside a longer name is fine, as in `support-desk`,
//! apart from a name that starts with `splint`, which could pass for the platform itself.
//!
//! Whether a name is taken is decided where it's claimed, in [`super`]: a person's name is unique in
//! its domain, and held for a year after it's given up, and an agent's is unique among its person's.

use splint_core::{RESERVED_HANDLES, RESERVED_PREFIX, name_fits};

use crate::api_error::ApiError;
use crate::registry::kept_names::KeptNames;

/// Below this many letters a kept word is refused only as itself, as one letter off a short word
/// is a lot of other words.
const ONE_EDIT_FROM_LETTERS: usize = 6;

const NOT_A_NAME: &str = "a name is 3 to 30 lowercase letters, digits and single hyphens, \
     starting with a letter, such as ana or research";
const KEPT_BACK: &str = "that name reads as a role, a product, a company or Splint itself, so \
     nobody here can take it";

/// Why a name was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameRefused {
    Shape,
    KeptBack,
}

impl From<NameRefused> for ApiError {
    fn from(refused: NameRefused) -> Self {
        match refused {
            NameRefused::Shape => Self::BadRequest(NOT_A_NAME),
            NameRefused::KeptBack => Self::Forbidden(KEPT_BACK),
        }
    }
}

/// Whether `part` may be a person's name or an agent's here.
pub fn allowed(part: &str, kept: &KeptNames) -> Result<(), NameRefused> {
    if !name_fits(part) {
        return Err(NameRefused::Shape);
    }
    let folded = fold(part);
    let reads_as = |word: &str| {
        let kept = fold(word);
        folded == kept
            || (word.chars().count() >= ONE_EDIT_FROM_LETTERS && one_edit_apart(&folded, &kept))
    };
    if folded.starts_with(&fold(RESERVED_PREFIX))
        || RESERVED_HANDLES
            .iter()
            .copied()
            .chain(kept.words())
            .any(reads_as)
    {
        return Err(NameRefused::KeptBack);
    }
    Ok(())
}

/// A name as it reads, for comparing: lowercase, with no hyphens, and each character people swap in
/// for a letter read as that letter. `0` is o; `1`, `i`, `l` and `|` are all l, as they look alike;
/// `3` is e, `4` a, `5` s and `7` t; and `rn` is m and `vv` w.
pub fn fold(part: &str) -> String {
    let read: String = part
        .chars()
        .filter(|character| *character != '-')
        .map(|character| match character.to_ascii_lowercase() {
            '0' => 'o',
            '1' | 'i' | 'l' | '|' => 'l',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            other => other,
        })
        .collect();
    read.replace("rn", "m").replace("vv", "w")
}

/// Whether one letter added, taken away or changed turns one into the other.
fn one_edit_apart(one: &str, other: &str) -> bool {
    let (shorter, longer) = if one.len() <= other.len() {
        (one.as_bytes(), other.as_bytes())
    } else {
        (other.as_bytes(), one.as_bytes())
    };
    let same_start = shorter
        .iter()
        .zip(longer)
        .take_while(|(a, b)| a == b)
        .count();
    match longer.len().abs_diff(shorter.len()) {
        0 => {
            let changed = shorter.iter().zip(longer).filter(|(a, b)| a != b).count();
            changed == 1
        }
        1 => shorter
            .iter()
            .skip(same_start)
            .eq(longer.iter().skip(same_start.saturating_add(1))),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bug caught: a kept word getting through with a character swapped in, a hyphen added, or one
    /// letter off, or a name refused for holding a kept word inside it or for being two letters off.
    /// Each refused name is beside one that gets through, from core's words and the operator's file.
    #[test]
    fn a_name_that_reads_as_a_kept_word_is_refused_and_one_that_doesnt_isnt() {
        let kept = KeptNames::from_text("everyone\nwidgetco\n").unwrap();
        for (refused, control) in [
            ("supp0rt", "support-desk"),
            ("s-upport", "supper"),
            ("operat0r", "operators-guild"),
            ("operater", "opera"),
            ("everyones", "every-one-of-us"),
            ("widgetc0", "widget"),
            ("wiidgetco", "widgetcorp"),
            ("st4ff", "staffs"),
            ("hel-p", "helper"),
            ("splinter", "splice"),
            ("sp1int-help", "help-splint"),
            ("rnoderator", "modern"),
        ] {
            assert_eq!(
                allowed(refused, &kept),
                Err(NameRefused::KeptBack),
                "{refused}"
            );
            assert_eq!(allowed(control, &kept), Ok(()), "{control}");
        }
        assert_eq!(allowed("su", &kept), Err(NameRefused::Shape));
        assert_eq!(
            allowed("supp0rt", &KeptNames::default()),
            Err(NameRefused::KeptBack)
        );
        assert_eq!(allowed("everyones", &KeptNames::default()), Ok(()));
    }

    /// Bug caught: two letters swapped, or two edits, counted as one, or a letter added at either end
    /// missed.
    #[test]
    fn one_edit_is_exactly_one() {
        for (one, other) in [
            ("support", "supports"),
            ("support", "xsupport"),
            ("support", "suport"),
            ("support", "supbort"),
        ] {
            assert!(one_edit_apart(one, other), "{one} {other}");
            assert!(one_edit_apart(other, one), "{other} {one}");
        }
        for (one, other) in [
            ("support", "support"),
            ("support", "suppotr"),
            ("support", "suqqort"),
            ("support", "supporting"),
            ("support", "xsupportx"),
        ] {
            assert!(!one_edit_apart(one, other), "{one} {other}");
            assert!(!one_edit_apart(other, one), "{other} {one}");
        }
    }
}
