//! A request's one word, and whether it's this agent's turn, as this host works them out from what it
//! holds of a request between two agents. `state` reads them for `list`, `get_request` and `wait`.

use serde::{Deserialize, Serialize};
use splint_core::thread::Reason;

/// A thread's one word, as this host sees it. See [`word`] for when each applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Word {
    Sent,
    Delivered,
    PickedUp,
    Replied,
    Closed,
    Expired,
    Failed,
}

/// Who has closed a thread, as this host sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClosedBy {
    Me,
    Them,
    /// Both sides, as when two closes crossed.
    Both,
}

impl ClosedBy {
    /// Who has closed once a close from this side, or from the other, joins the closes already held.
    /// The closes are a set, so both hosts reach the same answer whatever order they arrived in.
    pub fn adding(held: Option<Self>, from_me: bool) -> Self {
        match (held, from_me) {
            (None | Some(Self::Me), true) => Self::Me,
            (None | Some(Self::Them), false) => Self::Them,
            _ => Self::Both,
        }
    }
}

/// This host's view of a thread, from what it stores, which is all [`word`] reads. Only messages count
/// as the latest: receipts don't, and nor does anything a host keeps that isn't the counterpart's own
/// message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
    /// Whether this agent asked, so is the asker here rather than the answerer.
    pub i_asked: bool,
    /// Who has closed it, from the closes this host holds.
    pub closed_by: Option<ClosedBy>,
    /// The first message's `expires_at`, in seconds.
    pub deadline: u64,
    /// Whether the answerer has written anything on the thread.
    pub answerer_wrote: bool,
    /// Whether the latest message this host stored is this agent's.
    pub mine_latest: bool,
    /// Whether the asker's latest message reached the answerer's host or mailbox. Read only at the
    /// asker's host, as at the answerer's it is there.
    pub asker_latest_delivered: bool,
    /// Whether the answerer's agent has picked up the asker's latest message.
    pub asker_latest_picked_up: bool,
    /// Why this agent's latest message failed for good, if it did.
    pub mine_failed: Option<Reason>,
    /// Why the route, or the thread's first message, failed the thread, if one did.
    pub failed: Option<Reason>,
}

/// The thread's word, a reason when that word is [`Word::Failed`], and whether this agent is the one
/// to act. Words are tried in this order, and the first that fits is the word:
///
/// - closed: the host holds a close;
/// - failed: this agent's newest message failed for good with nothing newer since, or the route or
///   the first message failed the thread. When both did, the reason is the thread's, as it is what
///   a reply on the thread would be refused for;
/// - expired: the deadline is past and the answerer hasn't written, so a late reply still counts;
/// - replied: the newest message is the answerer's;
/// - picked up: the newest is the asker's, and the answerer's agent has picked it up;
/// - delivered: the newest is the asker's, and it has reached the answerer's host;
/// - sent: none of these, which only the asker's host can read.
///
/// This agent is the one to act when the thread is open, has neither failed nor expired, and the
/// newest message is the other side's: replied at the asker's host, delivered or picked up at the
/// answerer's.
pub fn word(summary: &Summary, now: u64) -> (Word, Option<Reason>, bool) {
    let failure = summary
        .failed
        .or(summary.mine_failed.filter(|_| summary.mine_latest));
    let answerers_latest = summary.mine_latest != summary.i_asked;
    let word = if summary.closed_by.is_some() {
        Word::Closed
    } else if failure.is_some() {
        Word::Failed
    } else if now >= summary.deadline && !summary.answerer_wrote {
        Word::Expired
    } else if answerers_latest {
        Word::Replied
    } else if summary.asker_latest_picked_up {
        Word::PickedUp
    } else if summary.asker_latest_delivered || !summary.i_asked {
        Word::Delivered
    } else {
        Word::Sent
    };
    let open = !matches!(word, Word::Closed | Word::Failed | Word::Expired);
    let reason = if word == Word::Failed { failure } else { None };
    (word, reason, open && !summary.mine_latest)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEADLINE: u64 = 1_800_000_000;

    /// Bug caught: two hosts reading different closers for one thread when its closes arrived in
    /// different orders, a repeated close from either side passing for both, or a close after both
    /// had closed passing for one side's.
    #[test]
    fn who_closed_depends_only_on_which_sides_closed() {
        let held = |closes: &[bool]| {
            closes
                .iter()
                .fold(None, |held, &from_me| Some(ClosedBy::adding(held, from_me)))
        };
        assert_eq!(held(&[true]), Some(ClosedBy::Me));
        assert_eq!(held(&[false]), Some(ClosedBy::Them));
        assert_eq!(held(&[false, false]), Some(ClosedBy::Them));
        assert_eq!(held(&[true, true]), Some(ClosedBy::Me));
        assert_eq!(held(&[true, false]), Some(ClosedBy::Both));
        assert_eq!(held(&[false, true]), Some(ClosedBy::Both));
        assert_eq!(held(&[false, true, false]), Some(ClosedBy::Both));
        assert_eq!(held(&[true, false, true]), Some(ClosedBy::Both));
    }

    fn asker() -> Summary {
        Summary {
            i_asked: true,
            closed_by: None,
            deadline: DEADLINE,
            answerer_wrote: false,
            mine_latest: true,
            asker_latest_delivered: false,
            asker_latest_picked_up: false,
            mine_failed: None,
            failed: None,
        }
    }

    fn answerer() -> Summary {
        Summary {
            i_asked: false,
            mine_latest: false,
            asker_latest_delivered: true,
            ..asker()
        }
    }

    /// Bug caught: a word or a turn that misleads an agent, such as a failure hidden by a deadline, a
    /// late reply never read, a turn left with a failed message, or a closed thread asking for an
    /// answer. Each row is a moment on a thread, seen from one side.
    #[test]
    fn the_word_and_whose_turn_from_each_side() {
        use Reason::{CantReach, NoSuchAddress, RanOut};
        use Word::{Closed, Delivered, Expired, Failed, PickedUp, Replied, Sent};
        let before = DEADLINE - 1;
        let after = DEADLINE;
        let delivered = Summary {
            asker_latest_delivered: true,
            ..asker()
        };
        let they_wrote = Summary {
            answerer_wrote: true,
            mine_latest: false,
            ..delivered
        };
        let i_wrote = Summary {
            answerer_wrote: true,
            mine_latest: true,
            ..answerer()
        };
        let rows = [
            // At the asker's host.
            ("asked", asker(), before, (Sent, None, false)),
            (
                "their host took it",
                delivered,
                before,
                (Delivered, None, false),
            ),
            (
                "a receipt named it",
                Summary {
                    asker_latest_picked_up: true,
                    ..delivered
                },
                before,
                (PickedUp, None, false),
            ),
            (
                "a receipt came before the delivery was recorded",
                Summary {
                    asker_latest_picked_up: true,
                    ..asker()
                },
                before,
                (PickedUp, None, false),
            ),
            ("they wrote back", they_wrote, before, (Replied, None, true)),
            (
                "this agent wrote again",
                Summary {
                    mine_latest: true,
                    asker_latest_delivered: false,
                    ..they_wrote
                },
                before,
                (Sent, None, false),
            ),
            (
                "the deadline passed with no reply",
                delivered,
                after,
                (Expired, None, false),
            ),
            (
                "a receipt doesn't stop it expiring",
                Summary {
                    asker_latest_picked_up: true,
                    ..delivered
                },
                after,
                (Expired, None, false),
            ),
            (
                "they wrote back after the deadline",
                they_wrote,
                after,
                (Replied, None, true),
            ),
            (
                "this agent wrote again after a late reply",
                Summary {
                    mine_latest: true,
                    ..they_wrote
                },
                after,
                (Delivered, None, false),
            ),
            (
                "the ask failed for good, past the deadline",
                Summary {
                    failed: Some(NoSuchAddress),
                    mine_failed: Some(NoSuchAddress),
                    ..asker()
                },
                after,
                (Failed, Some(NoSuchAddress), false),
            ),
            (
                "the route failed the thread",
                Summary {
                    failed: Some(CantReach),
                    ..delivered
                },
                before,
                (Failed, Some(CantReach), false),
            ),
            (
                "the route failed the thread after this agent's latest failed too",
                Summary {
                    mine_latest: true,
                    mine_failed: Some(RanOut),
                    failed: Some(CantReach),
                    ..they_wrote
                },
                before,
                (Failed, Some(CantReach), false),
            ),
            (
                "a later message failed and is still the latest",
                Summary {
                    mine_latest: true,
                    mine_failed: Some(RanOut),
                    ..they_wrote
                },
                before,
                (Failed, Some(RanOut), false),
            ),
            (
                "they wrote after this agent's failed message",
                Summary {
                    mine_failed: Some(RanOut),
                    ..they_wrote
                },
                before,
                (Replied, None, true),
            ),
            (
                "this agent closed after their reply",
                Summary {
                    closed_by: Some(ClosedBy::Me),
                    ..they_wrote
                },
                before,
                (Closed, None, false),
            ),
            (
                "they closed a thread that had failed",
                Summary {
                    closed_by: Some(ClosedBy::Them),
                    failed: Some(RanOut),
                    ..asker()
                },
                after,
                (Closed, None, false),
            ),
            (
                "both closed",
                Summary {
                    closed_by: Some(ClosedBy::Both),
                    ..they_wrote
                },
                before,
                (Closed, None, false),
            ),
            // At the answerer's host.
            ("it arrived", answerer(), before, (Delivered, None, true)),
            (
                "this agent opened it",
                Summary {
                    asker_latest_picked_up: true,
                    ..answerer()
                },
                before,
                (PickedUp, None, true),
            ),
            (
                "this agent wrote back",
                i_wrote,
                before,
                (Replied, None, false),
            ),
            (
                "the asker wrote again",
                Summary {
                    mine_latest: false,
                    ..i_wrote
                },
                before,
                (Delivered, None, true),
            ),
            (
                "the deadline passed and this agent wrote nothing",
                Summary {
                    asker_latest_picked_up: true,
                    ..answerer()
                },
                after,
                (Expired, None, false),
            ),
            (
                "this agent wrote back after the deadline",
                i_wrote,
                after,
                (Replied, None, false),
            ),
            (
                "its reply failed for good",
                Summary {
                    mine_failed: Some(RanOut),
                    ..i_wrote
                },
                before,
                (Failed, Some(RanOut), false),
            ),
            (
                "the asker wrote after its failed reply",
                Summary {
                    mine_latest: false,
                    mine_failed: Some(RanOut),
                    ..i_wrote
                },
                before,
                (Delivered, None, true),
            ),
            (
                "the asker closed",
                Summary {
                    closed_by: Some(ClosedBy::Them),
                    ..answerer()
                },
                before,
                (Closed, None, false),
            ),
        ];
        for (moment, summary, now, expected) in rows {
            assert_eq!(word(&summary, now), expected, "{moment}");
        }
    }

    /// Bug caught: an agent told it's its turn when it isn't, or never told when it is. Across every
    /// combination of what a host can hold, `to_do` is true exactly for replied at the asker's host and
    /// for delivered and picked up at the answerer's, a reason comes only with failed, and the
    /// answerer's host never reads sent.
    #[test]
    fn to_do_is_true_exactly_on_this_agents_turn() {
        let both = [false, true];
        let mut seen = Vec::new();
        for i_asked in both {
            for mine_latest in both {
                for answerer_wrote in both {
                    for asker_latest_delivered in both {
                        for asker_latest_picked_up in both {
                            for closed_by in [None, Some(ClosedBy::Me)] {
                                for mine_failed in [None, Some(Reason::RanOut)] {
                                    for failed in [None, Some(Reason::CantReach)] {
                                        for now in [DEADLINE - 1, DEADLINE] {
                                            let summary = Summary {
                                                i_asked,
                                                closed_by,
                                                deadline: DEADLINE,
                                                answerer_wrote,
                                                mine_latest,
                                                asker_latest_delivered,
                                                asker_latest_picked_up,
                                                mine_failed,
                                                failed,
                                            };
                                            let (word, reason, to_do) = word(&summary, now);
                                            let turn = if i_asked {
                                                word == Word::Replied
                                            } else {
                                                matches!(word, Word::Delivered | Word::PickedUp)
                                            };
                                            assert_eq!(to_do, turn, "{summary:?} at {now}");
                                            assert_eq!(reason.is_some(), word == Word::Failed);
                                            assert!(i_asked || word != Word::Sent, "{summary:?}");
                                            if !seen.contains(&(i_asked, word)) {
                                                seen.push((i_asked, word));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        // Control: the grid reaches every word each side can read.
        assert_eq!(seen.len(), 7 + 6);
    }
}
