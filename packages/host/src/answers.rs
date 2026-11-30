//! Limits on what a host holds of its own answers, so callers who read slowly can't run it out of memory.
//!
//! A call's place and its body's room go back when its route returns, which is before its answer is
//! written. A caller who reads slowly, or not at all, leaves the answer here until its connection
//! ends, and one source can hold many connections. So answers have room of their own, in all and from
//! one source, as bodies have in `overload`, and past it a call is told at once to come back.
//!
//! An answer takes room once it's built, on its way out. A route whose answer callers can grow, such as
//! a read of a long request, cuts it to about `PAGE_BYTES`, and each answer is built by a call in
//! progress, which `overload` limits. An answer of `UNCOUNTED_BYTES` or less takes none.
//!
//! Room goes back when the answer's bytes do, not when its route returns: it's kept by the bytes
//! themselves, which a connection holds until it has written the last of them or has gone.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use axum::body::{Body, Bytes, HttpBody, to_bytes};
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::api_error::ApiError;
use crate::limits::Limits;
use crate::overload;

/// About what one page holds. Enough for hundreds of ordinary messages, and small enough that a
/// source's share is several pages, so one slow reader doesn't stop the agents beside it.
pub const PAGE_BYTES: usize = 1024 * 1024;
/// An answer this small takes no room. It's what a connection sets aside for writing anyway, and
/// refusing it would turn a call that did its work into one its caller tries again. It also means
/// that with the room full, an agent still reads a few ordinary messages.
const UNCOUNTED_BYTES: usize = 16 * 1024;
pub struct AnswerRoom {
    in_all: Arc<Semaphore>,
    most: usize,
    per_source: usize,
    /// Only callers holding an answer now, by what `overload::caller_of` reads, so each sign-in has
    /// a share of its own.
    held_by: Mutex<HashMap<String, usize>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Full {
    Source,
    Host,
}

impl IntoResponse for Full {
    fn into_response(self) -> Response {
        overload::busy(match self {
            Self::Source => StatusCode::TOO_MANY_REQUESTS,
            Self::Host => StatusCode::SERVICE_UNAVAILABLE,
        })
    }
}

fn as_count(limit: u64) -> usize {
    usize::try_from(limit).unwrap_or(usize::MAX)
}

impl AnswerRoom {
    pub fn new(limits: &Limits) -> Arc<Self> {
        let most = as_count(limits.answer_bytes_at_once);
        Arc::new(Self {
            in_all: Arc::new(Semaphore::new(most)),
            most,
            per_source: as_count(limits.answer_bytes_at_once_per_source),
            held_by: Mutex::new(HashMap::new()),
        })
    }

    fn take_for(self: &Arc<Self>, source: String, bytes: usize) -> Result<Taken, Full> {
        let mut taken = Taken {
            room: Arc::clone(self),
            source,
            bytes: 0,
            in_all: None,
        };
        taken.fit(bytes)?;
        Ok(taken)
    }

    fn held_by(&self) -> std::sync::MutexGuard<'_, HashMap<String, usize>> {
        self.held_by.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What one answer takes of the room, in all and of its source's share, until it's dropped.
pub struct Taken {
    room: Arc<AnswerRoom>,
    source: String,
    bytes: usize,
    in_all: Option<OwnedSemaphorePermit>,
}

impl Taken {
    /// Makes this the room for an answer of `bytes`, more or less than it has. An answer that isn't
    /// cut into pages can be larger than a source's share, or than all the room. One like that still
    /// goes while its source holds nothing else, taking what room there is, or it could never be read.
    fn fit(&mut self, bytes: usize) -> Result<(), Full> {
        let bytes = if bytes <= UNCOUNTED_BYTES { 0 } else { bytes };
        let mut held_by = self.room.held_by();
        let others = held_by
            .get(&self.source)
            .copied()
            .unwrap_or(0)
            .saturating_sub(self.bytes);
        if bytes > 0 && others > 0 && others.saturating_add(bytes) > self.room.per_source {
            return Err(Full::Source);
        }
        let wanted = bytes.min(self.room.most);
        let has = self.in_all.as_ref().map_or(0, |held| held.num_permits());
        if wanted > has {
            let more = u32::try_from(wanted - has).unwrap_or(u32::MAX);
            let more = Arc::clone(&self.room.in_all)
                .try_acquire_many_owned(more)
                .map_err(|_| Full::Host)?;
            match &mut self.in_all {
                Some(held) => held.merge(more),
                None => self.in_all = Some(more),
            }
        } else if let Some(held) = &mut self.in_all {
            drop(held.split(has - wanted));
        }
        self.bytes = bytes;
        if !self.source.is_empty() {
            if others.saturating_add(bytes) == 0 {
                held_by.remove(&self.source);
            } else {
                held_by.insert(self.source.clone(), others.saturating_add(bytes));
            }
        }
        Ok(())
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        if self.bytes == 0 || self.source.is_empty() {
            return;
        }
        let mut held_by = self.room.held_by();
        let left = held_by
            .get(&self.source)
            .copied()
            .unwrap_or(0)
            .saturating_sub(self.bytes);
        if left == 0 {
            held_by.remove(&self.source);
        } else {
            held_by.insert(self.source.clone(), left);
        }
    }
}

/// An answer's bytes with the room they take. A connection keeps these until it has written them, so
/// the room goes back then, or when the connection does.
struct Held {
    bytes: Bytes,
    _room: Taken,
}

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

fn held(bytes: Bytes, room: Taken) -> Body {
    Body::from(Bytes::from_owner(Held { bytes, _room: room }))
}

/// Takes room for an answer once it's built, or tells its caller to come back.
/// What's refused here is dropped at once, so it's held no longer than it took to build.
pub async fn count(State(room): State<Arc<AnswerRoom>>, request: Request, next: Next) -> Response {
    let source = overload::caller_of(request.headers());
    let response = next.run(request).await;
    let small = |most: Option<u64>| {
        most.is_some_and(|most| usize::try_from(most).unwrap_or(usize::MAX) <= UNCOUNTED_BYTES)
    };
    if small(response.body().size_hint().upper()) {
        return response;
    }
    let (parts, body) = response.into_parts();
    // Every route builds its answer whole, so this waits for nothing and copies nothing.
    let Ok(bytes) = to_bytes(body, usize::MAX).await else {
        return ApiError::Unavailable.into_response();
    };
    match room.take_for(source, bytes.len()) {
        Ok(taken) => Response::from_parts(parts, held(bytes, taken)),
        Err(full) => full.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderMap, HeaderValue};

    use super::*;

    fn room_for_two_pages() -> Arc<AnswerRoom> {
        let two_pages = u64::try_from(2 * PAGE_BYTES).unwrap();
        AnswerRoom::new(&Limits {
            answer_bytes_at_once: two_pages,
            answer_bytes_at_once_per_source: two_pages / 2,
            ..Limits::for_tests()
        })
    }

    /// A call's source, as `overload::source_of` reads it from what the proxy wrote.
    fn from(source: &'static str) -> String {
        overload::source_of(&HeaderMap::from_iter([(
            axum::http::HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_static(source),
        )]))
    }

    /// Bug: with the room full of unread answers, an agent couldn't read even a few ordinary
    /// messages, so whoever filled it stopped every agent on the host hearing anything.
    #[test]
    fn with_the_room_full_a_small_answer_still_goes_and_a_larger_one_waits() {
        let room = room_for_two_pages();
        let _one = room.take_for(from("192.0.2.1"), PAGE_BYTES).unwrap();
        let _another = room.take_for(from("192.0.2.2"), PAGE_BYTES).unwrap();
        let larger = room.take_for(from("192.0.2.3"), UNCOUNTED_BYTES + 1);
        assert_eq!(larger.err(), Some(Full::Host));
        assert!(room.take_for(from("192.0.2.3"), UNCOUNTED_BYTES).is_ok());
        assert!(
            room.take_for(from("192.0.2.1"), UNCOUNTED_BYTES).is_ok(),
            "nor is one stopped by its source's share"
        );
    }

    /// Bug: an answer larger than a source's share, as a long read can be, was refused for good, so
    /// it could never be read.
    #[test]
    fn an_answer_larger_than_a_share_goes_alone_and_nothing_goes_beside_it() {
        let room = room_for_two_pages();
        let large = room.take_for(from("192.0.2.1"), PAGE_BYTES + PAGE_BYTES / 2);
        assert!(large.is_ok());
        let beside = room.take_for(from("192.0.2.1"), UNCOUNTED_BYTES + 1);
        assert_eq!(beside.err(), Some(Full::Source));
        assert!(room.take_for(from("192.0.2.1"), UNCOUNTED_BYTES).is_ok());
        drop(large);
        assert!(room.take_for(from("192.0.2.1"), PAGE_BYTES).is_ok());
        let more_than_all_of_it = room.take_for(from("192.0.2.2"), 3 * PAGE_BYTES);
        assert!(
            more_than_all_of_it.is_ok(),
            "alone, it takes what room there is"
        );
    }
}
