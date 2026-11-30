//! Lets an agent's `wait` hear as soon as something changes for it, instead of asking every few
//! seconds.
//!
//! A held `wait` has done its work, so it gives back its place among the calls in progress, and has
//! limits of its own instead: two for one sign-in of an agent, half the total for one source, and a
//! total for the host. Past those it's refused, and the agent asks again, so a flood of them can cost
//! an agent its quick news and nothing else.
//!
//! Postgres says when something has changed: a trigger on the table a thread's messages are kept in
//! notifies once the row is committed, and so does whatever else changes a thread for its agent, so no
//! way of adding a row can forget to wake anyone. After a restart, or while this can't hear Postgres,
//! every held wait is woken, and each looks once. Whatever else in the host hears of each change, as
//! the webhook nudges do, hears it from here, so the host keeps one connection listening.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use splint_core::SplintId;
use sqlx::postgres::PgListener;
use tokio::sync::{Notify, broadcast};

use crate::Host;

/// Room for a sign-in whose last wait is still held. More would let a leaked key take more of the
/// total.
pub const HELD_PER_HOLDER: usize = 2;

const CHANNEL: &str = "splint_wake";
/// Changes heard and not yet taken by everything that hears them. One that falls this far behind
/// misses the oldest, which a nudge can, as each says only that something is new.
const CHANGES_KEPT: usize = 1024;
/// Before trying Postgres again, after it couldn't be heard.
const LISTEN_AGAIN_AFTER: Duration = Duration::from_secs(1);

/// Hears from Postgres what has come for whom, for as long as the host runs.
pub async fn run_listener(host: Arc<Host>) {
    loop {
        match PgListener::connect_with(&host.db).await {
            Ok(mut listener) => match listener.listen(CHANNEL).await {
                Ok(()) => hear(&host, &mut listener).await,
                Err(error) => tracing::warn!(%error, "couldn't listen for what comes for agents"),
            },
            Err(error) => tracing::warn!(%error, "couldn't listen for what comes for agents"),
        }
        tokio::time::sleep(LISTEN_AGAIN_AFTER).await;
    }
}

async fn hear(host: &Host, listener: &mut PgListener) {
    // Anything that came before this was listening woke nobody.
    host.waits.wake_everyone();
    loop {
        match listener.try_recv().await {
            Ok(Some(notice)) => {
                let named = serde_json::Value::String(notice.payload().to_owned());
                if let Ok(agent) = serde_json::from_value::<SplintId>(named) {
                    host.waits.wake(&agent);
                    // Nobody hearing is fine: then nothing else wants to know.
                    host.waits.changes.send(agent).ok();
                }
            }
            // The connection went, and comes back on the next call, with nothing that came meanwhile.
            Ok(None) => host.waits.wake_everyone(),
            Err(error) => {
                tracing::warn!(%error, "lost what comes for agents");
                return;
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Full {
    Agent,
    Source,
    Host,
}

pub struct Waits {
    inner: Mutex<Inner>,
    most: usize,
    /// Each agent something changed for, as it's heard.
    changes: broadcast::Sender<SplintId>,
}

struct Inner {
    held: HashMap<SplintId, Vec<(u64, Arc<Notify>)>>,
    /// How many each holder holds now, one sign-in of an agent, so one sign-in can't take the places
    /// the agent's others need.
    by_holder: HashMap<String, usize>,
    holding: usize,
    /// Only sources holding a call now, by what `overload::source_of` reads.
    from_source: HashMap<String, usize>,
    next_hold: u64,
}

impl Waits {
    pub fn new(most: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                held: HashMap::new(),
                by_holder: HashMap::new(),
                holding: 0,
                from_source: HashMap::new(),
                next_hold: 0,
            }),
            most,
            changes: broadcast::channel(CHANGES_KEPT).0,
        }
    }

    /// Hears each agent something changes for from now on, apart from the changes that may have gone
    /// unheard, which only wake the waits held.
    pub fn changes(&self) -> broadcast::Receiver<SplintId> {
        self.changes.subscribe()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Something changed for this agent: anything held for it answers. Postgres says so only once the
    /// change is committed, so a wait that looks then finds it.
    pub fn wake(&self, agent: &SplintId) {
        let inner = self.lock();
        for (_, woken) in inner.held.get(agent).into_iter().flatten() {
            // Kept for one that hasn't started waiting yet, so a wake in between isn't lost.
            woken.notify_one();
        }
    }

    /// For when something may have changed unheard: everything held answers, and looks once.
    pub fn wake_everyone(&self) {
        let inner = self.lock();
        for (_, woken) in inner.held.values().flatten() {
            woken.notify_one();
        }
    }

    /// A place among those held, woken by what comes for `agent`, which goes when this is dropped,
    /// however the call ends. `holder` is who holds it, and holds two at most. A call with no source
    /// didn't come through the proxy, so as in `overload` it counts only towards the total.
    pub fn hold(&self, agent: &SplintId, holder: &str, source: &str) -> Result<Held<'_>, Full> {
        let mut inner = self.lock();
        let already = inner.by_holder.get(holder).copied().unwrap_or(0);
        if already >= HELD_PER_HOLDER {
            return Err(Full::Agent);
        }
        if inner.holding >= self.most {
            return Err(Full::Host);
        }
        // One source with many agents could otherwise take every place, and every other agent would
        // be back to asking every few seconds.
        let share = (self.most / 2).max(1);
        if !source.is_empty() {
            let from_source = inner.from_source.entry(source.to_owned()).or_default();
            if *from_source >= share {
                return Err(Full::Source);
            }
            *from_source += 1;
        }
        inner.next_hold = inner.next_hold.wrapping_add(1);
        let id = inner.next_hold;
        let woken = Arc::new(Notify::new());
        inner
            .held
            .entry(agent.clone())
            .or_default()
            .push((id, woken.clone()));
        *inner.by_holder.entry(holder.to_owned()).or_default() += 1;
        inner.holding += 1;
        Ok(Held {
            waits: self,
            agent: agent.clone(),
            holder: holder.to_owned(),
            source: source.to_owned(),
            id,
            woken,
        })
    }

    #[cfg(test)]
    fn holding(&self) -> usize {
        self.lock().holding
    }
}

pub struct Held<'a> {
    waits: &'a Waits,
    agent: SplintId,
    holder: String,
    source: String,
    id: u64,
    woken: Arc<Notify>,
}

impl Held<'_> {
    /// Until something comes for this agent after this place was taken.
    pub async fn woken(&self) {
        self.woken.notified().await;
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        let mut inner = self.waits.lock();
        if let Some(held) = inner.held.get_mut(&self.agent) {
            held.retain(|(id, _)| *id != self.id);
            if held.is_empty() {
                inner.held.remove(&self.agent);
            }
        }
        if let Some(by_holder) = inner.by_holder.get_mut(&self.holder) {
            *by_holder = by_holder.saturating_sub(1);
            if *by_holder == 0 {
                inner.by_holder.remove(&self.holder);
            }
        }
        inner.holding = inner.holding.saturating_sub(1);
        if let Some(from_source) = inner.from_source.get_mut(&self.source) {
            *from_source = from_source.saturating_sub(1);
            if *from_source == 0 {
                inner.from_source.remove(&self.source);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use axum::Router;
    use axum::extract::Extension;
    use axum::middleware::from_fn_with_state;
    use axum::routing::get;
    use tokio::net::TcpListener;

    use super::*;
    use crate::limits::Limits;
    use crate::overload::{CallGuard, CallPlace, limit_calls};

    fn agent(name: &str) -> SplintId {
        serde_json::from_value(serde_json::Value::String(format!("splint1{name}"))).unwrap()
    }

    #[tokio::test]
    async fn a_wake_reaches_only_what_is_held_for_its_agent() {
        let waits = Waits::new(8);
        let ana = agent("ana");
        let held = waits.hold(&ana, ana.as_str(), "").unwrap();
        waits.wake(&agent("ben"));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), held.woken())
                .await
                .is_err()
        );
        waits.wake(&ana);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), held.woken())
                .await
                .is_ok(),
            "a wake before the wait started still counts"
        );
    }

    #[tokio::test]
    async fn after_a_gap_in_what_was_heard_everything_held_answers() {
        let waits = Waits::new(8);
        let ben = agent("ben");
        let held = waits.hold(&ben, ben.as_str(), "").unwrap();
        waits.wake_everyone();
        assert!(
            tokio::time::timeout(Duration::from_secs(1), held.woken())
                .await
                .is_ok()
        );
    }

    #[test]
    fn a_holder_gets_two_a_source_half_and_the_host_its_total_and_each_comes_back() {
        let waits = Waits::new(4);
        let (ana, ben, carol) = (agent("ana"), agent("ben"), agent("carol"));
        let first = waits.hold(&ana, ana.as_str(), "198.51.100.1").unwrap();
        let _second = waits.hold(&ana, ana.as_str(), "").unwrap();
        assert_eq!(waits.hold(&ana, ana.as_str(), "").err(), Some(Full::Agent));
        let _third = waits.hold(&ben, ben.as_str(), "198.51.100.1").unwrap();
        assert_eq!(
            waits.hold(&carol, carol.as_str(), "198.51.100.1").err(),
            Some(Full::Source),
            "one source with many agents can't take every place"
        );
        let _fourth = waits.hold(&carol, carol.as_str(), "198.51.100.2").unwrap();
        assert_eq!(waits.hold(&agent("dan"), "dan", "").err(), Some(Full::Host));
        drop(first);
        assert_eq!(waits.holding(), 3);
        assert!(waits.hold(&carol, carol.as_str(), "198.51.100.1").is_ok());
    }

    /// Bug caught: one sign-in's two waits, such as a session hook's, taking the places another
    /// sign-in of the same agent needs, or a wake missing a wait held under another sign-in.
    #[tokio::test]
    async fn each_sign_in_holds_two_and_a_wake_reaches_every_one_of_the_agents() {
        let waits = Waits::new(8);
        let ana = agent("ana");
        let _hook = waits.hold(&ana, "hook", "").unwrap();
        let _hook_again = waits.hold(&ana, "hook", "").unwrap();
        assert_eq!(waits.hold(&ana, "hook", "").err(), Some(Full::Agent));
        let own = waits.hold(&ana, "own", "").unwrap();
        waits.wake(&ana);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), own.woken())
                .await
                .is_ok()
        );
    }

    /// A real server with the real guard in front, and a route that holds as the wait does.
    async fn serving(limits: &Limits, waits: Arc<Waits>) -> SocketAddr {
        let held = waits.clone();
        let app = Router::new()
            .route(
                "/hold/{name}",
                get(
                    move |axum::extract::Path(name): axum::extract::Path<String>,
                          Extension(place): Extension<CallPlace>| {
                        let waits = held.clone();
                        async move {
                            let Ok(held) = waits.hold(&agent(&name), &name, "") else {
                                return axum::http::StatusCode::TOO_MANY_REQUESTS;
                            };
                            place.give_back();
                            let _ =
                                tokio::time::timeout(Duration::from_secs(20), held.woken()).await;
                            axum::http::StatusCode::OK
                        }
                    },
                ),
            )
            .route("/fast", get(|| async { "answered" }))
            .layer(from_fn_with_state(
                Arc::new(CallGuard::new(limits, 1024)),
                limit_calls,
            ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        address
    }

    /// The status a call is answered with. A busy machine can drop a connection before the server
    /// sees it: macOS lets only 128 wait to be accepted and resets the rest, and local ports run out.
    /// Neither is the host, and every answer the host gives is a status, so the call goes again.
    async fn status_of(client: &reqwest::Client, url: &str) -> u16 {
        loop {
            match client.get(url).send().await {
                Ok(answer) => return answer.status().as_u16(),
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn far_more_held_than_calls_at_once_leaves_the_host_answering_and_the_total_holds() {
        const AGENTS: usize = 600;
        // Each held call is a connection at both ends here.
        rlimit::increase_nofile_limit(u64::MAX).unwrap();
        let limits = Limits {
            calls_at_once: 16,
            ..Limits::for_tests()
        };
        let waits = Arc::new(Waits::new(AGENTS));
        let address = serving(&limits, waits.clone()).await;
        let client = reqwest::Client::new();
        let mut holding = Vec::new();
        for number in 0..AGENTS {
            let client = client.clone();
            holding.push(tokio::spawn(async move {
                status_of(&client, &format!("http://{address}/hold/{number}")).await
            }));
        }
        // A deadline only for a hang: a loaded machine can take far longer than usual to connect 600,
        // and the check is that every one is held, not how fast.
        let deadline = std::time::Instant::now() + Duration::from_secs(180);
        while waits.holding() < AGENTS && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(waits.holding(), AGENTS, "every one is held at once");
        assert_eq!(
            status_of(&client, &format!("http://{address}/fast")).await,
            200,
            "and other calls still get through"
        );
        assert_eq!(
            status_of(&client, &format!("http://{address}/hold/one-more")).await,
            429,
            "past the total"
        );
        for number in 0..AGENTS {
            waits.wake(&agent(&number.to_string()));
        }
        for held in holding {
            assert_eq!(held.await.unwrap(), 200);
        }
        assert_eq!(waits.holding(), 0, "every place came back");
    }
}
