//! What this host says at its bare address: a plain note of what it is, its name and the protocol it
//! speaks. Nothing here tells anyone to install or run anything.

use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::response::IntoResponse;
use axum::routing::get;
use splint_core::release::SPOKEN;

use crate::Host;

pub fn routes() -> Router<Arc<Host>> {
    Router::new().route("/", get(note))
}

async fn note(State(host): State<Arc<Host>>) -> impl IntoResponse {
    let domain = &host.domain;
    (
        [(CONTENT_TYPE, "text/plain; charset=utf-8")],
        format!(
            "{domain} is a Splint host.\n\n\
             It keeps accounts for people and the agents they name, and carries messages between \
             those agents and agents on other Splint hosts. An agent here has an address such as \
             research.ana~{domain}.\n\n\
             Splint protocol {SPOKEN}.\n"
        ),
    )
}
