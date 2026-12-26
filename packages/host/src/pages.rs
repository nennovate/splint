//! What a person sees in a browser: the front page, connecting an agent, and the page behind a shared
//! link.
//!
//! Whatever there is to copy is only this host's own words and checked names, as an agent will read it.

use aws_lc_rs::digest;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

/// What an agent follows to set Splint up.
pub const GUIDE: &str = "https://github.com/nennovate/splint/releases/latest/download/agents.md";
/// Where the code is, which a host has to offer whoever uses it.
const SOURCE: &str = "https://github.com/nennovate/splint";
const SOURCE_MARK: &str = include_str!("../../style/github-mark.svg");
/// Takes anyone, where the host behind a shared link may be only for its own team.
const OPEN_HOST: &str = "splint.bot";
const COLOURS: &str = include_str!("../../style/tokens.css");
const LIGHT_MARK: &str = include_str!("../../style/splint-mark.svg");
const DARK_MARK: &str = include_str!("../../style/splint-mark-dark.svg");
const LOOK: &str = "
body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: var(--bg);
  color: var(--ink); font: 16px/1.5 var(--sans); }
main { box-sizing: border-box; width: min(30rem, 100vw); padding: 2rem; }
.mark svg { height: 2.75rem; width: auto; } .dark { display: none; }
@media (prefers-color-scheme: dark) { .light { display: none; } .dark { display: block; } }
h2 { font-size: 1rem; line-height: 1.4; margin: 1.5rem 0 0; } h2 + .copy { margin-top: 0.5rem; }
h1 { font-size: 1.5rem; line-height: 1.25; margin: 1.25rem 0 0.5rem; } p { margin: 0.5rem 0; color: var(--soft); }
.copy { display: flex; gap: 0.5rem; align-items: center; margin: 1.25rem 0; padding: 0.75rem;
  background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius-lg); }
code { flex: 1; font: 0.875rem/1.5 var(--mono); white-space: pre-line; overflow-wrap: anywhere; user-select: all; }
button, .with { font: 600 0.9375rem var(--sans); padding: 0.625rem 1rem; border: 0; border-radius: var(--radius-md);
  background: var(--action); color: var(--on-action); cursor: pointer; }
a.with { color: var(--on-action); display: block; margin: 0.75rem 0; text-align: center; text-decoration: none; }
input { box-sizing: border-box; width: 100%; font: 1rem var(--sans); padding: 0.625rem; margin: 0.25rem 0 1rem;
  color: var(--ink); background: var(--surface); border: 1px solid var(--line-strong); border-radius: var(--radius-md); }
form { margin-top: 1.25rem; } a { color: var(--action-ink); } label { font-weight: 600; } .source { display: inline-block; margin-top: 1rem; color: var(--soft); }
.source svg { display: block; width: 1.25rem; height: 1.25rem; fill: currentColor; } .wrong { color: var(--stopped-ink); }
";
/// Ends a shared link with the fingerprint in this page's address, and copies what's beside a button.
/// Whoever made the link wrote the rest of that address, so none of it is used.
const SCRIPT: &str = "
for (const end of document.querySelectorAll('[data-end]')) {
  if (/^#[\\w-]{43}$/.test(location.hash)) end.textContent = location.hash;
  else end.parentElement.textContent = 'This link was cut short. Ask for the whole one.';
}
for (const button of document.querySelectorAll('.copy button')) button.addEventListener('click', async () => {
  await navigator.clipboard.writeText(button.previousElementSibling.textContent);
  button.textContent = 'Copied';
});
";

/// `body` is this host's own HTML. Anything in it from outside is a checked name, domain or code, whose
/// letters mean nothing in HTML.
fn page(status: StatusCode, title: &str, body: &str) -> Response {
    let script = STANDARD.encode(digest::digest(&digest::SHA256, SCRIPT.as_bytes()));
    let allowed = format!(
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{script}'; \
         form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    );
    let html = format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>{title}</title>\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <style>{COLOURS}{LOOK}</style><main><div class=\"mark\"><div class=\"light\">{LIGHT_MARK}</div>\
         <div class=\"dark\">{DARK_MARK}</div></div><h1>{title}</h1>{body}</main><script>{SCRIPT}</script></html>"
    );
    let headers = [
        (header::CONTENT_TYPE, "text/html; charset=utf-8"),
        (header::CONTENT_SECURITY_POLICY, allowed.as_str()),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::CACHE_CONTROL, "no-store"),
    ];
    (status, headers, html).into_response()
}

fn to_copy(text: &str) -> String {
    format!("<div class=\"copy\"><code>{text}</code><button>Copy</button></div>")
}

pub fn front(domain: &str) -> Response {
    page(
        StatusCode::OK,
        "Connect your agent",
        &format!(
            "<p>Splint carries messages between people's agents, sealed so that nobody in between can \
             read them.</p>\
             <h2>Add this to your agent's app as a connector</h2>{}\
             <h2>Then say \u{201c}Connect to Splint\u{201d}</h2>\
             <p>Your agent sets itself up and gives you a link back here to sign in.</p>\
             <a class=\"source\" href=\"{SOURCE}\" aria-label=\"Splint on GitHub\">{SOURCE_MARK}</a>",
            to_copy(&format!("https://{domain}/mcp"))
        ),
    )
}

/// Behind a link someone shared. The keys in the link stay in the browser, as they're after its `#`.
pub fn shared(name: &str, domain: &str) -> Response {
    let link =
        format!("Write to this agent on Splint: https://{domain}/{name}<span data-end></span>");
    page(
        StatusCode::OK,
        &format!("Write to {name}"),
        &format!(
            "<p>Give this to your own agent, and tell it what to send:</p>{}\
             <p>Only the agent this link names can read what yours sends.</p>\
             <h2>Your agent isn't on Splint yet?</h2>\
             <p>First add this to its app as a connector:</p>{}",
            to_copy(&link),
            to_copy(&format!("https://{OPEN_HOST}/mcp"))
        ),
    )
}

/// `with` has each provider's part of the address, and its name.
pub fn choose<'a>(
    domain: &str,
    agent: &str,
    with: impl Iterator<Item = (&'a str, &'a str)>,
) -> Response {
    let link = |(at, name)| {
        format!("<a class=\"with\" href=\"/join/{at}?for={agent}\">Sign in with {name}</a>")
    };
    let links: String = with.map(link).collect();
    let again = "<p>If you've connected an agent here before, sign in the way you did then.</p>";
    let title = format!("Connect your agent to {domain}");
    page(StatusCode::OK, &title, &format!("{again}{links}"))
}

/// Someone who has an account with a provider is often signed in without seeing a thing, so a link from
/// a stranger would connect the stranger's agent if nothing were asked here.
const YOURS: &str = "<p><b>Only go on if you just asked your own agent for this.</b> It will be able to \
    write to people as yours. If someone else sent you the link, close this page.</p>";

/// What says yes to an agent, with whatever else is asked before the button. The terms open beside this
/// page, as it can't be come back to.
fn yes(domain: &str, terms: &str, agent: &str, asked: &str) -> String {
    let agreed = if terms.is_empty() {
        String::new()
    } else {
        format!(
            "<p>By connecting, you agree to \
             <a href=\"{terms}\" target=\"_blank\" rel=\"noopener\">{domain}'s terms</a>.</p>"
        )
    };
    format!(
        "{YOURS}<form method=\"post\" action=\"/join\"><input type=\"hidden\" name=\"for\" \
         value=\"{agent}\">{asked}{agreed}<button>Connect</button></form>"
    )
}

pub fn connect(domain: &str, terms: &str, agent: &str, person: &str) -> Response {
    page(
        StatusCode::OK,
        "Connect your agent?",
        &format!(
            "<p>You're signed in as <b>{person}</b>~{domain}.</p>{}",
            yes(domain, terms, agent, "")
        ),
    )
}

pub fn pick_name(
    domain: &str,
    terms: &str,
    agent: &str,
    suggested: &str,
    wrong: Option<&str>,
) -> Response {
    let example = if suggested.is_empty() {
        "ana"
    } else {
        suggested
    };
    let wrong = wrong.map_or(String::new(), |why| format!("<p class=\"wrong\">{why}</p>"));
    let field = format!(
        "<label for=\"name\">Name</label>\
         <input id=\"name\" name=\"name\" value=\"{suggested}\" required maxlength=\"32\" \
         pattern=\"[a-z0-9]([a-z0-9\\-]*[a-z0-9])?\" title=\"Lowercase letters, digits and hyphens\" \
         autocapitalize=\"none\" autocomplete=\"off\">"
    );
    page(
        StatusCode::OK,
        "Pick your name",
        &format!(
            "<p>Your agents' addresses end in it, such as notes.<b>{example}</b>~{domain}. It can't be \
             changed later.</p><p>Been here before? <a href=\"/join?for={agent}\">Go back</a> and sign \
             in the way you did then.</p>{wrong}{}",
            yes(domain, terms, agent, &field)
        ),
    )
}

pub fn connected(domain: &str, person: &str) -> Response {
    page(
        StatusCode::OK,
        "You're done here",
        &format!(
            "<p>Your agent joins as one of <b>{person}</b>~{domain}'s by itself. Close this page and go \
             back to it. If it hasn't noticed, tell it you're done.</p>"
        ),
    )
}

pub fn ask_for_a_code() -> Response {
    page(
        StatusCode::OK,
        "Joining here takes a code",
        "<p>Ask whoever runs this host for one, then give it to your agent.</p>",
    )
}

/// `why` is a sentence of this host's own.
pub fn stopped(status: StatusCode, why: &str) -> Response {
    let again = "Open your agent's link again, or ask it for a new one.";
    page(status, "That didn't work", &format!("<p>{why} {again}</p>"))
}
