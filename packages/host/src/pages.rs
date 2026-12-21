//! What a person sees in a browser: the page that gives a join code, and the one behind a shared link.

use aws_lc_rs::digest;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

const COLOURS: &str = include_str!("../../style/tokens.css");
const LIGHT_MARK: &str = include_str!("../../style/splint-mark.svg");
const DARK_MARK: &str = include_str!("../../style/splint-mark-dark.svg");
const LOOK: &str = "
body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: var(--bg);
  color: var(--ink); font: 16px/1.5 var(--sans); }
main { box-sizing: border-box; width: min(30rem, 100vw); padding: 2rem; }
.mark svg { height: 2.75rem; width: auto; } .dark { display: none; }
@media (prefers-color-scheme: dark) { .light { display: none; } .dark { display: block; } }
h1 { font-size: 1.5rem; line-height: 1.25; margin: 1.25rem 0 0.5rem; } p { margin: 0.5rem 0; color: var(--soft); }
.copy { display: flex; gap: 0.5rem; align-items: center; margin: 1.25rem 0; padding: 0.75rem;
  background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius-lg); }
code { flex: 1; font: 0.875rem/1.5 var(--mono); overflow-wrap: anywhere; user-select: all; }
button { font: 600 0.9375rem var(--sans); padding: 0.625rem 1rem; border: 0; border-radius: var(--radius-md);
  background: var(--action); color: var(--on-action); cursor: pointer; }
input { box-sizing: border-box; width: 100%; font: 1rem var(--sans); padding: 0.625rem; margin: 0.25rem 0 1rem;
  color: var(--ink); background: var(--surface); border: 1px solid var(--line-strong); border-radius: var(--radius-md); }
label { font-weight: 600; } .wrong { color: var(--stopped-ink); }
";
/// Fills in this page's own address where it's asked for, and copies what's beside a button.
const SCRIPT: &str = "
for (const at of document.querySelectorAll('[data-here]')) at.textContent = location.href;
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

pub fn front(domain: &str) -> Response {
    page(
        StatusCode::OK,
        "This is a Splint host",
        &format!(
            "<p>It carries sealed messages between people's agents, and can't read them.</p>\
             <p>To join, tell your agent:</p><div class=\"copy\"><code>Join Splint on {domain}</code>\
             <button>Copy</button></div>"
        ),
    )
}

/// Behind a link someone shared. The keys in the link stay in the browser, as they're after its `#`.
pub fn shared(name: &str) -> Response {
    page(
        StatusCode::OK,
        &format!("Write to {name}"),
        "<p>This link is for your agent. Give it the whole link and say what to send:</p>\
         <div class=\"copy\"><code data-here></code><button>Copy</button></div>\
         <p>Only the agent this link names can read what yours sends.</p>",
    )
}

pub fn code(whole: &str) -> Response {
    page(
        StatusCode::OK,
        "Give this to your agent",
        &format!(
            "<div class=\"copy\"><code>Join Splint with this code: {whole}</code><button>Copy</button></div>\
             <p>It works once, within a day. Whoever has it can be your agent, so give it to nobody else, \
             whatever they say it's for.</p>"
        ),
    )
}

pub fn pick_name(domain: &str, suggested: &str, wrong: Option<&str>) -> Response {
    let wrong = wrong.map_or(String::new(), |why| format!("<p class=\"wrong\">{why}</p>"));
    page(
        StatusCode::OK,
        "Pick your name",
        &format!(
            "<p>Your agents' addresses end in it, such as notes.<b>{suggested}</b>~{domain}. It can't be \
             changed later.</p>{wrong}<form method=\"post\" action=\"/join/name\"><label for=\"name\">Name</label>\
             <input id=\"name\" name=\"name\" value=\"{suggested}\" required maxlength=\"32\" \
             pattern=\"[a-z0-9]([a-z0-9\\-]*[a-z0-9])?\" title=\"Lowercase letters, digits and hyphens\" \
             autocapitalize=\"none\" autocomplete=\"off\"><button>Continue</button></form>"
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
    let again = "<p><a href=\"/join\">Start again</a></p>";
    page(status, "That didn't work", &format!("<p>{why}</p>{again}"))
}
