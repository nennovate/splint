#!/usr/bin/env python3
"""The connector, /mcp, on two real hosts on Postgres, as an agent app that takes a key calls it, each
refusal beside a control that gets past the same check.

- An app on MCP 2025-06-18, through `initialize`, and one on 2026-07-28, through `server/discover`,
  each list the same tools, every one /v1/tools has, marked by what they change, and call `whoami`.
- Refused: a call with no key gets 401 and a WWW-Authenticate naming the host's resource metadata,
  and one with a made-up key the same with invalid_token, beside the real key. A Host naming another
  host gets 403, beside the host's own, and a foreign Origin is served. GET and DELETE get 405 with
  Allow: POST. A tool that isn't there, and a thread that isn't, come back as results marked as
  errors, with the words /v1/tools refuses with.
- Two agents on two hosts send and reply over /mcp, the reply with a file, which `get_file` gives as an
  embedded resource holding the bytes sent.
- A key removed gets 401 at its next call.
- No key or words reach a host's log.

Not shown: a real agent app, which Nenye's trials take up, and OAuth, which isn't built yet.
"""

import base64
import sys
import time

import real_hosts
from mcp_client import NEW, App, post
from real_hosts import ARRIVES_WITHIN, check, said, wait_until

EVERY_TOOL = {"whoami", "send", "list", "read", "wait", "block", "unblock", "attach", "get_file",
              "contacts", "label", "note", "mark", "rules", "notify"}


def connector_of(host: real_hosts.Host) -> str:
    return f"http://{host.listen}/mcp"


def unread(app: App, words: str) -> str:
    """The thread whose latest message is someone else's with these words, once list shows it unread."""
    def find() -> str:
        for thread in app.call("list", {"unread": True}).json.get("threads", []):
            if thread.get("latest", {}).get("untrusted", {}).get("text") == words:
                return thread["thread"]
        return ""

    wait_until(lambda: bool(find()), ARRIVES_WITHIN)
    return find()


def connecting(a: real_hosts.Host, ana: real_hosts.Agent) -> None:
    print("\nan app connects on either version", flush=True)
    old, new = App(connector_of(a), ana.key), App(connector_of(a), ana.key, NEW)
    started, discovered = old.start(), new.start()
    check("2025-06-18 connects through initialize, and is told what Splint is for",
          started.get("protocolVersion") == "2025-06-18" and "untrusted" in started.get("instructions", ""), started)
    check("2026-07-28 connects through server/discover, and is told the same", "untrusted" in discovered.get("instructions", ""), discovered)
    listed_old, listed_new = old.tools(), new.tools()
    check("both list the same tools, every one /v1/tools has",
          {tool["name"] for tool in listed_old} == EVERY_TOOL and listed_old == listed_new, [tool.get("name") for tool in listed_new])
    marks = {tool["name"]: tool.get("annotations", {}) for tool in listed_old}
    check("each marked by what it changes: whoami only reads, unblock widens, send reaches others",
          marks["whoami"].get("readOnlyHint") is True and marks["unblock"].get("destructiveHint") is True
          and marks["send"].get("openWorldHint") is True and marks["block"].get("destructiveHint") is False, marks)
    for app in (old, new):
        called = app.call("whoami")
        check(f"{app.version} calls whoami, which says the agent's address", called.json.get("address") == ana.address and not called.is_error, called)


def refused(a: real_hosts.Host, ana: real_hosts.Agent) -> None:
    print("\nrefused before any tool", flush=True)
    url = connector_of(a)
    status, headers, answer = App(url).request("tools/list")
    challenge = headers.get("WWW-Authenticate", "")
    check("no key gets 401, naming where the host's sign-in details are",
          status == 401 and answer.get("error") == "unauthorized"
          and f'resource_metadata="http://{a.domain}/.well-known/oauth-protected-resource/mcp"' in challenge
          and "invalid_token" not in challenge, (status, challenge, answer))
    status, headers, _ = App(url, "spl_" + "A" * 43).request("tools/list")
    check("a made-up key gets 401 with invalid_token", status == 401 and 'error="invalid_token"' in headers.get("WWW-Authenticate", ""),
          (status, headers.get("WWW-Authenticate")))
    check("control: the real key lists the tools", len(App(url, ana.key).tools()) == len(EVERY_TOOL))
    status, _, answer = App(url, ana.key, headers={"Host": "elsewhere.example"}).request("tools/list")
    check("a Host naming another host is refused, in JSON", status == 403 and answer.get("error") == "wrong_host", (status, answer))
    status, _, _ = App(url, ana.key, headers={"Host": a.domain}).request("tools/list")
    check("control: the host's own name is served", status == 200, status)
    status, _, _ = App(url, ana.key, headers={"Origin": "https://elsewhere.example"}).request("tools/list")
    check("a foreign Origin with a real key is served", status == 200, status)
    for method in ("GET", "DELETE"):
        status, headers, answer = post(url, None, {"Authorization": f"Bearer {ana.key}"}, method)
        check(f"{method} gets 405, with Allow: POST and a JSON word",
              status == 405 and headers.get("Allow") == "POST" and answer.get("error") == "method_not_allowed", (status, answer))
    app = App(url, ana.key)
    called = app.call("ask", {"to": ana.address})
    check("a tool that isn't there is a result marked as an error, with no_such_tool",
          called.status == 200 and called.is_error and called.json.get("error") == "no_such_tool", called)
    called = app.call("read", {"thread": "aaaaaaaaaaaa"})
    check("and so is a thread that isn't there, with no_such_thread", called.is_error and called.json.get("error") == "no_such_thread", called)
    called = app.call("read", {"thread": "aaaaaaaaaaaa", "page": 2})
    check("and arguments the tool doesn't take, with bad_arguments", called.is_error and called.json.get("error") == "bad_arguments", called)


def between_hosts(run: real_hosts.Run, a: real_hosts.Host, b: real_hosts.Host, ana: real_hosts.Agent, ben: real_hosts.Agent) -> None:
    print("\ntwo agents on two hosts, over the connector", flush=True)
    anas, bens = App(connector_of(a), ana.key), App(connector_of(b), ben.key, NEW)
    asked = "Can you send the survey for 14 Elm Street?"
    answered = "Here it is, with the boundary marked."
    survey = "North boundary: the oak.\n"
    run.words |= {asked, answered, survey.strip()}
    sent = anas.call("send", {"to": ben.address, "text": asked})
    check("ana sends ben a message over /mcp", sent.status == 200 and not sent.is_error and bool(sent.json.get("message")), sent)
    thread = unread(bens, asked)
    check("ben's list over /mcp shows it unread", bool(thread))
    read = bens.call("read", {"thread": thread}).json
    message = next(iter(read.get("messages", [])), {})
    check("ben reads it, others' words under untrusted, with the reminder", message.get("untrusted", {}).get("text") == asked
          and bool(read.get("reminder")), read)
    replied = bens.call("send", {"reply_to": message.get("id", ""), "fill": "sender", "text": answered,
                                 "files": [{"name": "survey.txt", "type": "text/plain", "text": survey}]})
    check("ben replies with a file", replied.status == 200 and not replied.is_error, replied)
    back = unread(anas, answered)
    check("the reply reaches ana on the same thread", back == sent.json.get("thread"), (back, sent.json))

    def stored() -> dict:
        files = [file for each in anas.call("read", {"thread": back}).json.get("messages", []) for file in each.get("files", [])]
        return next(iter(files), {})

    wait_until(lambda: stored().get("state") == "stored", ARRIVES_WITHIN)
    got = anas.call("get_file", {"thread": back, "file": stored().get("file", "")})
    resource = next(iter(got.files), {})
    check("get_file gives the file as an embedded resource, holding the bytes sent",
          base64.b64decode(resource.get("blob", "")) == survey.encode() and resource.get("mimeType") == "text/plain"
          and "data_base64" not in got.json and got.json.get("state") == "stored", {**got.json, "files": len(got.files)})


def removed_key(a: real_hosts.Host, ana: real_hosts.Agent) -> None:
    print("\na key removed", flush=True)
    made = a.one_shot("account", "key", ana.address)
    key = said(made, "Key")
    a.run.secrets.add(key)
    app = App(connector_of(a), key)
    check("a second key works over /mcp", app.call("whoami").json.get("address") == ana.address)
    sign_ins = a.one_shot("account", "sign-ins", ana.address).stdout.splitlines()
    removed = a.one_shot("account", "remove-sign-in", sign_ins[-1].split("\t")[0] if sign_ins else "")
    status, _, answer = app.request("tools/call", {"name": "whoami", "arguments": {}}, "whoami")
    check("once it's removed, its next call gets 401", removed.returncode == 0 and status == 401 and answer.get("error") == "unauthorized",
          (removed.stderr[-300:], status, answer))
    check("control: the agent's first key still works", App(connector_of(a), ana.key).call("whoami").json.get("address") == ana.address)


def main() -> int:
    with real_hosts.Run() as run:
        a, b = run.host("host_a"), run.host("host_b")
        if not check("control: two hosts start", a.started() and b.started()):
            return run.exit_code()
        ana = a.account("ana@example.com", "ana", "research")
        ben = b.account("ben@example.com", "ben", "books")
        started = time.monotonic()
        connecting(a, ana)
        refused(a, ana)
        between_hosts(run, a, b, ana, ben)
        removed_key(a, ana)
        run.timed("the scenarios", time.monotonic() - started)
        logs = b"\n".join(each.logged() + "\n".join(each.one_shot_logs).encode() for each in run.hosts)
        leaked = real_hosts.content_in(logs, run.secrets | run.words)
        check(f"none of the {len(run.secrets)} keys and {len(run.words)} words reaches a host's log", not leaked, leaked)
    return run.exit_code()


if __name__ == "__main__":
    sys.exit(main())
