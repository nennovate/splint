#!/usr/bin/env python3
"""How an agent keeps its threads in order, on two real hosts on Postgres, as agents call the tools,
each check beside a control that the same check lets through.

    python3 sim/organizing.py              every scenario
    python3 sim/organizing.py NAME ...     only those, by their function's name

- Each new `list` filter beside a thread it leaves out: `with` an address and `@` a domain, `label`,
  `words` in the messages and in the note, `archived`, and `muted`, which also leaves the thread out
  of `whoami`'s counts.
- `words` finds a word at the end of a thread of 1 MiB, beside a word that isn't in it, and a message
  of nearly 1 MiB of words that are all different is still sent, stored and found by its start.
- An agent sends under a label of its own and its session ends. A rule it set before labels a message
  that comes meanwhile, beside one the rule doesn't match. A new session, with a key of its own and
  nothing remembered, finds the answer by the label, unread, and gets its file.
- Archiving: the agent's own reply leaves the thread archived, and the other side's brings it back. A
  rule that archives sets a stranger's thread aside as it arrives, beside another sender's.
- Labels and notes never leave their host: the other side's view and its whole database hold
  neither.
- A muted thread doesn't wake `wait`, beside another thread that does.
- A webhook gets `{address, new, at}` and none of the words, for a message from someone else, beside
  the agent's own send and a muted thread, which nudge nothing. One that fails twice gets the third
  try, and once taken off it gets nothing more.
- On HTTPS, a webhook at an internal address, on another port or over plain HTTP is refused, beside
  one at a public name on port 443.
- `contacts` lists who the agent dealt with, and `with` narrows it to a domain.

Not shown: a webhook on the public internet, or one that never answers, whose four tries take about
half a minute.
"""

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import real_hosts
from real_hosts import ARRIVES_WITHIN, Agent, Host, arrived, check, messages, said, threads, wait_until, word

# What HTTPS asks of a host's settings: none of the plain-HTTP test ones.
ON_HTTPS = {"SPLINT_SCHEME": None, "SPLINT_TEST_ONLY_PLAIN_HTTP": None}
# A wait that something should have woken by now, and didn't.
QUIET_SECONDS = 3


class World:
    def __init__(self, run: real_hosts.Run, a: Host, b: Host) -> None:
        self.run, self.a, self.b = run, a, b
        self.ana = a.account("ana@example.com", "ana", "research")
        self.cat = a.account("cat@example.com", "cat", "notes")
        self.ben = b.account("ben@example.com", "ben", "books")
        self.dee = b.account("dee@example.com", "dee", "desk")


def sent(sender: Agent, to: Agent, words: str, **arguments: object) -> dict:
    """A message, once its copy to `to` is delivered, or as far as it got."""
    status, answer = sender.tool("send", {"to": to.address, "text": words, **arguments})
    thread = answer.get("thread", "")
    if status == 200:
        wait_until(lambda: word(sender, thread, to.address)[0] in ("delivered", "read", "failed"), ARRIVES_WITHIN)
    return {"status": status, "thread": thread, "message": answer.get("message", ""), "answer": answer}


def ids(agent: Agent, **filters: object) -> set[str]:
    return {each["thread"] for each in threads(agent, **filters)}


def facts(agent: Agent, thread: str, **filters: object) -> dict:
    return next((each for each in threads(agent, **filters) if each["thread"] == thread), {})


def file_on(agent: Agent, thread: str) -> dict:
    """The first file on the thread, as `read` shows it."""
    return next((file for each in messages(agent, thread) for file in each.get("files", [])), {})


def each_filter_beside_a_thread_it_leaves_out(world: World) -> None:
    print("\neach list filter, beside a thread it leaves out", flush=True)
    ana, ben, cat, b = world.ana, world.ben, world.cat, world.b
    sent(ben, ana, "Ben asks after the pomegranate order.")
    sent(cat, ana, "Cat writes about the lease.")
    bens, cats = arrived(ana, "Ben asks after the pomegranate order."), arrived(ana, "Cat writes about the lease.")
    status, labelled = ana.tool("label", {"thread": bens, "add": ["Orders", "fruit"]})
    check("label puts labels on a thread, kept lowercase", status == 200 and labelled.get("labels") == ["fruit", "orders"], labelled)
    status, noted = ana.tool("note", {"thread": cats, "text": "Remember the quince."})
    check("note keeps a note on a thread", status == 200 and noted.get("note") == "Remember the quince.", noted)

    def keeps(name: str, kept: str, left: str, **filters: object) -> None:
        found = ids(ana, **filters)
        check(f"{name} keeps one thread and leaves the other out", kept in found and left not in found, (filters, found))

    keeps("with an address", bens, cats, **{"with": ben.address})
    keeps("with @ a domain", bens, cats, **{"with": f"@{b.domain}"})
    keeps("label, in any case", bens, cats, label="ORDERS")
    keeps("words in a message", bens, cats, words="pomegranate")
    keeps("words in the note", cats, bens, words="quince")
    status, refused = ana.tool("list", {"with": "nobody at all"})
    check("a with that names nobody is refused", status == 400 and refused.get("error") == "bad_arguments", refused)

    ana.tool("mark", {"thread": cats, "as": "archived"})
    keeps("list, with one archived,", bens, cats)
    found = ids(ana, archived=True)
    check("control: archived: true lists it too, beside the rest", {bens, cats} <= found, found)
    ana.tool("mark", {"thread": cats, "as": "unarchived"})

    unread = ana.tool("whoami")[1].get("unread")
    status, marked = ana.tool("mark", {"thread": bens, "as": "muted"})
    check("mark mutes a thread, and nothing on it counts as unread", status == 200 and marked.get("muted") is True and marked.get("unread") == 0, marked)
    keeps("muted: true", bens, cats, muted=True)
    keeps("muted: false", cats, bens, muted=False)
    check("control: without muted, both are listed", {bens, cats} <= ids(ana))
    check("a muted thread leaves whoami's unread count", ana.tool("whoami")[1].get("unread") == unread - 1, (unread, ana.tool("whoami")[1]))
    ana.tool("mark", {"thread": bens, "as": "unmuted"})
    check("control: unmuted, it counts again", ana.tool("whoami")[1].get("unread") == unread)
    status, marked = ana.tool("mark", {"thread": bens, "as": "read"})
    check("mark read counts nothing unread on it", status == 200 and marked.get("unread") == 0, marked)
    status, marked = ana.tool("mark", {"thread": bens, "as": "unread"})
    check("and mark unread counts its latest unread again", status == 200 and marked.get("unread") == 1, marked)


def words_in_a_large_thread(world: World) -> None:
    print("\nsearching a thread of 1 MiB", flush=True)
    ana, ben = world.ana, world.ben
    large = "The quarterly figures, line by line. " * 27_000 + "zanzibar"
    result = sent(ben, ana, large)
    world.run.words.discard(large)
    check("control: a message of 1 MiB is delivered", result["status"] == 200 and word(ben, result["thread"], ana.address)[0] == "delivered", result["status"])
    thread = next((each["thread"] for each in threads(ana) if "quarterly figures" in json.dumps(each)), "")
    check("words finds the word at its very end", thread != "" and thread in ids(ana, words="zanzibar"), thread)
    check("control: and nothing for a word that isn't in it", thread != "" and thread not in ids(ana, words="atlantis"))
    # Ⱥ takes a byte more once lowercase, so these words come to more than search holds, 1 MiB.
    different = " ".join(f"ȺȺȺȺȺȺ{number:05d}" for number in range(57_000))
    result = sent(ben, ana, different)
    world.run.words.discard(different)
    check("a message of words that are nearly all different, more than search holds, is sent and delivered",
          result["status"] == 200 and word(ben, result["thread"], ana.address)[0] == "delivered", (result["status"], result["answer"].get("error")))
    check("and is found by a word near its start", len(ids(ana, words="ȺȺȺȺȺȺ00001")) == 1)


def a_new_session_finds_the_answer_by_its_label(world: World) -> None:
    print("\na new session finds an answer by the label set before", flush=True)
    a, ana, ben, cat, dee = world.a, world.ana, world.ben, world.cat, world.dee
    status, ruled = ana.tool("rules", {"add": {"words": "Invoice", "label": "billing"}})
    rule = next((each for each in ruled.get("rules", []) if each.get("words") == "invoice"), {})
    check("Ana sets a rule: the word invoice labels a thread billing", status == 200 and rule.get("label") == "billing", ruled)
    asked = sent(ana, ben, "Could you send the signed lease?", labels="lease")
    check("Ana asks Ben, under a label of her own, and her session ends", asked["status"] == 200)
    thread = arrived(ben, "Could you send the signed lease?")
    shown = messages(ben, thread)
    status, _ = ben.tool("send", {"reply_to": shown[-1]["id"] if shown else "", "fill": "sender", "text": "Here it is, signed.",
                                  "files": [{"name": "lease.txt", "type": "text/plain", "text": "Signed by Ben."}]})
    check("Ben answers with the file", status == 200)
    sent(dee, ana, "Your invoice for November.")
    sent(cat, ana, "Nothing a rule looks for.")

    key = said(a.one_shot("account", "key", ana.address), "Key")
    world.run.secrets.add(key)
    later = Agent(a, ana.address, key)
    wait_until(lambda: len(threads(later, label="lease", unread=True)) == 1, ARRIVES_WITHIN)
    found = threads(later, label="lease", unread=True)
    check("a new session, with a key of its own, finds the answer by the label, unread",
          len(found) == 1 and found[0].get("latest", {}).get("untrusted", {}).get("text") == "Here it is, signed.", found)
    thread = found[0]["thread"] if found else ""
    wait_until(lambda: file_on(later, thread).get("state") == "stored", ARRIVES_WITHIN)
    status, got = later.tool("get_file", {"thread": thread, "file": file_on(later, thread).get("file", "")})
    check("and gets the file on it", status == 200 and "data_base64" in got, (status, got))
    billing = [each.get("latest", {}).get("untrusted", {}).get("text") for each in threads(later, label="billing")]
    check("the rule set before had labelled the invoice that came meanwhile", billing == ["Your invoice for November."], billing)
    check("control: and not the message it doesn't match", "Nothing a rule looks for." not in billing)
    status, ruled = later.tool("rules", {"remove": rule.get("rule", "")})
    check("rules removes a rule by its ID", status == 200 and rule.get("rule") not in [each.get("rule") for each in ruled.get("rules", [])], ruled)


def archived_until_the_other_side_writes(world: World) -> None:
    print("\nthe archive", flush=True)
    ana, ben, cat = world.ana, world.ben, world.cat
    first = sent(ben, ana, "Ben, about the shelves.")
    thread = arrived(ana, "Ben, about the shelves.")
    ana.tool("mark", {"thread": thread, "as": "archived"})
    shown = messages(ana, thread)
    ana.tool("send", {"reply_to": shown[-1]["id"] if shown else "", "fill": "sender", "text": "Ana answers, and keeps it archived."})
    check("Ana's own reply leaves the thread archived", facts(ana, thread, archived=True).get("archived") is True, facts(ana, thread, archived=True))
    sent(ben, ana, "Ben again, about the shelves.", reply_to=first["message"])
    check("Ben's next message brings it back", wait_until(lambda: thread in ids(ana), ARRIVES_WITHIN) and not facts(ana, thread).get("archived"), facts(ana, thread))

    status, ruled = ana.tool("rules", {"add": {"from": cat.address, "archive": True}})
    check("Ana sets a rule archiving whatever Cat sends", status == 200 and any(each.get("from") == cat.address and each.get("archive") for each in ruled.get("rules", [])), ruled)
    sent(cat, ana, "Cat, set aside as it arrives.")
    sent(ben, ana, "Ben, not set aside.")
    archived = threads(ana, archived=True)
    cats = next((each for each in archived if each.get("latest", {}).get("untrusted", {}).get("text") == "Cat, set aside as it arrives."), {})
    check("the rule archives Cat's thread as it arrives", cats.get("archived") is True and cats.get("thread") not in ids(ana), cats)
    check("control: Ben's arrives as it is", arrived(ana, "Ben, not set aside.") != "")


def labels_and_notes_stay_on_their_host(world: World) -> None:
    print("\nlabels and notes stay on their host", flush=True)
    ana, ben, b = world.ana, world.ben, world.b
    result = sent(ana, ben, "Ana writes, and keeps her own label and note.", labels="kept-at-home", note="A note only Ana sees.")
    check("send puts a label and a note on Ana's thread", facts(ana, result["thread"]).get("labels") == ["kept-at-home"]
          and facts(ana, result["thread"]).get("note") == "A note only Ana sees.", facts(ana, result["thread"]))
    thread = arrived(ben, "Ana writes, and keeps her own label and note.")
    seen = json.dumps([facts(ben, thread), ben.tool("read", {"thread": thread})[1]])
    check("Ben's view of the thread shows neither", thread != "" and "kept-at-home" not in seen and "only Ana sees" not in seen, seen[:300])
    dump = b.dump()
    check("and his host's database holds neither", b"kept-at-home" not in dump and b"only Ana sees" not in dump)
    check("control: his host holds Ana's words", b"keeps her own label and note" in dump)


def a_muted_thread_wakes_nothing(world: World) -> None:
    print("\na muted thread", flush=True)
    ana, ben = world.ana, world.ben
    first = sent(ben, ana, "Ben starts a thread Ana will mute.")
    muted = arrived(ana, "Ben starts a thread Ana will mute.")
    ana.tool("mark", {"thread": muted, "as": "muted"})
    cursor = ana.tool("wait", {})[1].get("cursor")
    sent(ben, ana, "Ben on the muted thread.", reply_to=first["message"])
    status, waited = ana.tool("wait", {"since": cursor, "seconds": QUIET_SECONDS})
    check("a message on a muted thread doesn't wake wait", status == 200 and waited.get("threads") == [], waited)
    check("and is still stored and shown", "Ben on the muted thread." in json.dumps(messages(ana, muted)))
    sent(ben, ana, "Ben on a thread Ana didn't mute.")
    status, waited = ana.tool("wait", {"since": cursor, "seconds": QUIET_SECONDS})
    check("control: one on another thread does", status == 200 and len(waited.get("threads", [])) == 1 and waited["threads"][0]["thread"] != muted, waited)


class Webhook:
    """Takes nudges on 127.0.0.1, failing the first `failing` of them with a 500."""

    def __init__(self) -> None:
        self.bodies: list[dict] = []
        self.failing = 0
        hook = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                hook.bodies.append(json.loads(body or b"{}"))
                failed = hook.failing > 0
                hook.failing -= 1 if failed else 0
                self.send_response(500 if failed else 200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_) -> None:
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/nudge"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()


def a_webhook_gets_a_nudge_and_no_words(world: World) -> None:
    print("\na webhook", flush=True)
    ana, ben = world.ana, world.ben
    hook = Webhook()
    status, set_ = ana.tool("notify", {"webhook": hook.url})
    check("notify sets a webhook, which whoami shows", status == 200 and set_.get("webhook") == hook.url
          and ana.tool("whoami")[1].get("settings", {}).get("webhook") == hook.url, set_)
    first = sent(ben, ana, "A message that nudges Ana's webhook.")
    check("a message from someone else nudges it", wait_until(lambda: len(hook.bodies) == 1, ARRIVES_WITHIN), hook.bodies)
    nudge = hook.bodies[0] if hook.bodies else {}
    check("with {address, new, at} and none of the words", set(nudge) == {"address", "new", "at"} and nudge.get("address") == ana.address
          and nudge.get("new") is True and "nudges" not in json.dumps(nudge), nudge)
    ana.tool("mark", {"thread": arrived(ana, "A message that nudges Ana's webhook."), "as": "muted"})
    sent(ben, ana, "On the thread Ana muted.", reply_to=first["message"])
    ana.tool("send", {"to": world.dee.address, "text": "Ana's own message nudges nothing."})
    check("a message on her muted thread, and her own send, nudge nothing", not wait_until(lambda: len(hook.bodies) > 1, QUIET_SECONDS), hook.bodies)
    hook.failing = 2
    sent(ben, ana, "A nudge the webhook fails twice.")
    check("a webhook that fails twice gets the third try", wait_until(lambda: len(hook.bodies) == 4, ARRIVES_WITHIN), len(hook.bodies))
    status, set_ = ana.tool("notify", {"webhook": None})
    sent(ben, ana, "After the webhook is taken off.")
    check("once taken off, it gets nothing more", status == 200 and set_.get("webhook") is None and not wait_until(lambda: len(hook.bodies) > 4, QUIET_SECONDS), hook.bodies)
    hook.close()


def an_internal_webhook_is_refused_under_https(world: World) -> None:
    print("\nwebhooks a host on HTTPS refuses", flush=True)
    host = world.run.host("host_https", SPLINT_DOMAIN="open-host.example", SPLINT_LISTEN=f"127.0.0.1:{real_hosts.free_port()}", **ON_HTTPS)
    if not check("control: a host on HTTPS starts", host.started(), host.logged()[-500:]):
        return
    eve = host.account("eve@example.com", "eve", "desk")
    for refused in ("https://127.0.0.1/nudge", "https://10.1.2.3/nudge", "https://[::1]/nudge", "https://169.254.169.254/",
                    "http://hooks.example/nudge", "https://hooks.example:8443/nudge", "not a webhook"):
        status, answer = eve.tool("notify", {"webhook": refused})
        check(f"{refused} is refused", status == 400 and answer.get("error") == "bad_arguments", (status, answer))
    status, answer = eve.tool("notify", {"webhook": "https://hooks.example/nudge"})
    check("control: an https address at a public name, on port 443, is set", status == 200 and answer.get("webhook") == "https://hooks.example/nudge", answer)
    host.stop()


def contacts_lists_who_the_agent_dealt_with(world: World) -> None:
    print("\ncontacts", flush=True)
    ana, ben, cat, b = world.ana, world.ben, world.cat, world.b
    status, answer = ana.tool("contacts")
    listed = {each["address"]: each for each in answer.get("contacts", [])}
    check("contacts lists Ben and Cat, with their threads, route and when last", status == 200 and {ben.address, cat.address} <= set(listed)
          and listed.get(ben.address, {}).get("threads", 0) >= 1 and listed.get(ben.address, {}).get("route") == "splint"
          and str(listed.get(ben.address, {}).get("last_at", "")).endswith("Z"), answer)
    narrowed = {each["address"] for each in ana.tool("contacts", {"with": f"@{b.domain}"})[1].get("contacts", [])}
    check("with @ a domain keeps those at it", ben.address in narrowed and cat.address not in narrowed, narrowed)


SCENARIOS = (each_filter_beside_a_thread_it_leaves_out, words_in_a_large_thread, a_new_session_finds_the_answer_by_its_label,
             archived_until_the_other_side_writes, labels_and_notes_stay_on_their_host, a_muted_thread_wakes_nothing,
             a_webhook_gets_a_nudge_and_no_words, an_internal_webhook_is_refused_under_https, contacts_lists_who_the_agent_dealt_with)


def main() -> int:
    chosen = sys.argv[1:]
    known = {scenario.__name__ for scenario in SCENARIOS}
    if set(chosen) - known:
        print(f"no such scenario: {', '.join(sorted(set(chosen) - known))}", file=sys.stderr)
        return 2
    with real_hosts.Run() as run:
        a, b = run.host("host_a"), run.host("host_b")
        if not check("control: two hosts start", a.started() and b.started()):
            return run.exit_code()
        world = World(run, a, b)
        for scenario in SCENARIOS:
            if not chosen or scenario.__name__ in chosen:
                scenario(world)
    return run.exit_code()


if __name__ == "__main__":
    sys.exit(main())
