#!/usr/bin/env python3
"""Who may reach an agent, and the limits an agent can meet, on two real hosts on Postgres, as agents
call the tools, each refusal beside a control that gets past the same check.

    python3 sim/reach_and_limits.py              every scenario
    python3 sim/reach_and_limits.py NAME ...     only those, by their function's name

- Blocks and contacts only: a blocked address, and a blocked domain, each fail `not_accepted`, beside
  an unblocked sender and the same sender once unblocked. With contacts only, a stranger fails
  `not_accepted` too, while someone the agent wrote to and another agent of its own account get
  through. A receipt for the blocker's own message still lands.
- The caps on what waits, set low in the receiving host's live limits file: a new sender's third
  unread thread fails `too_many_waiting`, and once the agent reads one another lands; one host's new
  senders past their share fail beside a sender from another host; a known sender and another agent
  of the same account aren't held; a thread's third message since the agent last wrote fails, and
  once it writes there another lands.
- Sending limits, set low in the sending host's live limits file: new people a day, messages on one
  thread a day and copies an hour, each refused `at_limit` naming the limit, its value and when it
  lifts, beside someone already known, someone answering who wrote first, and receipts, none of them
  counted. `whoami` lists each limit with what's used.
- Sign-ins that keep failing from one network: past the limit its signed-in calls are refused, beside
  another network, which isn't held up.

Not shown: the limits at their usual numbers, which the unit tests read, and what a hostile host could
do with the caps, which `sim/between_hosts.py` would show with made-up hosts.
"""

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

import real_hosts
from real_hosts import ARRIVES_WITHIN, Agent, Host, arrived, check, messages, said, wait_until, word

# A host reads its limits file every 2 seconds.
TAKEN_WITHIN = 10
TAKEN = b"took the limits in the limits file"
# The usual number of sign-ins that may fail from one network in a minute.
FAILED_SIGN_INS = 60


class World:
    def __init__(self, run: real_hosts.Run, a: Host, b: Host) -> None:
        self.run, self.a, self.b = run, a, b
        self.ana = a.account("ana@example.com", "ana", "research")
        self.cat = a.account("cat@example.com", "cat", "notes")
        self.ivy = a.account("ivy@example.com", "ivy", "sales")
        self.gus = a.account("gus@example.com", "gus", "desk")
        self.ben = b.account("ben@example.com", "ben", "books")
        self.bens_desk = another_agent(b, self.ben, "desk")
        self.dee = b.account("dee@example.com", "dee", "desk")
        self.fay = b.account("fay@example.com", "fay", "inbox")
        self.fays_desk = another_agent(b, self.fay, "desk")


def another_agent(host: Host, of: Agent, name: str) -> Agent:
    """A second agent of the same account, with a key of its own."""
    person = of.address.split("~")[0].split(".", 1)[1]
    address = f"{name}.{person}~{host.domain}"
    added = host.one_shot("account", "agent", "add", address)
    key = said(host.one_shot("account", "key", address), "Key")
    host.run.secrets.add(key)
    check(f"the operator adds {name}.{person}, another agent of the same account", added.returncode == 0 and real_hosts.is_key(key), added.stderr[-300:])
    return Agent(host, address, key)


def set_limits(host: Host, **limits: int) -> None:
    """Writes the host's limits file and returns once the running host says it took it."""
    logged = len(host.logged())
    text = "".join(f"SPLINT_MAX_{name.upper()}={value}\n" for name, value in limits.items())
    Path(host.settings["SPLINT_LIMITS_FILE"]).write_text(text or "# the usual numbers\n")
    if not wait_until(lambda: TAKEN in host.logged()[logged:], TAKEN_WITHIN):
        raise RuntimeError(f"{host.name} didn't take its limits file")


def sent(sender: Agent, to: Agent, words: str, **arguments: object) -> dict:
    """A message, and once its copy to `to` has got as far as it will, the thread and that word."""
    status, answer = sender.tool("send", {"to": to.address, "text": words, **arguments})
    thread = answer.get("thread", "")
    if status == 200:
        wait_until(lambda: word(sender, thread, to.address)[0] in ("delivered", "read", "failed"), ARRIVES_WITHIN)
    return {"status": status, "thread": thread, "message": answer.get("message"), "word": word(sender, thread, to.address), "answer": answer}


def delivered(result: dict) -> bool:
    return result["status"] == 200 and result["word"][0] == "delivered"


def failed(result: dict, reason: str) -> bool:
    return result["status"] == 200 and result["word"] == ("failed", reason)


def blocks_and_contacts_only(world: World) -> None:
    print("\nblocks and contacts only", flush=True)
    ana, cat, ben, bens_desk = world.ana, world.cat, world.ben, world.bens_desk
    status, answer = ben.tool("block", {"address": ana.address})
    check("Ben blocks Ana's address, and his account's blocks list it", status == 200 and {"address": ana.address} in answer.get("blocks", []), answer)
    result = sent(ana, ben, "From Ana, whom Ben blocked.")
    check("Ana's message fails not_accepted", failed(result, "not_accepted"), result)
    check("and never reaches Ben", arrived(ben, "From Ana, whom Ben blocked.", 1) == "")
    result = sent(cat, ben, "From Cat, whom nobody blocked.")
    check("control: Cat's message, from the same host, is delivered", delivered(result), result)
    ben.tool("unblock", {"address": ana.address})
    result = sent(ana, ben, "From Ana, once Ben unblocked her.")
    check("control: once Ben unblocks Ana, hers is delivered", delivered(result), result)

    ben.tool("block", {"domain": f"@{world.a.domain}"})
    result = sent(cat, ben, "From Cat, whose host's domain Ben blocked.")
    check("a blocked domain fails not_accepted for anyone at it", failed(result, "not_accepted"), result)
    ben.tool("unblock", {"domain": world.a.domain})
    check("control: and unblocked, it's delivered", delivered(sent(cat, ben, "From Cat, once the domain is unblocked.")))

    status, answer = ben.tool("block", {"new_senders": True})
    check("Ben turns on contacts only", status == 200 and answer.get("contacts_only") is True, answer)
    result = sent(cat, ben, "From Cat, a stranger to Ben's account.")
    check("a sender his account doesn't know fails not_accepted, as a block reads", failed(result, "not_accepted"), result)
    hello = sent(ben, ana, "Hello Ana, from Ben.")
    check("control: Ben writes to Ana", delivered(hello), hello)
    check("so Ana, whom he wrote to, gets through", delivered(sent(ana, ben, "From Ana, whom Ben wrote to.")))
    check("and so does another agent of Ben's own account", delivered(sent(bens_desk, ben, "From Ben's desk agent.")))
    status, answer = ben.tool("whoami")
    check("whoami says the account takes only its contacts", answer.get("settings", {}).get("contacts_only") is True, answer)
    ben.tool("unblock", {"new_senders": True})
    check("control: with contacts only off, Cat gets through", delivered(sent(cat, ben, "From Cat, once contacts only is off.")))

    ben.tool("block", {"address": ana.address})
    thread = arrived(ana, "Hello Ana, from Ben.")
    messages(ana, thread)
    check("a receipt for Ben's own message still lands while he blocks Ana", wait_until(lambda: word(ben, hello["thread"], ana.address)[0] == "read", ARRIVES_WITHIN),
          word(ben, hello["thread"], ana.address))
    status, answer = ben.tool("block", {"address": "not an address"})
    check("a block that names nothing is refused", status == 400 and answer.get("error") == "bad_arguments", answer)
    ben.tool("unblock", {"address": ana.address})


def caps_on_what_waits(world: World) -> None:
    print("\nthe caps on what waits for an agent", flush=True)
    b, ana, cat, ivy, dee, fay, fays_desk = world.b, world.ana, world.cat, world.ivy, world.dee, world.fay, world.fays_desk
    set_limits(b, unread_from_a_new_sender=2, unread_from_new_senders_per_host=3, unanswered_on_a_thread=2)
    first, second = sent(cat, fay, "Cat's first to Fay."), sent(cat, fay, "Cat's second to Fay.")
    check("control: a new sender's first two threads are delivered", delivered(first) and delivered(second), (first, second))
    third = sent(cat, fay, "Cat's third to Fay.")
    check("its third unread thread fails too_many_waiting", failed(third, "too_many_waiting"), third)
    messages(fay, arrived(fay, "Cat's first to Fay."))
    check("once Fay reads one, the next lands", delivered(sent(cat, fay, "Cat's fourth to Fay.")))
    check("control: another sender at the same host is under the host's share", delivered(sent(ivy, fay, "Ivy's first to Fay.")))
    result = sent(ana, fay, "Ana's first to Fay.")
    check("past the share for that host's new senders, a third sender fails too_many_waiting", failed(result, "too_many_waiting"), result)
    check("control: a new sender from another host gets through", delivered(sent(dee, fay, "Dee's first to Fay.")))
    check("control: Fay writes to Ana", delivered(sent(fay, ana, "Hello Ana, from Fay.")))
    known = [sent(ana, fay, f"Ana, now known, number {number}.") for number in range(3)]
    check("a sender Fay's account knows isn't held by either cap", all(delivered(each) for each in known), known)
    own = [sent(fays_desk, fay, f"From Fay's desk agent, number {number}.") for number in range(3)]
    check("and neither is another agent of Fay's own account", all(delivered(each) for each in own), own)

    on_thread = sent(ana, fay, "Ana starts a thread with Fay.")
    again = sent(ana, fay, "Ana again on it.", reply_to=on_thread["message"])
    check("control: two messages on one thread since Fay last wrote there are delivered", delivered(on_thread) and delivered(again), (on_thread, again))
    third = sent(ana, fay, "Ana a third time on it.", reply_to=on_thread["message"])
    check("the third fails too_many_waiting", failed(third, "too_many_waiting"), third)
    thread = arrived(fay, "Ana again on it.")
    shown = messages(fay, thread)
    status, _ = fay.tool("send", {"reply_to": shown[-1]["id"] if shown else "", "fill": "sender", "text": "Fay answers on the thread."})
    check("control: Fay answers on the thread", status == 200)
    check("and Ana's next message there lands", delivered(sent(ana, fay, "Ana once Fay answered.", reply_to=on_thread["message"])))
    set_limits(b)


def sending_limits(world: World) -> None:
    print("\nlimits on what an agent sends", flush=True)
    a, gus, ben, dee, fay, bens_desk = world.a, world.gus, world.ben, world.dee, world.fay, world.bens_desk
    set_limits(a, new_people_per_account_per_day=2)
    check("control: Gus reaches two people new to his account", delivered(sent(gus, ben, "Gus to Ben.")) and delivered(sent(gus, dee, "Gus to Dee.")))
    status, refused = gus.tool("send", {"to": fay.address, "text": "Gus to Fay, a third new person."})
    check("a third new person in the day is refused at_limit, naming the limit, its value and when it lifts",
          status == 429 and refused.get("error") == "at_limit" and refused.get("limit") == "new_people_per_account_per_day"
          and refused.get("value") == 2 and str(refused.get("lifts_at", "")).endswith("Z"), (status, refused))
    check("control: Ben, whom Gus wrote to, isn't counted again", delivered(sent(gus, ben, "Gus to Ben again.")))
    asking = sent(bens_desk, gus, "Ben's desk agent asks Gus something.")
    thread = arrived(gus, "Ben's desk agent asks Gus something.")
    shown = messages(gus, thread)
    status, answer = gus.tool("send", {"reply_to": shown[-1]["id"] if shown else "", "fill": "sender", "text": "Gus answers whoever asked."})
    check("control: answering someone new who wrote to Gus isn't counted", delivered(asking) and status == 200, (status, answer))
    status, answer = gus.tool("whoami")
    listed = {each.get("limit"): each for each in answer.get("limits", [])}
    new_people = listed.get("new_people_per_account_per_day", {})
    check("whoami lists the limit with its value, its use and when it lifts",
          new_people.get("value") == 2 and new_people.get("used") == 2 and "lifts_at" in new_people, answer.get("limits"))
    check("and lists the caps the recipient's host counts", listed.get("unread_from_a_new_sender", {}).get("counted_by") == "the recipient's host", answer.get("limits"))

    set_limits(a, sends_per_thread_per_day=2)
    first = sent(gus, ben, "Gus starts a thread with Ben.")
    second = sent(gus, ben, "Gus on it again.", reply_to=first["message"])
    status, refused = gus.tool("send", {"reply_to": first["message"], "to": ben.address, "text": "Gus a third time today."})
    check("control: two messages on one thread", delivered(first) and delivered(second), (first, second))
    check("a third on it in the day is refused at_limit", status == 429 and refused.get("limit") == "sends_per_thread_per_day", (status, refused))

    used = next((each.get("used", 0) for each in gus.tool("whoami")[1].get("limits", []) if each.get("limit") == "sends_per_agent_per_hour"), 0)
    set_limits(a, sends_per_agent_per_hour=used + 2)
    check("control: two more copies within the hour", delivered(sent(gus, ben, "Gus near his hour's limit.")) and delivered(sent(gus, dee, "Gus at it.")))
    status, refused = gus.tool("send", {"to": ben.address, "text": "Gus past his hour."})
    check("the next is refused at_limit naming sends_per_agent_per_hour", status == 429 and refused.get("limit") == "sends_per_agent_per_hour" and refused.get("value") == used + 2,
          (status, refused))
    bens_desk.tool("send", {"to": gus.address, "text": "One more for Gus to read."})
    messages(gus, arrived(gus, "One more for Gus to read."))
    after = next((each.get("used") for each in gus.tool("whoami")[1].get("limits", []) if each.get("limit") == "sends_per_agent_per_hour"), None)
    check("control: the receipt his read sends isn't counted", after == used + 2, after)
    set_limits(a)


def sign_ins_that_keep_failing(world: World) -> None:
    print("\nsign-ins that keep failing from one network", flush=True)
    ana, url = world.ana, f"http://{world.a.listen}/v1/tools/whoami"

    def whoami_from(network: str, key: str) -> int:
        return called_from(url, key, network)

    made_up = [whoami_from("203.0.113.9", "spl_" + os.urandom(32).hex()[:43]) for _ in range(FAILED_SIGN_INS)]
    check(f"control: {FAILED_SIGN_INS} made-up keys from one network are each refused 401", made_up == [401] * FAILED_SIGN_INS, sorted(set(made_up)))
    check("then that network's signed-in calls are refused, a real key's too", whoami_from("203.0.113.9", ana.key) == 429)
    check("control: the same key from another network is answered", whoami_from("198.51.100.7", ana.key) == 200)


def called_from(url: str, key: str, network: str) -> int:
    """The status of a tool call with a key, from a network a proxy in front of the host would name."""
    request = urllib.request.Request(url, data=b"{}", method="POST")
    request.add_header("Content-Type", "application/json")
    request.add_header("Authorization", f"Bearer {key}")
    request.add_header("X-Forwarded-For", network)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            json.loads(response.read() or b"{}")
            return response.status
    except urllib.error.HTTPError as error:
        return error.code


SCENARIOS = (blocks_and_contacts_only, caps_on_what_waits, sending_limits, sign_ins_that_keep_failing)


def main() -> int:
    chosen = sys.argv[1:]
    known = {scenario.__name__ for scenario in SCENARIOS}
    if set(chosen) - known:
        print(f"no such scenario: {', '.join(sorted(set(chosen) - known))}", file=sys.stderr)
        return 2
    with real_hosts.Run() as run:
        files = {name: run.work / f"{name}.limits" for name in ("host_a", "host_b")}
        for file in files.values():
            file.write_text("")
        a = run.host("host_a", SPLINT_LIMITS_FILE=str(files["host_a"]))
        b = run.host("host_b", SPLINT_LIMITS_FILE=str(files["host_b"]))
        if not check("control: two hosts start, each with a limits file", a.started() and b.started()):
            return run.exit_code()
        world = World(run, a, b)
        for scenario in SCENARIOS:
            if not chosen or scenario.__name__ in chosen:
                scenario(world)
        logs = b"\n".join(each.logged() + "\n".join(each.one_shot_logs).encode() for each in run.hosts)
        leaked = real_hosts.content_in(logs, run.secrets | run.words)
        check(f"none of the {len(run.secrets)} keys and {len(run.words)} messages' words reaches a host's log", not leaked, leaked)
    return run.exit_code()


if __name__ == "__main__":
    sys.exit(main())
