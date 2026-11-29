#!/usr/bin/env python3
"""Accounts on a real host on Postgres: the names a person and an agent can take, the keys an agent
signs in with, and what removing a sign-in or an agent, or closing an account, does at the next call.

    python3 sim/accounts.py

Everything goes through the operator's one-shots and POST /v1/tools, as a real operator and agent
would, and each refusal has a control that gets past the same check:

- Names that read as a product or a role, with look-alike characters, a hyphen or one letter off, are
  refused as a person's name and as an agent's, beside a name that holds one and is allowed, and so
  are a two-letter name and a doubled hyphen. Product names come from deploy/reserved-names, as an
  installed host reads them.
- A key calls whoami, and a made-up key gets 401.
- A removed sign-in gets 401 at its next call, beside the agent's other key, which still works.
- A removed agent's key gets 401, beside its person's other agent, and its name is free to its person
  at once.
- A closed account's key gets 401, and its name is held from another person, beside a free name.
- The 4th agent of one person is refused with SPLINT_MAX_AGENTS_PER_OWNER=3, beside the 3rd and
  another person's, and of six adds at once for the last place, held at the database so each has
  counted before any adds, one gets it.
- A host whose agents' keys are kept won't start without the file they're sealed under, beside the
  same host with the file back, whose keys still work.
- No key reaches the host's log or a one-shot's.

Not shown: anything passing between agents, which accounts can't do yet. Every key is a software key,
sealed in Postgres under the key file beside the host's own.
"""

import base64
import os
import sys

import real_hosts
from real_hosts import check, said

PER_PERSON = 3
RACERS = 6
# Each refused as itself, a product name with characters swapped in, a hyphen added, or a letter
# taken away, a role, a name starting with splint, two letters, and a doubled hyphen.
REFUSED_NAMES = ("claude", "c1aude", "cl-aude", "claud", "gem1n1", "admin", "splinter", "ab", "ana--desk")
ALLOWED_NAME = "claude-work"


def made_up_key() -> str:
    return "spl_" + base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")


def names(host: real_hosts.Host) -> None:
    print("\nnames a person and an agent can take", flush=True)
    ana = host.account("ana@example.com", "ana", "desk")
    for number, name in enumerate(REFUSED_NAMES):
        as_person = host.one_shot("account", "add", "--email", f"person{number}@example.com", "--name", name, "--agent", "desk")
        as_agent = host.one_shot("account", "agent", "add", f"{name}.ana~{host.domain}")
        check(f"{name} is refused as a person's name and as an agent's", as_person.returncode != 0 and as_agent.returncode != 0,
              (as_person.stdout, as_agent.stdout))
    made = host.sql("SELECT (SELECT count(*) FROM accounts) || ' ' || (SELECT count(*) FROM account_agents)")
    check("and none of them made an account or an agent", made == "1 1", made)
    person = host.account(f"{ALLOWED_NAME}@example.com", ALLOWED_NAME, "desk")
    check(f"control: {ALLOWED_NAME}, which only starts with one, is allowed as a person's name", person.address.endswith(f".{ALLOWED_NAME}~{host.domain}"))
    agent = host.one_shot("account", "agent", "add", f"{ALLOWED_NAME}.ana~{host.domain}")
    check("and as an agent's, with the same one-shot that refused the others", agent.returncode == 0 and said(agent, "Address") == f"{ALLOWED_NAME}.ana~{host.domain}", agent.stderr[-300:])
    status, _ = ana.tool("whoami")
    check("and the account they were tried on still works", status == 200, status)


def signing_in(host: real_hosts.Host) -> None:
    print("\nsigning in with a key", flush=True)
    ben = host.account("ben@example.com", "ben", "books")
    status, me = ben.tool("whoami")
    check("a key calls whoami, which gives the agent's address and its person", status == 200 and me.get("address") == ben.address and me.get("person") == "ben", (status, me))
    check("and says the host can read what passes through it", "can read what passes through it" in me.get("note", ""), me)
    status, refused = host.tool(made_up_key(), "whoami")
    check("another key, made up, gets 401", status == 401 and refused.get("error") == "unauthorized", (status, refused))

    print("\na sign-in removed", flush=True)
    second = host.one_shot("account", "key", ben.address)
    second_key = said(second, "Key")
    host.run.secrets.add(second_key)
    status, _ = host.tool(second_key, "whoami")
    check("the operator makes the agent a second key, which works", second.returncode == 0 and status == 200, (second.stderr[-300:], status))
    listed = host.one_shot("account", "sign-ins", ben.address)
    lines = listed.stdout.splitlines()
    check("its sign-ins are listed, each once, with no key", listed.returncode == 0 and len(lines) == 2 and ben.key not in listed.stdout and second_key not in listed.stdout, listed.stdout)
    check("with when each was last used", all("last used never" not in line for line in lines), lines)
    second_id = lines[-1].split("\t")[0] if lines else ""
    removed = host.one_shot("account", "remove-sign-in", second_id)
    status, refused = host.tool(second_key, "whoami")
    check("once the operator removes the second, its next call gets 401", removed.returncode == 0 and status == 401 and refused.get("error") == "unauthorized", (removed.stderr[-300:], status))
    status, _ = ben.tool("whoami")
    check("control: the agent's first key still works", status == 200, status)


def removing_an_agent(host: real_hosts.Host) -> None:
    print("\nan agent removed", flush=True)
    carol = host.account("carol@example.com", "carol", "desk")
    notes_address = f"notes.carol~{host.domain}"
    host.one_shot("account", "agent", "add", notes_address)
    notes_key = said(host.one_shot("account", "key", notes_address), "Key")
    host.run.secrets.add(notes_key)
    removed = host.one_shot("account", "agent", "remove", carol.address)
    status, _ = carol.tool("whoami")
    check("a removed agent's key gets 401 at its next call", removed.returncode == 0 and status == 401, (removed.stderr[-300:], status))
    status, me = host.tool(notes_key, "whoami")
    check("control: its person's other agent still works", status == 200 and me.get("address") == notes_address, (status, me))
    again = host.one_shot("account", "agent", "add", carol.address)
    check("and its name is free to its person at once", again.returncode == 0 and said(again, "Address") == carol.address, again.stderr[-300:])
    status, _ = carol.tool("whoami")
    check("while the old key stays refused, as the new agent has none yet", status == 401, status)


def closing(host: real_hosts.Host) -> None:
    print("\nan account closed", flush=True)
    dan = host.account("dan@example.com", "dan", "desk")
    closed = host.one_shot("account", "close", "dan@example.com")
    status, _ = dan.tool("whoami")
    check("a closed account's key gets 401 at its next call", closed.returncode == 0 and status == 401, (closed.stderr[-300:], status))
    taken = host.one_shot("account", "add", "--email", "erin@example.com", "--name", "dan", "--agent", "desk")
    check("its name is refused to another person", taken.returncode != 0 and not said(taken, "Key"), taken.stdout)
    free = host.one_shot("account", "add", "--email", "erin@example.com", "--name", "erin", "--agent", "desk")
    host.run.secrets.add(said(free, "Key"))
    check("control: a free name is allowed for that person, with the same email address", free.returncode == 0 and bool(said(free, "Key")), free.stderr[-300:])
    reopened = host.one_shot("account", "add", "--email", "dan@example.com", "--name", "dan-again", "--agent", "desk")
    host.run.secrets.add(said(reopened, "Key"))
    check("and the closed account's email address is free for a new account", reopened.returncode == 0, reopened.stderr[-300:])


def per_person(host: real_hosts.Host) -> real_hosts.Agent:
    print(f"\nthe agents one person can have, with SPLINT_MAX_AGENTS_PER_OWNER={PER_PERSON}", flush=True)
    fay = host.account("fay@example.com", "fay", "one")
    added = [host.one_shot("account", "agent", "add", f"{name}.fay~{host.domain}") for name in ("two", "three")]
    check(f"control: the {PER_PERSON}rd is added", all(done.returncode == 0 for done in added), [done.stderr[-200:] for done in added])
    fourth = host.one_shot("account", "agent", "add", f"four.fay~{host.domain}")
    check(f"the {PER_PERSON + 1}th is refused", fourth.returncode != 0 and not said(fourth, "Address"), fourth.stdout)
    others = host.one_shot("account", "agent", "add", f"two.erin~{host.domain}")
    check("control: another person's agent is still added", others.returncode == 0, others.stderr[-300:])
    status, _ = fay.tool("whoami")
    check("and the person at the limit keeps the agents they have", status == 200, status)

    # Another session holds the agents' table so every add can count but none can add, which lines
    # them up as close as a real race could, and then lets go.
    gus = host.account("gus@example.com", "gus", "one")
    host.one_shot("account", "agent", "add", f"two.gus~{host.domain}")
    racers = [("account", "agent", "add", f"racer{number}.gus~{host.domain}") for number in range(RACERS)]
    with host.run.postgres.holding(
        host.name, "LOCK TABLE account_agents IN EXCLUSIVE MODE",
        "SELECT count(*) FROM pg_locks JOIN pg_class ON pg_class.oid = pg_locks.relation "
        "WHERE relname = 'account_agents' AND mode = 'ExclusiveLock' AND granted",
    ):
        running = host.one_shots_started(*racers)
        lined_up = real_hosts.wait_until(lambda: host.waiting_on_locks() == RACERS)
    racing = host.one_shots_finished(running)
    check(f"{RACERS} adds at once for a person's last place all get as far as the database", lined_up, host.waiting_on_locks())
    won = [done for done in racing if done.returncode == 0]
    count = host.sql("SELECT count(*) FROM account_agents WHERE account = (SELECT account FROM names WHERE name = 'gus')")
    check("and one of them gets it", len(won) == 1 and count == str(PER_PERSON), (len(won), count))
    status, _ = gus.tool("whoami")
    check("control: the person's first agent still works", status == 200, status)
    return fay


def keys_kept(host: real_hosts.Host, agent: real_hosts.Agent) -> None:
    print("\nthe file the agents' keys are sealed under", flush=True)
    status, _ = agent.tool("whoami")
    host.stop()
    aside = host.accounts_key.with_name("set-aside")
    host.accounts_key.rename(aside)
    refused = host.one_shot("account", "key", agent.address)
    check("a one-shot refuses without it, names it, and makes none", refused.returncode != 0 and str(host.accounts_key) in refused.stderr and not host.accounts_key.exists(), refused.stderr[-300:])
    host.start()
    check("a host whose agents' keys are kept won't start without it", host.stopped_by_itself() not in (None, 0) and not host.accounts_key.exists())
    check("and says which file", str(host.accounts_key).encode() in host.logged())
    aside.rename(host.accounts_key)
    check("control: with the file back it starts", host.started())
    again, _ = agent.tool("whoami")
    check("and a key that worked before still works", status == again == 200, (status, again))


def main() -> int:
    with real_hosts.Run() as run:
        host = run.host("host_a", SPLINT_MAX_AGENTS_PER_OWNER=str(PER_PERSON))
        early = host.one_shot("account", "add", "--email", "ana@example.com", "--name", "ana", "--agent", "desk")
        check("an account can't be made on a host that has never started", early.returncode != 0 and "start it once" in early.stderr, early.stderr[-300:])
        if not check("the host starts", host.started()):
            return run.exit_code()
        names(host)
        signing_in(host)
        removing_an_agent(host)
        closing(host)
        keys_kept(host, per_person(host))
        logs = host.logged() + "\n".join(host.one_shot_logs).encode()
        leaked = real_hosts.content_in(logs, run.secrets)
        check(f"none of the {len(run.secrets)} keys shown reaches the host's log or a one-shot's", not leaked, len(leaked))
    return run.exit_code()


if __name__ == "__main__":
    sys.exit(main())
