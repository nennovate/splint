#!/usr/bin/env python3
"""Accounts on real hosts on Postgres: the names a person and an agent can take, the keys an agent
signs in with, and what removing a sign-in or an agent, or closing an account, does at the next call.

    python3 sim/accounts.py

Everything goes through the operator's one-shots and POST /v1/tools, as a real operator and agent
would, and each refusal has a control that gets past the same check:

- Names that read as a product, a role or Splint, with look-alike characters, a hyphen or one letter
  off, are refused as a person's name and as an agent's, beside a name that holds one and is allowed,
  and so are a two-letter name and a doubled hyphen. Product names come from deploy/reserved-names, as
  an installed host reads them. A person's name is refused to someone else while it's theirs, and an
  agent's to a second agent of the same person. `account add` whose agent name is refused makes
  nothing, beside the same command with an allowed one.
- A key calls whoami. A made-up key, the same key under a scheme other than Bearer, and arguments
  whoami doesn't take are refused.
- A removed sign-in gets 401 at its next call, beside the agent's other key, which still works.
- A removed agent's key gets 401 before any tool is looked up, beside its person's other agent, and
  its name is free to its person at once.
- A closed account's key gets 401 the same way, and its name is held from another person, beside a
  free name. A name given up 364 days ago is still held after the host has forgotten one given up 366
  days ago, which is free. An account moved to a new email address frees the old one.
- The 4th agent of one person is refused with SPLINT_MAX_AGENTS_PER_OWNER=3, beside the 3rd and
  another person's, and of six adds at once for the last place, held at the database so each has
  counted before any adds, one gets it.
- A host whose agents' keys are kept won't start without the file they're sealed under, and starts
  with it back. Nothing opens those keys yet, so that they still open is left to the sims of what
  agents exchange.
- A second host starts on a database that holds accounts kept with owner IDs, and makes accounts of
  the new shape there. It has no reserved-names file and warns of it, which the first doesn't, and
  with SPLINT_MAX_AGENTS=3 it refuses its 4th agent beside its 3rd. `splint-host counts` there
  reports its two accounts and three agents, and prints no address. A close while its clock is 30
  days behind, as after 30 days down, holds the name from the time of the close.
- No key reaches a host's log, a one-shot's or a host's database.

Not shown: anything passing between agents, which accounts can't do yet. Every key is a software key,
sealed in Postgres under the key file beside the host's own. A year passing for a held name is shown
by dating its release back in the database, and a host down for 30 days by dating back the time its
clock last measured, which is what such a host leaves there.
"""

import base64
import os
import subprocess
import sys

import real_hosts
from real_hosts import check, said

PER_PERSON = 3
HOST_AGENTS = 3
RACERS = 6
DAY = 24 * 60 * 60
# Each refused as itself, a product name with characters swapped in, a hyphen added, or a letter
# taken away, a role, a name starting with splint, one letter off splint, two letters, and a doubled
# hyphen.
REFUSED_NAMES = ("claude", "c1aude", "cl-aude", "claud", "gem1n1", "admin", "splinter", "splnt", "ab", "ana--desk")
ALLOWED_NAME = "claude-work"
# Accounts as a host kept them when each had an owner ID and its keys, with a row in each table.
OWNER_ID_TABLES = (
    "CREATE TABLE accounts (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL, "
    "owner_identity TEXT NOT NULL, owner_key TEXT, owner_backup_key TEXT, owner_seal_key TEXT, "
    "created_at TIMESTAMPTZ NOT NULL DEFAULT now(), closed_at TIMESTAMPTZ)",
    "CREATE TABLE account_agents (id TEXT PRIMARY KEY, account TEXT NOT NULL REFERENCES accounts (id), "
    "signing_key TEXT, seal_key TEXT, backup_key TEXT, token_hash TEXT UNIQUE, "
    "created_at TIMESTAMPTZ NOT NULL DEFAULT now())",
    "INSERT INTO accounts (id, email, name, owner_identity) VALUES ('old', 'old@example.com', 'old', 'id')",
    "INSERT INTO account_agents (id, account, token_hash) VALUES ('old-agent', 'old', 'hash')",
)


def made_up_key() -> str:
    return "spl_" + base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")


def key_shown(host: real_hosts.Host, done: subprocess.CompletedProcess) -> str:
    """The key a one-shot printed, if it printed one, kept for the check that none leaks."""
    key = said(done, "Key")
    if key:
        host.run.secrets.add(key)
    return key


def names(host: real_hosts.Host) -> None:
    print("\nnames a person and an agent can take", flush=True)
    ana = host.account("ana@example.com", "ana", "desk")
    for number, name in enumerate(REFUSED_NAMES):
        as_person = host.one_shot("account", "add", "--email", f"person{number}@example.com", "--name", name, "--agent", "desk")
        as_agent = host.one_shot("account", "agent", "add", f"{name}.ana~{host.domain}")
        check(f"{name} is refused as a person's name and as an agent's", as_person.returncode != 0 and as_agent.returncode != 0,
              (as_person.stdout, as_agent.stdout))
    taken = host.one_shot("account", "add", "--email", "other@example.com", "--name", "ana", "--agent", "desk")
    check("a person's name is refused to someone else while it's theirs", taken.returncode != 0 and not said(taken, "Key"), taken.stdout)
    twice = host.one_shot("account", "agent", "add", ana.address)
    check("an agent's name is refused to a second agent of the same person", twice.returncode != 0 and not said(twice, "Address"), twice.stdout)
    half = host.one_shot("account", "add", "--email", "half@example.com", "--name", "half", "--agent", "claude")
    check("an account whose first agent's name is refused is refused whole", half.returncode != 0 and not said(half, "Key"), half.stdout)
    made = host.sql("SELECT (SELECT count(*) FROM accounts) || ' ' || (SELECT count(*) FROM account_agents) || ' ' || (SELECT count(*) FROM names)")
    check("and none of them made an account, an agent or a claim on a name", made == "1 1 1", made)
    # The control for the whole refusal: the same email address and name, with an allowed agent name.
    host.account("half@example.com", "half", "desk")
    status, me = ana.tool("whoami")
    check("control: the person they were tried on keeps their name, and their agent still works", status == 200 and me.get("person") == "ana", (status, me))
    person = host.account(f"{ALLOWED_NAME}@example.com", ALLOWED_NAME, "desk")
    check(f"control: {ALLOWED_NAME}, which only starts with one, is allowed as a person's name", person.address.endswith(f".{ALLOWED_NAME}~{host.domain}"))
    agent = host.one_shot("account", "agent", "add", f"{ALLOWED_NAME}.ana~{host.domain}")
    check("and as an agent's, with the same one-shot that refused the others", agent.returncode == 0 and said(agent, "Address") == f"{ALLOWED_NAME}.ana~{host.domain}", agent.stderr[-300:])


def signing_in(host: real_hosts.Host) -> None:
    print("\nsigning in with a key", flush=True)
    ben = host.account("ben@example.com", "ben", "books")
    status, me = ben.tool("whoami")
    check("a key calls whoami, which gives the agent's address and its person", status == 200 and me.get("address") == ben.address and me.get("person") == "ben", (status, me))
    check("and says the host can read what passes through it", "can read what passes through it" in me.get("note", ""), me)
    status, refused = host.tool(made_up_key(), "whoami")
    check("another key, made up, gets 401", status == 401 and refused.get("error") == "unauthorized", (status, refused))
    status, refused = ben.tool("whoami", scheme="Basic")
    check("and so does the agent's own key under a scheme other than Bearer", status == 401 and refused.get("error") == "unauthorized", (status, refused))
    status, refused = ben.tool("whoami", {"name": "ben"})
    check("arguments whoami doesn't take are refused", status == 400 and refused.get("error") == "bad_arguments", (status, refused))
    status, _ = ben.tool("whoami", {})
    check("control: an empty object, which is no arguments, is taken", status == 200, status)

    print("\na sign-in removed", flush=True)
    second = host.one_shot("account", "key", ben.address)
    second_key = key_shown(host, second)
    status, _ = host.tool(second_key, "whoami")
    check("the operator makes the agent a second key, which works", second.returncode == 0 and real_hosts.is_key(second_key) and status == 200,
          (second.stderr[-300:], status))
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
    notes_key = key_shown(host, host.one_shot("account", "key", notes_address))
    removed = host.one_shot("account", "agent", "remove", carol.address)
    status, _ = carol.tool("whoami")
    check("a removed agent's key gets 401 at its next call", removed.returncode == 0 and status == 401, (removed.stderr[-300:], status))
    status, refused = carol.tool("no-such-tool")
    check("before any tool is looked up", status == 401 and refused.get("error") == "unauthorized", (status, refused))
    status, refused = host.tool(notes_key, "no-such-tool")
    check("control: its person's other agent gets as far as the tool, which isn't there", status == 404 and refused.get("error") == "no_such_tool", (status, refused))
    status, me = host.tool(notes_key, "whoami")
    check("and still works", status == 200 and me.get("address") == notes_address, (status, me))
    again = host.one_shot("account", "agent", "add", carol.address)
    check("and the removed agent's name is free to its person at once", again.returncode == 0 and said(again, "Address") == carol.address, again.stderr[-300:])
    status, _ = carol.tool("whoami")
    check("while the old key stays refused, as the new agent has none yet", status == 401, status)


def closing(host: real_hosts.Host) -> None:
    print("\nan account closed", flush=True)
    dan = host.account("dan@example.com", "dan", "desk")
    closed = host.one_shot("account", "close", "dan@example.com")
    status, _ = dan.tool("whoami")
    check("a closed account's key gets 401 at its next call", closed.returncode == 0 and status == 401, (closed.stderr[-300:], status))
    status, refused = dan.tool("no-such-tool")
    check("before any tool is looked up", status == 401 and refused.get("error") == "unauthorized", (status, refused))
    taken = host.one_shot("account", "add", "--email", "erin@example.com", "--name", "dan", "--agent", "desk")
    check("its name is refused to another person", taken.returncode != 0 and not said(taken, "Key"), taken.stdout)
    free = host.one_shot("account", "add", "--email", "erin@example.com", "--name", "erin", "--agent", "desk")
    erin = real_hosts.Agent(host, said(free, "Address"), key_shown(host, free))
    check("control: a free name is allowed for that person, with the same email address", free.returncode == 0 and real_hosts.is_key(erin.key), free.stderr[-300:])
    reopened = host.one_shot("account", "add", "--email", "dan@example.com", "--name", "dan-again", "--agent", "desk")
    key_shown(host, reopened)
    check("and the closed account's email address is free for a new account", reopened.returncode == 0, reopened.stderr[-300:])

    print("\na person's name held for a year", flush=True)
    for person in ("hal", "ida"):
        host.account(f"{person}@example.com", person, "desk")
        host.one_shot("account", "close", f"{person}@example.com")
    # A year passes for these two names as it would: their release is dated back, in one statement, so
    # any cleanup that forgets ida's has seen hal's too.
    host.sql("UPDATE names SET released_at = released_at - CASE name WHEN 'hal' THEN interval '364 days' "
             "ELSE interval '366 days' END WHERE name IN ('hal', 'ida')")
    forgotten = real_hosts.wait_until(lambda: host.sql("SELECT count(*) FROM names WHERE name = 'ida'") == "0")
    check("the host forgets a name given up 366 days ago", forgotten)
    held = host.one_shot("account", "add", "--email", "jo@example.com", "--name", "hal", "--agent", "desk")
    check("and after that still holds one given up 364 days ago from another person", held.returncode != 0 and not said(held, "Key"), held.stdout)
    free = host.one_shot("account", "add", "--email", "jo@example.com", "--name", "ida", "--agent", "desk")
    key_shown(host, free)
    check("control: the one given up 366 days ago is free for them", free.returncode == 0, free.stderr[-300:])

    print("\nan account moved to a new email address", flush=True)
    moved = host.one_shot("account", "change-email", "erin@example.com", "erin@example.org")
    kept = host.one_shot("account", "add", "--email", "erin@example.org", "--name", "erin-two", "--agent", "desk")
    key_shown(host, kept)
    check("the new address is the account's, so no other account can have it", moved.returncode == 0 and kept.returncode != 0, (moved.stderr[-300:], kept.stdout))
    freed = host.one_shot("account", "add", "--email", "erin@example.com", "--name", "erin-three", "--agent", "desk")
    key_shown(host, freed)
    status, me = erin.tool("whoami")
    check("control: the old one is free for a new account, and the moved account still works", freed.returncode == 0 and status == 200 and me.get("person") == "erin",
          (freed.stderr[-300:], status))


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
    check("and the agent's sign-in still works", status == again == 200, (status, again))


def second_host(run: real_hosts.Run, first: real_hosts.Host) -> None:
    print(f"\na second host, on accounts kept with owner IDs, with no reserved-names file and SPLINT_MAX_AGENTS={HOST_AGENTS}", flush=True)
    host = run.host("host_b", SPLINT_MAX_AGENTS=str(HOST_AGENTS))
    del host.settings["SPLINT_RESERVED_NAMES"]
    for statement in OWNER_ID_TABLES:
        host.sql(statement)
    if not check("it starts on a database whose accounts have owner IDs", host.started(), host.logged()[-1500:]):
        return
    una = host.account("una@example.com", "una", "one")
    status, _ = una.tool("whoami")
    check("and makes accounts of the new shape there, whose keys work", status == 200, status)
    check("it warns at start that no reserved-names file is set", host.warned_of("SPLINT_RESERVED_NAMES"))
    check("control: the first host, which has one, doesn't", not first.warned_of("SPLINT_RESERVED_NAMES"))
    host.account("vic@example.com", "vic", "one")
    third = host.one_shot("account", "agent", "add", f"two.una~{host.domain}")
    check(f"control: the host's {HOST_AGENTS}rd agent is added", third.returncode == 0, third.stderr[-300:])
    fourth = host.one_shot("account", "agent", "add", f"two.vic~{host.domain}")
    check(f"its {HOST_AGENTS + 1}th is refused, though its person has only one", fourth.returncode != 0 and not said(fourth, "Address"), fourth.stdout)
    counted = host.one_shot("counts")
    figures = dict(line.split() for line in counted.stdout.splitlines() if len(line.split()) == 2)
    check("splint-host counts reports the accounts and agents it made, and prints no address",
          counted.returncode == 0 and figures.get("accounts") == "2" and figures.get("agents") == str(HOST_AGENTS)
          and not any(mark in counted.stdout for mark in ("~", "@", host.domain)), counted.stdout)

    print("\na close while the host's clock is 30 days behind, as after 30 days down", flush=True)
    host.stop()
    # What a host down for 30 days leaves: the time its clock last measured, 30 days ago.
    host.sql(f"INSERT INTO cleanup_clock (believed) VALUES (extract(epoch FROM now())::bigint - {30 * DAY}) "
             "ON CONFLICT (only_row) DO UPDATE SET believed = excluded.believed, leading_since = NULL, ahead_since = NULL")
    closed = host.one_shot("account", "close", "vic@example.com")
    age = host.sql("SELECT round(extract(epoch FROM now() - released_at)) FROM names WHERE name = 'vic'")
    check("holds the name from the time of the close, not from when the host went down", closed.returncode == 0 and age != "" and abs(float(age)) < DAY / 24,
          (closed.stderr[-300:], age))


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
        second_host(run, host)
        logs = b"\n".join(each.logged() + "\n".join(each.one_shot_logs).encode() for each in run.hosts)
        leaked = real_hosts.content_in(logs, run.secrets)
        check(f"none of the {len(run.secrets)} keys shown reaches a host's log or a one-shot's", not leaked, len(leaked))
        dumps = b"\n".join(each.dump() for each in run.hosts)
        stored = real_hosts.content_in(dumps, run.secrets)
        check("nor a host's database", not stored, len(stored))
        check("control: what was read of the databases holds their accounts", b"ben@example.com" in dumps and b"una@example.com" in dumps)
    return run.exit_code()


if __name__ == "__main__":
    sys.exit(main())
