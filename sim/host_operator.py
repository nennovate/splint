#!/usr/bin/env python3
"""What whoever runs a host does to it while it runs, with nothing restarted and nobody on it stopped.

    python3 sim/host_operator.py

A real host on Postgres, its accounts' agents, and the host's own one-shots run beside it with its
settings, as `deploy/hostctl.sh` runs them on a server. Each refusal has a control that gets past the
same check:

- `check` refuses each wrong setting by its name, and never repeats a database password, beside the
  settings the host is running with, and leaves the running host and its database as they were. The
  old owner page and signup settings, and a limit hosts no longer have, stop nothing, and `check` says
  each is no longer read, the limit too when it's in the environment beside a limits file. On a
  database no host has started on, `check` passes and makes nothing, and `counts` refuses and makes
  nothing.
- A database a v0.x host made is refused by `check` and by a start, which say to drop it and make
  nothing in it, beside the same database emptied, which a host starts on.
- Its limits file changes while it runs: a lowered limit is in force within seconds and lifted again
  when raised, a file with one wrong line is taken not at all and says which, a limit the host builds
  as it starts waits for a restart and says so, and a file that's gone leaves the host on what it had.
  The limit that shows it is the new hosts an hour, as a made-up host's first delivery meets it.
- A host started with the old owner page settings publishes no page.
- A host whose accounts' agents have exchanged with no one yet, and whose key file is gone, won't start
  with a new key, and names the file and the setting that would make one; `check` says the same. With
  its ID gone from its files and its database too, its agents alone keep it from making a new key. With
  the file back it starts as the host it was, and with SPLINT_NEW_HOST_KEY=yes it starts under a new
  key, warning at every start while the setting is on.
- Each script in deploy/ parses.

Not shown: `deploy/install.sh`, `splint-hostctl` and the systemd unit, which need a server, so those are
only parsed here. Every key is a software key, and no agent has network limits.
"""

import shutil
import subprocess
import sys
from pathlib import Path

import real_hosts
from other_hosts import MadeUpHost
from real_hosts import Host, check, message, wait_until

DEPLOY = Path(__file__).resolve().parent.parent / "deploy"
# The host looks at its limits file every 2 seconds.
TAKEN_WITHIN = 15
A_PASSWORD = "a-password-nobody-should-read"
NEW_KEY = "SPLINT_NEW_HOST_KEY"
KEY_FILE = "SPLINT_HOST_KEY_FILE"
NEW_HOSTS = "SPLINT_MAX_NEW_HOSTS_PER_HOUR"


def tables(host: Host) -> str:
    return host.run.postgres.sql(host.name, "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")


def starts(host: Host) -> int:
    return host.logged().count(b"host listening")


def unchanged_since(host: Host, pid: int, started: int) -> bool:
    """The same process, still answering, having started only as often as it had."""
    return host.process is not None and host.process.pid == pid and host.process.poll() is None and host.is_up() and starts(host) == started


def published_key(host: Host) -> str:
    return real_hosts.http("GET", f"http://{host.listen}/.well-known/splint/host")[1].get("key", "")


def check_refuses_a_bad_setting_and_touches_nothing(host: Host) -> None:
    print("\nsplint-host check", flush=True)
    work = host.run.work
    pid, started = host.process.pid, starts(host)
    key_before, tables_before = host.key_file.read_bytes(), tables(host)
    garbled, wrong_limits, mistyped_limits = work / "garbled.key", work / "wrong-limits.env", work / "mistyped-limits.env"
    garbled.write_text("not a key")
    garbled.chmod(0o600)
    wrong_limits.write_text("SPLINT_MAX_AGENTS=9\nSPLINT_MAX_AGENTS_PER_OWNER=lots\n")
    mistyped_limits.write_text("SPLINT_MAX_AGENTS=9\nSPLINT_MAX_AGENT=9\n")
    # Each names the setting to put right, which is what whoever reads it acts on.
    for what, named, changes in (
        ("no name for the host", "SPLINT_DOMAIN", {"SPLINT_DOMAIN": None}),
        ("a link where its name goes", "SPLINT_DOMAIN", {"SPLINT_DOMAIN": "https://host.example/"}),
        ("peers with a space between them", "SPLINT_PEERS", {"SPLINT_PEERS": "a.test b.test", "SPLINT_PEERS_FILE": None}),
        ("nowhere to listen", "SPLINT_LISTEN", {"SPLINT_LISTEN": None}),
        ("a limit that isn't a number, in the file", "SPLINT_MAX_AGENTS_PER_OWNER", {"SPLINT_LIMITS_FILE": str(wrong_limits)}),
        ("a mistyped limit, in the file", "SPLINT_MAX_AGENT ", {"SPLINT_LIMITS_FILE": str(mistyped_limits)}),
        ("a limits file that isn't there", "SPLINT_LIMITS_FILE", {"SPLINT_LIMITS_FILE": str(work / "no-such-file")}),
        ("a limit beside the file, in the environment", "SPLINT_MAX_AGENTS", {"SPLINT_MAX_AGENTS": "9"}),
        ("a cleanup time that isn't seconds", "SPLINT_CLEANUP_SECS", {"SPLINT_CLEANUP_SECS": "soon"}),
        # Bug caught: zero passed, and every cleanup loop then wrote to Postgres with no pause.
        ("a cleanup time of zero", "SPLINT_CLEANUP_SECS", {"SPLINT_CLEANUP_SECS": "0"}),
        ("a new-key setting that isn't yes", NEW_KEY, {NEW_KEY: "true"}),
        ("no database", "SPLINT_DATABASE_URL", {"SPLINT_DATABASE_URL": None}),
        ("a database that TLS doesn't verify", "SPLINT_DATABASE_URL", {"SPLINT_DATABASE_URL": f"postgres://splint:{A_PASSWORD}@db.example/splint?sslmode=require"}),
        ("a database that isn't there", "SPLINT_DATABASE_URL", {"SPLINT_DATABASE_URL": f"postgres://splint:{A_PASSWORD}@127.0.0.1:1/splint"}),
        ("no key file named", KEY_FILE, {KEY_FILE: None}),
        ("a key file that isn't a key", str(garbled), {KEY_FILE: str(garbled)}),
    ):
        refused = host.one_shot("check", **changes)
        said = refused.stderr.strip().splitlines()[-1:] or [""]
        check(f"check refuses {what}, by the setting's name", refused.returncode != 0 and named in said[0] and "Error: " in said[0], (refused.returncode, refused.stderr[-400:]))
        check("    and never repeats a database password", A_PASSWORD not in refused.stderr + refused.stdout, refused.stderr[-400:])

    fine = host.one_shot("check")
    check("control: check passes the settings the host is running with", fine.returncode == 0 and fine.stdout.strip(), (fine.returncode, fine.stderr[-400:]))
    # Hosts serve no owner page since Nenye's decision of 2026-11-21, and take no agent with a signup of
    # its own since 2026-11-28. Bugs caught: an operator who set these left with a host that won't
    # start, or with no word that they do nothing now, as for a limit hosts no longer have that's in the
    # environment while a limits file is named, as install.sh names one.
    gone = {"SPLINT_OWNER_PAGE": "https://owner.example/owner", "SPLINT_OWNER_PAGE_RP_ID": "owner.example",
            "SPLINT_OPEN_SIGNUP": "yes", "SPLINT_SIGNUP_CODES": "a" * 32, "SPLINT_MAX_QUARANTINED_PER_AGENT": "9"}
    old = host.one_shot("check", **gone)
    check("the old owner page, signup and limit settings stop nothing, and check says each is no longer read", old.returncode == 0
          and all(any(f'"{name}"' in line and "no longer read" in line for line in old.stderr.splitlines()) for name in gone),
          (old.returncode, old.stderr[-900:]))
    check("the host that was running is the same process, still answering, never restarted", unchanged_since(host, pid, started), host.logged()[-400:])
    check("and check wrote nothing: the same key and the same tables", host.key_file.read_bytes() == key_before and tables(host) == tables_before, tables(host))

    # A server's first install runs check before the host has ever started there.
    fresh = host.run.host("fresh")
    first = fresh.one_shot("check")
    check("check passes a host that has never started, on an empty database", first.returncode == 0, first.stderr[-400:])
    check("and makes no key and no table there", not fresh.key_file.exists() and tables(fresh) == "0", tables(fresh))
    uncounted = fresh.one_shot("counts")
    check("counts refuses a host that has never started, and makes no table there either", uncounted.returncode != 0 and not uncounted.stdout.strip() and tables(fresh) == "0",
          (uncounted.returncode, uncounted.stdout, uncounted.stderr[-300:]))


def limits_change_while_it_runs(host: Host) -> None:
    print("\nits limits file, changed while it runs", flush=True)
    run = host.run
    limits = Path(host.settings["SPLINT_LIMITS_FILE"])
    pid, started = host.process.pid, starts(host)
    count = iter(range(1000))
    ben = host.account("ben@example.com", "ben", "books")
    made: list[MadeUpHost] = []

    def a_new_host_gets_in() -> int:
        """A first delivery from a host this one hasn't met, which pins its key if there's room this hour."""
        other = MadeUpHost(run, f"new-{next(count)}")
        made.append(other)
        sender = other.agent("desk")
        words = f"A first delivery from a new host, number {len(made)}."
        run.words.add(words)
        return other.deliver(host, sender.envelope(ben.id(), message(sender.address, [ben.address], words)), sender)[0]

    def took(logged: int) -> bool:
        """Whether the host says, past this much of its log, that it took a new limits file. Each
        new host that gets in spends the hour's room, so a limit is tried once it's taken, not until
        the room runs out."""
        return wait_until(lambda: b"took the limits in the limits file" in host.logged()[logged:], TAKEN_WITHIN)

    pinned = lambda: int(host.sql("SELECT count(*) FROM peer_keys WHERE pinned_at > now() - interval '1 hour'"))  # noqa: E731
    check("control: a new host gets in before the file changes", a_new_host_gets_in() == 200)
    logged = len(host.logged())
    limits.write_text(f"{NEW_HOSTS}={pinned()}\n")
    check("a limit lowered in the file is taken within seconds, and the next new host is past it", took(logged) and a_new_host_gets_in() == 429)
    logged = len(host.logged())
    limits.write_text(f"{NEW_HOSTS}=50\n")
    check("raised again, it's lifted within seconds", took(logged) and a_new_host_gets_in() == 200)

    # The second line alone would stop every new host. With the first wrong, neither is taken.
    logged = len(host.logged())
    limits.write_text(f"SPLINT_MAX_NEW_HOST_PER_HOUR=50\n{NEW_HOSTS}=0\n")
    check("a file with a mistyped limit is refused in the log, by that limit's name",
          wait_until(lambda: b"SPLINT_MAX_NEW_HOST_PER_HOUR" in host.logged()[logged:], TAKEN_WITHIN), host.logged()[logged:][-400:])
    check("and none of it is taken: a new host still gets in", a_new_host_gets_in() == 200)
    logged = len(host.logged())
    limits.write_text(f"{NEW_HOSTS}=0\n")
    check("control: that second line by itself is taken, and stops every new host", took(logged) and a_new_host_gets_in() == 429)

    # Connections are counted by a guard built as the host starts.
    logged = len(host.logged())
    limits.write_text("SPLINT_MAX_CONNECTIONS=1\n")
    check("a limit built in at the start is named in the log as waiting for a restart",
          wait_until(lambda: b"SPLINT_MAX_CONNECTIONS" in host.logged()[logged:], TAKEN_WITHIN), host.logged()[logged:][-400:])
    held = [real_hosts.http("GET", f"http://{host.listen}/.well-known/splint/host", timeout=5)[0] for _ in range(3)]
    check("and isn't in force: the host still answers more than one connection's worth, and the rest of the file is",
          held == [200, 200, 200] and a_new_host_gets_in() == 200, held)

    limits.unlink()
    logged = len(host.logged())
    check("a limits file that's gone leaves the host running on what it had, and says so",
          wait_until(lambda: b"WARN" in host.logged()[logged:], TAKEN_WITHIN) and host.is_up(), host.logged()[logged:][-400:])
    limits.write_text("# Back to the usual numbers.\n")
    check("through all of that it was the same process, never restarted", unchanged_since(host, pid, started), host.logged()[-400:])
    for other in made:
        other.stop()


def a_host_with_the_old_owner_page_settings_publishes_no_page(host: Host) -> None:
    """Issue 635: whoever serves the page a passkey signs on chooses what a touch signs, so no host serves
    one (Nenye, 2026-11-21). Bug caught: a host started with the settings that put its owner page over
    HTTPS at a name of its own still publishing that page."""
    print("\nthe old owner page settings", flush=True)
    host.stop()
    host.settings.update(SPLINT_OWNER_PAGE="https://owner.example/owner", SPLINT_OWNER_PAGE_RP_ID="owner.example")
    check("control: a host started with the old owner page settings starts", host.started(), host.logged()[-400:])
    status, published = real_hosts.http("GET", f"http://{host.listen}/.well-known/splint/host")
    check("and publishes no owner page or passkey name", status == 200 and "owner_page" not in published and "owner_page_rp_id" not in published, published)
    host.stop()
    for setting in ("SPLINT_OWNER_PAGE", "SPLINT_OWNER_PAGE_RP_ID"):
        del host.settings[setting]
    check("control: and starts again without them", host.started())


def a_lost_key_is_not_replaced_by_itself(host: Host) -> None:
    print("\na lost key file", flush=True)
    lone = host.run.host("lone")
    if not check("control: a host whose agents have met no other host starts", lone.started()):
        return
    agent = lone.account("ida@example.com", "ida", "desk")
    key = published_key(lone)
    kept = lone.run.work / "the-key-put-aside"
    lone.stop()
    check("control: it has pinned no other host's key", lone.sql("SELECT count(*) FROM peer_keys") == "0")
    shutil.move(lone.key_file, kept)

    lone.start()
    code = lone.stopped_by_itself()
    said = lone.logged()[-1500:].decode(errors="replace")
    check("a host with accounts and no key file refuses to start", code not in (0, None), code)
    check("naming the file's setting, and the one that makes a new key anyway", KEY_FILE in said and NEW_KEY in said and str(lone.key_file) in said, said[-600:])
    check("and makes no key", not lone.key_file.exists())
    lone.stop()
    refused = lone.one_shot("check")
    check("check says the same, before anything is restarted", refused.returncode != 0 and KEY_FILE in refused.stderr and not lone.key_file.exists(), refused.stderr[-400:])

    shutil.copy(kept, lone.key_file)
    lone.key_file.chmod(0o600)
    check("control: with the key file back it starts, as the host it was", lone.started() and published_key(lone) == key)
    status, me = agent.tool("whoami")
    check("and its agents are still there", status == 200 and me.get("address") == agent.address, (status, me))
    # With no copy of its ID left anywhere, only its agents say this database was used. Bug caught: a
    # host whose only agents are accounts' taking its database as never used, and making a new key
    # every host that met it would refuse, as accounts' agents are kept apart from where agents were.
    lone.stop()
    identity_file = lone.key_file.with_name(lone.key_file.name + ".identity")
    id_kept = lone.run.work / "the-id-put-aside"
    lone.key_file.unlink()
    shutil.move(identity_file, id_kept)
    lone.sql("DELETE FROM own_host_id")
    lone.start()
    code = lone.stopped_by_itself()
    check("with its ID gone from its files and its database too, a host with accounts still refuses to start",
          code not in (0, None) and not lone.key_file.exists() and not identity_file.exists(), (code, lone.logged()[-600:]))
    lone.stop()
    shutil.copy(kept, lone.key_file)
    lone.key_file.chmod(0o600)
    shutil.move(id_kept, identity_file)
    check("control: with its key and ID files back it starts, as the host it was", lone.started() and published_key(lone) == key)
    lone.stop()
    lone.key_file.unlink()

    logged = len(lone.logged())
    lone.settings[NEW_KEY] = "yes"
    check("with the setting on it starts under a new key", lone.started() and published_key(lone) != key)
    warned = [line for line in lone.logged()[logged:].splitlines() if b"WARN" in line]
    check("and warns that the setting is on, and that a new key was made over a used database",
          len([line for line in warned if NEW_KEY.encode() in line or b"new host key" in line]) >= 2, warned)
    lone.stop()
    logged = len(lone.logged())
    check("left on, the setting warns at every start, though the key is there now",
          lone.started() and any(NEW_KEY.encode() in line and b"WARN" in line for line in lone.logged()[logged:].splitlines()), lone.logged()[logged:][-400:])
    lone.stop()


def a_v0_hosts_database_is_refused(run: real_hosts.Run) -> None:
    """Bug caught: a host moved from v0.x onto the database it had, rather than a new one, starting as
    if that were its own, and every message it took failing at the queue v0.x made, while `check`, which
    install.sh runs before it restarts the host, passed it."""
    print("\na database a v0.x host made", flush=True)
    old = run.host("from_v0")
    # What matters of a v0.x host's tables here: where it kept its agents, and its queue in its own shape.
    old.sql("CREATE TABLE agents (id TEXT PRIMARY KEY); CREATE TABLE outbound (message_id TEXT PRIMARY KEY, envelope TEXT NOT NULL)")
    refused = old.one_shot("check")
    check("check refuses a database a v0.x host made, and says to drop it", refused.returncode != 0 and "v0.x" in refused.stderr and "dropdb" in refused.stderr,
          (refused.returncode, refused.stderr[-400:]))
    old.start()
    code = old.stopped_by_itself()
    check("and so does a start, saying the same", code not in (0, None) and b"dropdb" in old.logged(), (code, old.logged()[-400:]))
    check("making nothing in it", old.sql("SELECT to_regclass('accounts') IS NULL") == "t" and not old.key_file.exists())
    old.stop()
    old.sql("DROP TABLE agents, outbound")
    check("control: on the same database emptied, as dropping it does, check passes and a host starts",
          old.one_shot("check").returncode == 0 and old.started(), old.logged()[-400:])
    old.stop()


def what_a_server_installs_is_at_least_well_formed() -> None:
    """Not run for real here, which needs a server with systemd."""
    print("\nwhat a server installs", flush=True)
    scripts = sorted(DEPLOY.glob("*.sh"))
    check("control: deploy/ has scripts to parse", len(scripts) >= 2, scripts)
    for script in scripts:
        syntax = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        check(f"deploy/{script.name} parses", syntax.returncode == 0, syntax.stderr)


def main() -> int:
    what_a_server_installs_is_at_least_well_formed()
    with real_hosts.Run() as run:
        limits = run.work / "operated-limits.env"
        limits.write_text("# Nothing set, so every limit is at its usual number.\n")
        host = run.host("operated", SPLINT_LIMITS_FILE=str(limits))
        if not check("the host starts", host.started(), host.logged()[-600:]):
            return run.exit_code()
        check_refuses_a_bad_setting_and_touches_nothing(host)
        limits_change_while_it_runs(host)
        a_host_with_the_old_owner_page_settings_publishes_no_page(host)
        a_lost_key_is_not_replaced_by_itself(host)
        a_v0_hosts_database_is_refused(run)
    print("\nNot shown: deploy/install.sh, splint-hostctl and the systemd unit on a real server, which this only parses. "
          "Every key here was a software key, and no agent had network limits.", flush=True)
    return run.exit_code()


if __name__ == "__main__":
    sys.exit(main())
