#!/usr/bin/env python3
"""A host's ID, with real hosts on Postgres and their accounts' agents: a key that changes, and hosts
that follow it.

    python3 sim/host_id.py

A host used to be its domain and one bare key, pinned by every host that met it. A new key, rotated or
after a loss, meant every one of those operators re-pinned it by hand. Now a host has an ID that commits
to a backup key from a recovery code, and publishes it beside its key. A host that pinned it follows a
key change by itself when the ID shows a valid successor, and refuses anything else. Each refusal has a
control:

- A rotation is followed with nothing restarted and no peers file changed, a forged delivery that gets
  there first refused, and Ana's next message reaches Ben on its first try.
- A host whose key is lost won't start with a new one, and recovers with its code, which shows the next
  code. Ben's host follows the recovery by itself, and a thief holding the key from before is refused.
- A thief's key still passes at a host that hasn't heard of a recovery, until that delivery has the host
  look, and then it's refused.
- Whoever serves Ana's host's name with its ID and key from before, an ID of its own, or a key and no ID
  is refused, once Ben's host has looked, and the pin stays.
- Slow pages of hosts someone keeps pinned can't shut a real change out of a look.
- A rebuilt server comes back as the host it was from a backup, with `key restore`, and with `key
  recover --identity` under a new key that the other host follows.

What a host remembers of its looks at other hosts is kept in memory, so restarting Ben's host stands in
for the minute or the hour passing, with no clock to skew.

What this can't show: a real thief who holds a name's TLS certificate. A host started at the same
address stands in for whoever serves the name, which over plain HTTP on loopback is anyone who can listen
on that port. Every key is a software key.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import real_hosts
from other_hosts import Forged, MadeUpHost
from real_hosts import Agent, Host, arrived, check, message, quoted, wait_until, word

PAGE = "/.well-known/splint/host"
# A host reads its ID file every 2 seconds.
TAKEN_SECS = 8
# How many pages of pinned hosts a host reads at once.
LOOKS_AT_ONCE = 4


def key_command(key_file: Path, *arguments: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    """`splint-host key ...`, as an operator runs it beside the running host."""
    return subprocess.run(
        [str(real_hosts.HOST), "key", *arguments], env={**os.environ, "NO_COLOR": "1", "SPLINT_HOST_KEY_FILE": str(key_file)},
        input=stdin, capture_output=True, text=True, timeout=30,
    )


def code_in(output: str) -> str | None:
    """The recovery code a command printed, on its own indented line."""
    for line in output.splitlines():
        if line.startswith("    ") and re.fullmatch(r"[a-z0-9]{4}(-[a-z0-9]{1,4}){6}", line.strip()):
            return line.strip()
    return None


def page(domain: str) -> dict:
    status, answer = real_hosts.http("GET", f"http://{domain}{PAGE}")
    return answer if status == 200 else {}


def pin(at: Host, of: str) -> tuple[str, str]:
    """What a host has pinned for another: its key, and its encoded ID or nothing."""
    row = at.sql(f"SELECT key || '|' || identity FROM peer_keys WHERE domain = '{of}'")
    key, _, identity = row.partition("|")
    return key, identity


@dataclass
class World:
    run: real_hosts.Run
    a: Host
    b: Host
    ana: Agent
    ben: Agent
    # An agent whose key a thief holds, which names itself at whichever host a delivery says it's from.
    thief: Forged
    code: str = ""
    rotated_key: Path | None = None
    count: int = 0

    def words(self, about: str) -> str:
        self.count += 1
        words = f"{about}, number {self.count}."
        self.run.words.add(words)
        return words


def arrives(sender: Agent, recipient: Agent, words: str) -> bool:
    """Whether a new message gets from one agent to the other, however long the sender's host backs off."""
    status, _ = sender.tool("send", {"to": recipient.address, "text": words})

    def there() -> bool:
        sender.host.sql("UPDATE outbound SET next_attempt_at = now() WHERE status = 'pending'")
        return arrived(recipient, words, 0) != ""

    return status == 200 and wait_until(there)


def arrives_first_time(sender: Agent, recipient: Agent, words: str) -> tuple[bool, object]:
    """Whether a new message is delivered on its first try, with no backoff skipped."""
    status, answer = sender.tool("send", {"to": recipient.address, "text": words})
    thread = answer.get("thread", "")
    delivered = status == 200 and wait_until(lambda: word(sender, thread)[0] == "delivered")
    tries = sender.host.sql(f"SELECT attempts FROM outbound WHERE message_id IN (SELECT c.copy_id FROM copies AS c JOIN messages AS m ON m.seq = c.message WHERE m.from_me AND m.text = {quoted(words)})")
    return delivered and tries == "1", (word(sender, thread), tries)


def deliver_naming(world: World, from_host: str, proof_key: Path, about: str, source: str | None = None) -> int:
    """A delivery to Ben's host naming any host, from an agent there whose key the thief holds, with a
    proof signed by this key, from one network if `source` says which."""
    envelope = world.thief.envelope(world.ben.id(), message(f"thief.x~{from_host}", [world.ben.address], world.words(about)))
    return real_hosts.deliver(world.b.domain, envelope, world.thief.identity, from_host, proof_key, source)[0]


def forged_from_a(world: World, proof_key: Path, about: str) -> int:
    """A delivery to Ben's host naming Ana's, with a proof signed by this key."""
    return deliver_naming(world, world.a.domain, proof_key, about)


def forget_looks(world: World) -> None:
    """Ben's host, restarted, as it is once the minute or the hour since its last look has passed."""
    world.b.stop()
    if not world.b.started():
        raise RuntimeError("Ben's host didn't come back")


def some_key(world: World, name: str) -> Path:
    path = world.run.work / f"{name}.der"
    real_hosts.new_key(path)
    return path


def a_rotation_is_followed(world: World) -> None:
    """Bug: a host that changes its key is refused by every host that met it until each operator acts."""
    print("\na rotation", flush=True)
    a, b, ana, ben = world.a, world.b, world.ana, world.ben
    check("control: Ana and Ben exchange", arrives(ana, ben, world.words("So Ben's host pins Ana's")) and arrives(ben, ana, world.words("And Ana's pins Ben's")))
    published = page(a.domain)
    check("Ana's host publishes an ID beside its key", bool(published.get("identity")) and bool(published.get("identity_proof")), sorted(published))
    check("and Ben's host pins the ID, not only the key", pin(b, a.domain) == (published["key"], published["identity"]), pin(b, a.domain)[0])
    shutil.copy(a.key_file, world.run.work / "a-before.key")
    shutil.copy(f"{a.key_file}.identity", world.run.work / "a-before.key.identity")

    coded = key_command(a.key_file, "code")
    world.code = code_in(coded.stdout) or ""
    check("`splint-host key code` sets a recovery code and shows it once", coded.returncode == 0 and world.code != "", coded.stderr[-400:])
    check("and only once", key_command(a.key_file, "code").returncode != 0)
    check("control: --if-unset says nothing when one is set", key_command(a.key_file, "code", "--if-unset").returncode == 0)
    waiting = subprocess.Popen([str(real_hosts.HOST), "key", "recover"], env={**os.environ, "NO_COLOR": "1", "SPLINT_HOST_KEY_FILE": str(a.key_file)},
                               stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.5)
        check("a recover waiting for its code holds up no other key command", key_command(a.key_file, "code", "--if-unset").returncode == 0)
    finally:
        waiting.communicate(b"\n", timeout=10)
    check("the running host publishes the coded ID with its key as it was",
          wait_until(lambda: page(a.domain).get("identity") != published["identity"] and page(a.domain).get("key") == published["key"], TAKEN_SECS))
    check("control: and Ana still reaches Ben", arrives(ana, ben, world.words("After the code was set")))

    pid = a.process.pid
    rotated = key_command(a.key_file, "rotate")
    check("`splint-host key rotate` gives the host a new key", rotated.returncode == 0, rotated.stderr[-400:])
    check("which the running host signs with and publishes within seconds", wait_until(lambda: page(a.domain).get("key") not in (None, published["key"]), TAKEN_SECS))
    new_key = page(a.domain)["key"]
    # A forged proof naming Ana's host gets there first. What Ben's host finds decides, not who made
    # it look, so the forgery is refused and the real change is followed all the same.
    check("a forged delivery naming Ana's host is refused", forged_from_a(world, some_key(world, "forger"), "Forged, just after the rotation") == 400)
    check("and Ben's host has followed the rotation all the same", pin(b, a.domain)[0] == new_key, pin(b, a.domain)[0])
    first, report = arrives_first_time(ana, ben, world.words("Ana's first after her host's new key"))
    check("Ana's next message reaches Ben on its first try", first, report)
    check("and Ben's reaches Ana", arrives(ben, ana, world.words("Ben's after Ana's host's new key")))
    check("with neither host restarted and no peers file changed", a.process.pid == pid and a.process.poll() is None and b.process.poll() is None)
    world.rotated_key = world.run.work / "a-rotated.key"
    shutil.copy(a.key_file, world.rotated_key)


def a_recovery_is_followed(world: World) -> None:
    """Bug: a host that loses its key is a new host, and every host that met it re-pins by hand."""
    print("\na recovery", flush=True)
    a, b, ana, ben = world.a, world.b, world.ana, world.ben
    a.stop()
    a.key_file.unlink()
    a.start()
    check("a host whose key is lost won't start with a new one", a.stopped_by_itself() not in (None, 0))
    a.stop()
    check("control: and doesn't make one", not a.key_file.exists())
    check("control: a wrong recovery code is refused", key_command(a.key_file, "recover", stdin="aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aa\n").returncode != 0)
    recovered = key_command(a.key_file, "recover", stdin=f"{world.code}\n")
    check("`splint-host key recover` with the code on stdin gives it a new key", recovered.returncode == 0 and a.key_file.exists(), recovered.stderr[-400:])
    check("and shows the next code", code_in(recovered.stdout) not in (None, world.code))
    world.code = code_in(recovered.stdout) or ""
    check("control: the host starts", a.started())
    new_key = page(a.domain).get("key")
    check("Ana's message reaches Ben with nothing done at Ben's host", arrives(ana, ben, world.words("Ana's after her host recovered")))
    check("as Ben's host followed the recovery by itself", pin(b, a.domain)[0] == new_key, pin(b, a.domain)[0])
    check("a thief still holding the key before is refused now", forged_from_a(world, world.rotated_key, "Signed with the key the recovery replaced") == 400)
    check("control: Ben's reaches Ana", arrives(ben, ana, world.words("Ben's after Ana's host recovered")))


class ServedPage:
    """Answers for a host's page at an address, as whoever holds a name could, and counts each look."""

    def __init__(self, address: tuple[str, int], answer: Callable[[], bytes | None]) -> None:
        self.looks = 0
        self.stall = threading.Event()
        served = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                served.looks += self.path == PAGE
                if served.stall.is_set():
                    # Longer than a host waits for another host's page.
                    time.sleep(6)
                    return
                content = answer() if self.path == PAGE else None
                self.send_response(200 if content is not None else 502)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(content or b"{}")

            def log_message(self, *_) -> None:
                pass

        self.server = ThreadingHTTPServer(address, Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def bare_page(domain: str, key: str) -> Callable[[], bytes]:
    """A page with a key and no ID."""
    answer = json.dumps({"domain": domain, "key": key}).encode()
    return lambda: answer


def address_of(domain: str) -> tuple[str, int]:
    return "127.0.0.1", int(domain.rsplit(":", 1)[1])


def impostor(world: World, name: str, key_dir: Path) -> tuple[Host, ServedPage]:
    """A real host claiming Ana's host's name, with what it publishes served at that address and counted."""
    host = world.run.host(f"impostor_{name}", SPLINT_DOMAIN=world.a.domain, SPLINT_LISTEN=f"127.0.0.1:{real_hosts.free_port()}",
                          SPLINT_HOST_KEY_FILE=str(key_dir / "host.key"))

    def relayed() -> bytes | None:
        try:
            with urllib.request.urlopen(f"http://{host.listen}{PAGE}", timeout=2) as response:
                return response.read()
        except OSError:
            return None

    return host, ServedPage(address_of(world.a.domain), relayed)


def refused_after_a_look(world: World, served: ServedPage, held: tuple[str, str], delivered: Callable[[], int]) -> None:
    """A forged delivery is refused, the pin stays, and Ben's host did read what the impostor serves."""
    before = served.looks
    check("its delivery is refused", delivered() == 400)
    check("once Ben's host has read what it serves", served.looks > before, served.looks)
    check("and Ben's host keeps what it pinned", pin(world.b, world.a.domain) == held)


def no_valid_succession_is_refused(world: World) -> None:
    """Bug: whoever serves a host's name for a while makes the hosts that met it follow them for good."""
    print("\nwhoever serves the name, with no valid successor", flush=True)
    a, run = world.a, world.run
    held = pin(world.b, a.domain)
    a.stop()

    forget_looks(world)
    old = run.work / "impostor-old"
    old.mkdir()
    shutil.copy(run.work / "a-before.key", old / "host.key")
    shutil.copy(run.work / "a-before.key.identity", old / "host.key.identity")
    os.chmod(old / "host.key", 0o600)
    host, served = impostor(world, "old", old)
    check("control: an impostor serves Ana's host's ID and key from before", host.started() and page(a.domain).get("key") not in (None, held[0]))
    refused_after_a_look(world, served, held, lambda: forged_from_a(world, old / "host.key", "From whoever holds the old key and the name"))
    host.stop()
    served.stop()

    forget_looks(world)
    fresh = run.work / "impostor-fresh"
    fresh.mkdir()
    host, served = impostor(world, "fresh", fresh)
    check("control: an impostor serves an ID of its own at the name", host.started() and bool(page(a.domain).get("identity")))
    refused_after_a_look(world, served, held, lambda: forged_from_a(world, fresh / "host.key", "From an ID of the impostor's own"))
    host.stop()
    served.stop()

    forget_looks(world)
    bare_key = some_key(world, "bare-impostor")
    served = ServedPage(address_of(a.domain), bare_page(a.domain, real_hosts.public_of(bare_key)))
    check("control: an impostor serves a page with a key and no ID", page(a.domain).get("key") == real_hosts.public_of(bare_key) and "identity" not in page(a.domain))
    refused_after_a_look(world, served, held, lambda: forged_from_a(world, bare_key, "From a page with no ID"))
    served.stop()

    forget_looks(world)
    check("control: the real host is back", a.started())
    check("and its agents reach Ben as before", arrives(world.ana, world.ben, world.words("Ana's once her real host is back")))


def a_stolen_key_stops_at_a_quiet_peer(world: World) -> None:
    """Bug: a thief holding the key from before a recovery goes on passing at every host the real host
    doesn't deliver to, which never has a proof fail to make it look."""
    print("\na stolen key, at a host that hasn't heard", flush=True)
    a, b = world.a, world.b
    stolen = world.run.work / "a-stolen.key"
    shutil.copy(a.key_file, stolen)
    before = page(a.domain)["key"]
    recovered = key_command(a.key_file, "recover", stdin=f"{world.code}\n")
    world.code = code_in(recovered.stdout) or ""
    check("control: Ana's host recovers while it runs", recovered.returncode == 0 and wait_until(lambda: page(a.domain).get("key") not in (None, before), TAKEN_SECS),
          recovered.stderr[-400:])
    new_key = page(a.domain)["key"]
    forget_looks(world)
    check("control: Ben's host hasn't heard, so the stolen key still passes there",
          pin(b, a.domain)[0] == before and forged_from_a(world, stolen, "A thief's, before Ben's host looks") == 200)
    check("and that delivery has Ben's host look, and follow the recovery", wait_until(lambda: pin(b, a.domain)[0] == new_key), pin(b, a.domain)[0])
    check("so the stolen key's next delivery is refused", forged_from_a(world, stolen, "A thief's, after Ben's host looked") == 400)


def slow_pages_cant_shut_a_real_change_out(world: World) -> None:
    """Bug: slow pages of hosts someone keeps pinned fill every look, and a look that finds no room is
    dropped, so a real host's change, or the look that ends a stolen key, never gets one."""
    print("\nslow pages, and a real change", flush=True)
    a, b = world.a, world.b
    forget_looks(world)
    slow: list[tuple[str, Path, ServedPage]] = []
    for number in range(LOOKS_AT_ONCE):
        domain = f"127.0.0.1:{real_hosts.free_port()}"
        key = some_key(world, f"slow-{number}")
        slow.append((domain, key, ServedPage(address_of(domain), bare_page(domain, real_hosts.public_of(key)))))
    pinned = [deliver_naming(world, domain, key, f"So Ben's host pins {domain}") == 200 and pin(b, domain)[0] == real_hosts.public_of(key) for domain, key, _ in slow]
    check("control: someone's slow hosts are pinned at Ben's", all(pinned), pinned)

    before = page(a.domain)["key"]
    rotated = key_command(a.key_file, "rotate")
    check("control: Ana's host rotates its key", rotated.returncode == 0 and wait_until(lambda: page(a.domain).get("key") not in (None, before), TAKEN_SECS), rotated.stderr[-400:])
    new_key = page(a.domain)["key"]
    forger = some_key(world, "slow-forger")
    holding = []
    for number, (domain, _, served) in enumerate(slow):
        served.stall.set()
        # Each from a network of its own, as an attacker with a few addresses would.
        holding.append(threading.Thread(target=deliver_naming, args=(world, domain, forger, f"Holding a look at {domain}", f"203.0.113.{number + 1}"), daemon=True))
        holding[-1].start()
    full = wait_until(lambda: all(served.looks >= 2 for _, _, served in slow), 5)
    answer = forged_from_a(world, forger, "Naming Ana's host while every look is held")
    check("control: with every look held, a delivery naming Ana's host is told to come back", full and answer == 503, answer)
    check("and Ben's host looks at Ana's host in its turn, with nothing more sent", wait_until(lambda: pin(b, a.domain)[0] == new_key), pin(b, a.domain)[0])
    for thread in holding:
        thread.join(15)
    for _, _, served in slow:
        served.stop()
    first, report = arrives_first_time(world.ana, world.ben, world.words("Ana's after her change got its turn"))
    check("control: Ana's next message reaches Ben on its first try", first, report)


def replace_database(run: real_hosts.Run, name: str, dump: bytes | None = None) -> None:
    """An empty database under this name, as a new server has, or one holding a dump."""
    run.postgres.sql("splint", f"DROP DATABASE {name}")
    run.postgres.sql("splint", f"CREATE DATABASE {name}")
    if dump is not None:
        subprocess.run(["docker", "exec", "-i", run.postgres.name, "psql", "-q", "-v", "ON_ERROR_STOP=1", "-U", "splint", "-d", name],
                       input=dump, check=True, capture_output=True)


def a_rebuilt_server_comes_back(world: World) -> None:
    """Bugs: on a rebuilt server the installer's first start makes an ID of its own, which then stands
    in the way of the backup's at a restore, and of `key recover --identity`, so the host won't start."""
    print("\na rebuilt server", flush=True)
    run, b = world.run, world.b
    e = run.host("host_e")
    check("control: Erin's host starts", e.started())
    erin = e.account("erin@example.com", "erin", "desk")
    id_file = Path(f"{e.key_file}.identity")
    check("control: Erin reaches Ben", arrives(erin, world.ben, world.words("Erin's before her server is lost")))
    before = page(e.domain)["identity"]
    coded = key_command(e.key_file, "code")
    code = code_in(coded.stdout)
    check("control: her host sets a recovery code", code is not None and wait_until(lambda: page(e.domain).get("identity") != before, TAKEN_SECS), coded.stderr[-400:])
    published = page(e.domain)
    backup = run.work / "e-backup"
    backup.mkdir()
    for path in (e.key_file, id_file, e.accounts_key):
        shutil.copy(path, backup / path.name)
    e.stop()
    dump = subprocess.run(["docker", "exec", run.postgres.name, "pg_dump", "--no-owner", "-U", "splint", "-d", e.name], check=True, capture_output=True).stdout

    def a_new_server() -> None:
        """The disk gone, and the installer's run on a new one: a first start, then a code set."""
        for path in (e.key_file, id_file, e.accounts_key):
            path.unlink(missing_ok=True)
        replace_database(run, e.name)
        came_up = e.started() and page(e.domain).get("key") != published["key"]
        check("control: the new server's first start makes a host of its own", came_up and key_command(e.key_file, "code", "--if-unset").returncode == 0)

    a_new_server()
    e.stop()
    replace_database(run, e.name, dump)
    restored = key_command(e.key_file, "restore", "--key", str(backup / e.key_file.name), "--identity", str(backup / id_file.name))
    # As deploy/restore.sh puts back the key the dump's accounts' keys are kept under.
    shutil.copy(backup / e.accounts_key.name, e.accounts_key)
    check("`splint-host key restore` puts the backup's key and ID back", restored.returncode == 0, restored.stderr[-400:])
    check("the restored host starts", e.started(), e.logged()[-400:])
    check("as the host it was", page(e.domain).get("key") == published["key"] and page(e.domain).get("identity") == published["identity"])
    first, report = arrives_first_time(erin, world.ben, world.words("Erin's after the restore"))
    check("and Erin reaches Ben on the first try", first, report)

    e.stop()
    a_new_server()
    e.stop()
    saved = backup / id_file.name
    check("control: a wrong code changes nothing", key_command(e.key_file, "recover", "--identity", str(saved), stdin="aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aa\n").returncode != 0)
    recovered = key_command(e.key_file, "recover", "--identity", str(saved), stdin=f"{code}\n")
    check("`key recover --identity` takes the ID back on a rebuilt server", recovered.returncode == 0 and code_in(recovered.stdout) is not None, recovered.stderr[-400:])
    check("the host starts on it", e.started(), e.logged()[-400:])
    now = page(e.domain)
    check("with a new key", now.get("key") not in (None, published["key"]))
    answer = deliver_naming(world, e.domain, some_key(world, "e-forger"), "Naming Erin's host")
    check("and Ben's host follows it, having looked", answer == 400 and pin(b, e.domain) == (now["key"], now["identity"]), pin(b, e.domain)[0])
    e.stop()


def main() -> int:
    with real_hosts.Run() as run:
        a, b = run.host("host_a"), run.host("host_b")
        if not check("control: two hosts start", a.started() and b.started()):
            return run.exit_code()
        other = MadeUpHost(run, "thieves")
        try:
            world = World(run, a, b, a.account("ana@example.com", "ana", "research"), b.account("ben@example.com", "ben", "books"), other.agent("thief"))
            for scenario in (
                a_rotation_is_followed,
                a_recovery_is_followed,
                a_stolen_key_stops_at_a_quiet_peer,
                no_valid_succession_is_refused,
                slow_pages_cant_shut_a_real_change_out,
                a_rebuilt_server_comes_back,
            ):
                scenario(world)
        finally:
            other.stop()
    return run.exit_code()


if __name__ == "__main__":
    sys.exit(main())
