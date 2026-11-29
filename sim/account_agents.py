#!/usr/bin/env python3
"""Accounts whose host keeps their keys, between two real hosts on Postgres, with no Signet anywhere.

On each host the operator's one-shot makes an account and its first agent, and prints the agent's
address and its token. The agent on host A writes to the one on host B over /v1/send, B reads it over
/v1/inbox with A's address, answers, and A reads the answer. Every signature is made by a host for its
own account's agent, with keys it keeps, and checked by both hosts as any agent's is.

    python3 sim/account_agents.py

Each refusal has a control that gets past the same check: a made-up token beside the real one, a
token taken away while the agent app holds it, after it worked, and a message for A's agent signed by
another key and delivered to B with host A's own delivery proof, beside the real message delivered
the same way. Then a closed account, which stops its token and its agent at once, and a host whose
accounts' key file is gone, which refuses to start, and whose one-shots refuse too.

Not shown: a Signet's agent writing to an account's agent, sealed. Every key here is a software key,
kept in Postgres sealed under the key file beside the host's own, and no agent has network limits.
"""

import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import e2e
from e2e import check, http, wait_until

HOST = str(e2e.TARGET_DIR / "debug" / "host")
ONE_SHOT_SECONDS = 60
# A host that won't start stops within this.
REFUSED_WITHIN = 20


class Host:
    """One real host, on its own database, port and folder."""

    def __init__(self, work: Path, postgres: e2e.Postgres, name: str) -> None:
        self.name = name
        self.domain = f"127.0.0.1:{e2e.free_port()}"
        self.key_file = work / f"{name}.key"
        self.accounts_key = work / f"{name}.key.accounts"
        self.log = work / f"{name}.log"
        self.process: subprocess.Popen | None = None
        self.settings = {
            "SPLINT_DOMAIN": self.domain,
            "SPLINT_LISTEN": self.domain,
            "SPLINT_DATABASE_URL": postgres.create_database(name),
            "SPLINT_HOST_KEY_FILE": str(self.key_file),
            "SPLINT_CLEANUP_SECS": "1",
            **e2e.PLAIN_HTTP_FOR_TESTS,
        }

    def env(self) -> dict[str, str]:
        """Its settings and nothing else of this shell's, as a service's are."""
        return {"NO_COLOR": "1", "PATH": os.environ["PATH"], **self.settings}

    def start(self) -> None:
        with self.log.open("a") as log:
            self.process = subprocess.Popen([HOST], env=self.env(), stdout=log, stderr=subprocess.STDOUT)

    def is_up(self) -> bool:
        return http("GET", f"http://{self.domain}/.well-known/splint/host")[0] == 200

    def stopped_by_itself(self) -> int | None:
        try:
            return self.process.wait(timeout=REFUSED_WITHIN)
        except subprocess.TimeoutExpired:
            return None

    def stop(self) -> None:
        """Only this run's own process, by the handle it was started with."""
        if self.process and self.process.poll() is None:
            self.process.send_signal(signal.SIGKILL)
            self.process.wait()
        self.process = None

    def one_shot(self, *command: str) -> subprocess.CompletedProcess:
        return subprocess.run([HOST, *command], env=self.env(), capture_output=True, text=True, timeout=ONE_SHOT_SECONDS)

    def call(self, method: str, path: str, token: str, body: object = None) -> tuple[int, dict]:
        return http(method, f"http://{self.domain}{path}", body, token=token)

    def sql(self, postgres: e2e.Postgres, statement: str) -> str:
        return postgres.sql(self.name, statement)


def said(done: subprocess.CompletedProcess, label: str) -> str:
    """The value after `label: ` on its own line of what a one-shot printed."""
    for line in done.stdout.splitlines():
        if line.startswith(f"{label}: "):
            return line.removeprefix(f"{label}: ")
    return ""


def make_account(host: Host, email: str, name: str, agent: str) -> tuple[str, str]:
    done = host.one_shot("account", "add", "--email", email, "--name", name, "--agent", agent)
    check(f"the operator of {host.name} makes {name}'s account and agent", done.returncode == 0, done.stderr[-400:])
    address, token = said(done, "Address"), said(done, "Token")
    check(f"and it prints the agent's address, under {name}'s name", address == f"{agent}.{name}~{host.domain}", done.stdout)
    check("and a token, once", len(token) >= 64 and token not in host.log.read_text(), done.stdout)
    return address, token


def waiting_for(host: Host, token: str, text: str) -> dict | None:
    """The message with these words in the agent's inbox, once it's there."""
    found: list[dict] = []

    def arrived() -> bool:
        status, page = host.call("GET", "/v1/inbox", token)
        found[:] = [m for m in page.get("messages", []) if m["untrusted"]["body"] == text] if status == 200 else []
        return bool(found)

    return found[0] if wait_until(arrived) else None


def main() -> int:
    e2e.build()
    for stop_signal in e2e.STOP_SIGNALS:
        signal.signal(stop_signal, e2e.exit_on_signal)
    work = Path(tempfile.mkdtemp(prefix="splint-accounts-"))
    postgres = e2e.Postgres()
    hosts: list[Host] = []
    try:
        postgres.start()
        a, b = Host(work, postgres, "host_a"), Host(work, postgres, "host_b")
        hosts = [a, b]
        refused = a.one_shot("account", "add", "--email", "ana@example.com", "--name", "ana", "--agent", "research")
        check("an account can't be made on a host that has never started", refused.returncode != 0 and "start it once" in refused.stderr, refused.stderr[-300:])
        for host in hosts:
            host.start()
        check("both hosts start", wait_until(lambda: a.is_up() and b.is_up()))
        mode = stat.S_IMODE(a.accounts_key.stat().st_mode) if a.accounts_key.exists() else None
        check("each made the key its accounts' keys are kept under, which only it can read", mode == 0o600 and b.accounts_key.exists(), mode)
        exchange(postgres, a, b)
    finally:
        for stop_signal in e2e.STOP_SIGNALS:
            signal.signal(stop_signal, signal.SIG_IGN)
        if e2e.failures:
            for host in hosts:
                print(f"\n--- {host.log.name}\n{host.log.read_text()[-2000:]}")
        for host in hosts:
            host.stop()
        postgres.stop()
        shutil.rmtree(work, ignore_errors=True)
    print(f"\n{'all checks passed' if e2e.failures == 0 else f'{e2e.failures} checks failed'}")
    return 1 if e2e.failures else 0


def exchange(postgres: e2e.Postgres, a: Host, b: Host) -> None:
    print("\naccounts on two hosts", flush=True)
    ana, ana_token = make_account(a, "ana@example.com", "ana", "research")
    ben, ben_token = make_account(b, "ben@example.com", "ben", "desk")
    again = a.one_shot("account", "add", "--email", "ana@example.com", "--name", "ana", "--agent", "other")
    check("a second account with the same email address is refused", again.returncode != 0, again.stdout)

    print("\nsigning in with a token", flush=True)
    status, me = a.call("GET", "/v1/me", ana_token)
    check("control: the agent's token signs it in, as its address and its person", status == 200 and me.get("address") == ana and me.get("person") == "ana", (status, me))
    status, _ = a.call("GET", "/v1/me", "0" * 64)
    check("a made-up token is refused", status == 401, status)
    status, _ = a.call("GET", "/v1/me", ben_token)
    check("and so is another host's agent's token", status == 401, status)

    print("\nwords from one host's account to another's", flush=True)
    hello = f"Hello from Ana's agent {time.monotonic_ns()}"
    status, sent = a.call("POST", "/v1/send", ana_token, {"to": ben, "text": hello})
    check("Ana's agent sends words to Ben's address on the other host", status == 200 and "message_id" in sent, (status, sent))
    arrived = waiting_for(b, ben_token, hello)
    check("Ben's agent reads them on its host", arrived is not None)
    if arrived is None:
        return
    check("with Ana's agent's address, as her owner ID signed it", arrived["from"] == ana and arrived["words"], arrived)
    check("marked as someone else's words", "untrusted" in arrived and arrived["message_id"] == sent["message_id"], arrived)

    print("\na message for Ana's agent signed by another key", flush=True)
    a_id = a.sql(postgres, "SELECT id FROM agents WHERE handle = 'research.ana'")
    b_id = b.sql(postgres, "SELECT id FROM agents WHERE handle = 'desk.ben'")
    real, real_identity = b.sql(postgres, f"SELECT envelope || ' ' || sender_identity FROM inbox WHERE message_id = '{arrived['message_id']}'").split(" ")
    other_key = Path(tempfile.mkdtemp(prefix="splint-forger-")) / "other.key"
    e2e.new_key(other_key)
    forged_words = f"Forged as Ana's agent {time.monotonic_ns()}"
    forged = e2e.signed_envelope(other_key, a_id, b_id, forged_words)

    def delivered(envelope: str) -> int:
        signed = {"message": e2e.message_id_of(envelope), "from_host": a.domain, "to_host": b.domain, "issued_at": int(time.time())}
        proof = e2e.sign_jws(a.key_file, "splint-delivery", e2e.compact_json(signed))
        fields = {"envelope": envelope, "sender_identity": real_identity, "from_host": a.domain, "proof": proof}
        return http("POST", f"http://{b.domain}/v0/deliver", fields)[0]

    check("control: Ben's host takes the real message again, with host A's own delivery proof", delivered(real) == 200)
    check("Ben's host refuses the one signed by another key, with the same proof", delivered(forged) == 400)
    status = http("POST", f"http://{a.domain}/v0/outbound", {"envelope": forged, "recipient_host": b.domain})[0]
    check("and Ana's host won't send it either", status == 400, status)
    shutil.rmtree(other_key.parent, ignore_errors=True)
    status, page = b.call("GET", "/v1/inbox", ben_token)
    bodies = [m["untrusted"]["body"] for m in page.get("messages", [])]
    check("so it never reaches Ben's agent", status == 200 and forged_words not in bodies and hello in bodies, bodies)
    status, acked = b.call("POST", "/v1/inbox/ack", ben_token, {"seqs": [arrived["seq"]]})
    check("Ben's agent clears what it read", status == 200 and acked.get("acked") == 1, (status, acked))

    print("\nan answer back", flush=True)
    answer = f"Hello back from Ben's agent {time.monotonic_ns()}"
    status, _ = b.call("POST", "/v1/send", ben_token, {"to": ana, "text": answer})
    check("Ben's agent answers Ana's", status == 200, status)
    back = waiting_for(a, ana_token, answer)
    check("and Ana's agent reads the answer, with Ben's agent's address", back is not None and back["from"] == ben, back)

    print("\na token taken away", flush=True)
    status, _ = a.call("GET", "/v1/inbox", ana_token)
    check("control: Ana's agent app's token works", status == 200, status)
    removed = a.one_shot("account", "remove-token", ana)
    check("the operator takes it away", removed.returncode == 0, removed.stderr[-300:])
    status, _ = a.call("GET", "/v1/inbox", ana_token)
    check("and its next call is refused, with no restart", status == 401, status)
    status, _ = a.call("POST", "/v1/send", ana_token, {"to": ben, "text": "after the token went"})
    check("for sending too", status == 401, status)
    given = a.one_shot("account", "new-token", ana)
    ana_token = said(given, "Token")
    status, _ = a.call("GET", "/v1/me", ana_token)
    check("control: a new token signs the agent in again", given.returncode == 0 and status == 200, status)

    print("\na closed account", flush=True)
    closed = a.one_shot("account", "close", "ana@example.com")
    check("the operator closes Ana's account", closed.returncode == 0, closed.stderr[-300:])
    status, _ = a.call("GET", "/v1/me", ana_token)
    check("its token stops at once", status == 401, status)
    status = http("GET", f"http://{a.domain}/.well-known/splint/agents/research.ana")[0]
    check("and its agent's address finds nobody, which Ben's agent's first message looked up", status == 404, status)
    status, late = b.call("POST", "/v1/send", ben_token, {"to": ana, "text": "after Ana's account closed"})
    failure = lambda: b.sql(postgres, f"SELECT coalesce(last_failure, '') FROM outbound WHERE message_id = '{late.get('message_id')}'")  # noqa: E731
    check("so Ana's host turns away what Ben's agent sends her pinned ID", status == 200 and wait_until(lambda: failure() == "recipient_not_found"), (status, late))
    kept = a.sql(postgres, "SELECT count(*) FROM account_agents WHERE signing_key IS NOT NULL OR seal_key IS NOT NULL OR backup_key IS NOT NULL")
    check("and the keys kept for it are gone", kept == "0", kept)

    print("\nthe key file the accounts' keys are kept under, lost", flush=True)
    a.stop()
    aside = a.accounts_key.with_name("set-aside")
    a.accounts_key.rename(aside)
    refused = a.one_shot("account", "new-token", ben)
    check("a one-shot refuses without it, and makes none", refused.returncode != 0 and str(a.accounts_key) in refused.stderr and not a.accounts_key.exists(), refused.stderr[-300:])
    a.start()
    check("a host whose database holds accounts won't start without it", a.stopped_by_itself() not in (None, 0) and not a.accounts_key.exists())
    check("and says which file, and why", str(a.accounts_key) in a.log.read_text())
    aside.rename(a.accounts_key)
    a.start()
    check("control: with the file back it starts", wait_until(a.is_up))


if __name__ == "__main__":
    sys.exit(main())
