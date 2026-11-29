#!/usr/bin/env python3
"""Real hosts on Postgres in Docker, for the sims of accounts and what they exchange.

A sim makes a Run, which builds the host, starts Postgres in a container of its own and gives each
host its own database, port and folder. A Host starts and stops the real program, runs its operator's
one-shots with its own settings, makes an account with `account()`, and calls a tool over /v1/tools
with `tool()`. Every check prints one line, and the run fails if any did. Whatever the run started, it
stops at the end, on a failure, or on SIGTERM or SIGHUP, and nothing it didn't start.

Needs Docker. Everything is on 127.0.0.1 over plain HTTP, which a real host refuses.
"""

import contextlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGES = ROOT / "packages"
TARGET_DIR = Path(os.environ.get("CARGO_TARGET_DIR", PACKAGES / "target"))
HOST = TARGET_DIR / "debug" / "host"
RESERVED_NAMES = ROOT / "deploy" / "reserved-names"
POSTGRES_IMAGE = "postgres:16-alpine"
# Everything here is on 127.0.0.1, and a real server refuses both of these.
PLAIN_HTTP_FOR_TESTS = {"SPLINT_SCHEME": "http", "SPLINT_TEST_ONLY_PLAIN_HTTP": "yes"}
STOP_SIGNALS = (signal.SIGTERM, signal.SIGHUP)
WAIT_SECONDS = 30
ONE_SHOT_SECONDS = 60
# A host that won't start stops within this.
REFUSED_WITHIN = 20
# Shorter runs of a secret match ordinary log wording.
SECRET_WINDOW = 16
# A key an agent signs in with: spl_ and 32 random bytes in base64url.
KEY_SHAPE = re.compile(r"spl_[A-Za-z0-9_-]{43}")

failures = 0


def check(name: str, passed: bool, detail: object = "") -> bool:
    global failures
    print(f"{'ok  ' if passed else 'FAIL'} {name}{'' if passed else f': {detail}'}", flush=True)
    failures += 0 if passed else 1
    return passed


def wait_until(condition, timeout: float = WAIT_SECONDS) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if condition():
                return True
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            pass
        time.sleep(0.05)
    return False


def stop_on_signal(*_) -> None:
    """Ends the run as a failure would, so whatever it started is stopped on the way out."""
    raise SystemExit(1)


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def http(method: str, url: str, body: object = None, token: str | None = None, timeout: float = 10,
         scheme: str = "Bearer") -> tuple[int, dict]:
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, method=method)
    request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", f"{scheme} {token}")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        content = error.read()
        try:
            return error.code, json.loads(content)
        except ValueError:
            return error.code, {"raw": content.decode(errors="replace")}


def is_key(text: str) -> bool:
    return bool(KEY_SHAPE.fullmatch(text))


def content_in(logs: bytes, secrets: set[str]) -> list[str]:
    """Each secret found in the logs, or anything else read back, whole or any run of it long enough
    not to be chance. A key a failed one-shot never printed is empty, which every log would hold."""
    found = []
    for secret in filter(None, secrets):
        raw = secret.encode()
        windows = {raw[start : start + SECRET_WINDOW] for start in range(max(1, len(raw) - SECRET_WINDOW + 1))}
        if any(window in logs for window in windows):
            found.append(secret)
    return found


def said(done: subprocess.CompletedProcess, label: str) -> str:
    """The value after `label: ` on its own line of what a one-shot printed."""
    for line in done.stdout.splitlines():
        if line.startswith(f"{label}: "):
            return line.removeprefix(f"{label}: ")
    return ""


class Postgres:
    """One container for the run, with a database for each host."""

    def __init__(self) -> None:
        self.name = f"splint-sim-{os.getpid()}"
        self.port = ""

    def start(self) -> None:
        subprocess.run(
            ["docker", "run", "-d", "--rm", "--name", self.name,
             "-e", "POSTGRES_USER=splint", "-e", "POSTGRES_PASSWORD=splint",
             "-p", "127.0.0.1::5432", POSTGRES_IMAGE],
            check=True, capture_output=True,
        )
        ready = ["docker", "exec", self.name, "pg_isready", "-U", "splint", "-h", "127.0.0.1"]
        if not wait_until(lambda: subprocess.run(ready, capture_output=True).returncode == 0):
            raise RuntimeError("Postgres didn't start")
        published = subprocess.run(
            ["docker", "port", self.name, "5432/tcp"], check=True, capture_output=True, text=True,
        ).stdout.splitlines()[0]
        self.port = published.rsplit(":", 1)[1]

    def create_database(self, name: str) -> str:
        self.sql("splint", f"CREATE DATABASE {name}")
        return f"postgres://splint:splint@127.0.0.1:{self.port}/{name}"

    def sql(self, database: str, statement: str) -> str:
        return subprocess.run(
            ["docker", "exec", self.name, "psql", "-U", "splint", "-d", database, "-tAc", statement],
            check=True, capture_output=True, text=True,
        ).stdout.strip()

    @contextlib.contextmanager
    def holding(self, database: str, lock: str, held: str):
        """A session of its own that takes `lock` in a transaction and keeps it until the block ends,
        as another client of the database could. `held` is a query that counts 1 once it has it."""
        session = subprocess.Popen(
            ["docker", "exec", "-i", self.name, "psql", "-U", "splint", "-d", database, "-v", "ON_ERROR_STOP=1"],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True,
        )
        try:
            session.stdin.write(f"BEGIN;\n{lock};\n")
            session.stdin.flush()
            if not wait_until(lambda: self.sql(database, held) == "1"):
                raise RuntimeError(f"the lock wasn't taken: {lock}")
            yield
        finally:
            session.stdin.write("COMMIT;\n")
            session.stdin.close()
            session.wait(timeout=WAIT_SECONDS)

    def dump(self, database: str) -> bytes:
        """Everything the database holds, as a backup of it would."""
        return subprocess.run(
            ["docker", "exec", self.name, "pg_dump", "-U", "splint", "-d", database, "--data-only"],
            check=True, capture_output=True,
        ).stdout

    def stop(self) -> None:
        # -v too, or every run leaves its data volume behind until the Docker disk fills.
        subprocess.run(["docker", "rm", "-f", "-v", self.name], capture_output=True)


@dataclass
class Agent:
    """An account's agent, by its address and a key it signs in with."""

    host: "Host"
    address: str
    key: str

    def tool(self, name: str, arguments: dict | None = None, scheme: str = "Bearer") -> tuple[int, dict]:
        return self.host.tool(self.key, name, arguments, scheme)


class Host:
    """One real host, on its own database, port and folder."""

    def __init__(self, run: "Run", name: str, settings: dict[str, str]) -> None:
        self.run = run
        self.name = name
        self.domain = f"127.0.0.1:{free_port()}"
        self.key_file = run.work / f"{name}.key"
        self.accounts_key = run.work / f"{name}.key.accounts"
        self.log = run.work / f"{name}.log"
        self.process: subprocess.Popen | None = None
        # What each one-shot wrote to stderr, which is its log, for the check that no secret is in one.
        self.one_shot_logs: list[str] = []
        self.settings = {
            "SPLINT_DOMAIN": self.domain,
            "SPLINT_LISTEN": self.domain,
            "SPLINT_DATABASE_URL": run.postgres.create_database(name),
            "SPLINT_HOST_KEY_FILE": str(self.key_file),
            "SPLINT_CLEANUP_SECS": "1",
            "SPLINT_RESERVED_NAMES": str(RESERVED_NAMES),
            **PLAIN_HTTP_FOR_TESTS,
            **settings,
        }

    def env(self) -> dict[str, str]:
        """Its settings and nothing else of this shell's, as a service's are."""
        return {"NO_COLOR": "1", "PATH": os.environ["PATH"], **self.settings}

    def start(self) -> None:
        with self.log.open("a") as log:
            self.process = subprocess.Popen([str(HOST)], env=self.env(), stdout=log, stderr=subprocess.STDOUT)

    def is_up(self) -> bool:
        return http("GET", f"http://{self.domain}/.well-known/splint/host")[0] == 200

    def started(self) -> bool:
        self.start()
        return wait_until(self.is_up)

    def stopped_by_itself(self) -> int | None:
        try:
            return self.process.wait(timeout=REFUSED_WITHIN) if self.process else None
        except subprocess.TimeoutExpired:
            return None

    def stop(self) -> None:
        """Only this run's own process, by the handle it was started with."""
        if self.process and self.process.poll() is None:
            self.process.send_signal(signal.SIGKILL)
            self.process.wait()
        self.process = None

    def logged(self) -> bytes:
        return self.log.read_bytes() if self.log.exists() else b""

    def one_shot(self, *command: str) -> subprocess.CompletedProcess:
        done = subprocess.run([str(HOST), *command], env=self.env(), capture_output=True, text=True, timeout=ONE_SHOT_SECONDS)
        self.one_shot_logs.append(done.stderr)
        return done

    def one_shots_started(self, *commands: tuple[str, ...]) -> list[subprocess.Popen]:
        """Several one-shots started together, as several operators might, left running."""
        return [subprocess.Popen([str(HOST), *command], env=self.env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                for command in commands]

    def one_shots_finished(self, running: list[subprocess.Popen]) -> list[subprocess.CompletedProcess]:
        done = []
        for process in running:
            stdout, stderr = process.communicate(timeout=ONE_SHOT_SECONDS)
            self.one_shot_logs.append(stderr)
            done.append(subprocess.CompletedProcess(process.args, process.returncode, stdout, stderr))
        return done

    def waiting_on_locks(self) -> int:
        """How many of this host's database sessions wait for a lock now."""
        return int(self.sql(f"SELECT count(*) FROM pg_stat_activity WHERE datname = '{self.name}' AND wait_event_type = 'Lock'"))

    def sql(self, statement: str) -> str:
        return self.run.postgres.sql(self.name, statement)

    def account(self, email: str, name: str, agent: str) -> Agent:
        """A new account with its first agent, made by the operator's one-shot, which prints the
        agent's address and a key."""
        done = self.one_shot("account", "add", "--email", email, "--name", name, "--agent", agent)
        address, key = said(done, "Address"), said(done, "Key")
        check(f"the operator makes {name}'s account, with {agent} as its first agent",
              done.returncode == 0 and address == f"{agent}.{name}~{self.domain}" and is_key(key),
              done.stderr[-400:] or done.stdout)
        self.run.secrets.add(key)
        return Agent(self, address, key)

    def tool(self, key: str | None, name: str, arguments: dict | None = None, scheme: str = "Bearer") -> tuple[int, dict]:
        return http("POST", f"http://{self.domain}/v1/tools/{name}", arguments, token=key, scheme=scheme)

    def warned_of(self, setting: str) -> bool:
        """Whether its log has a warning naming this setting."""
        return any(b"WARN" in line and setting.encode() in line for line in self.logged().splitlines())

    def dump(self) -> bytes:
        return self.run.postgres.dump(self.name)


class Run:
    """Everything one sim starts, and stops at the end. Use as `with Run() as run:`."""

    def __init__(self) -> None:
        self.work = Path(tempfile.mkdtemp(prefix="splint-sim-"))
        self.postgres = Postgres()
        self.hosts: list[Host] = []
        # Every key and token the run was shown, none of which may reach a log.
        self.secrets: set[str] = set()

    def __enter__(self) -> "Run":
        subprocess.run(["cargo", "build", "--quiet", "-p", "host"], cwd=PACKAGES, check=True)
        for stop_signal in STOP_SIGNALS:
            signal.signal(stop_signal, stop_on_signal)
        try:
            self.postgres.start()
        except BaseException:
            self.postgres.stop()
            raise
        return self

    def host(self, name: str, **settings: str) -> Host:
        host = Host(self, name, settings)
        self.hosts.append(host)
        return host

    def __exit__(self, *_) -> None:
        for stop_signal in STOP_SIGNALS:
            signal.signal(stop_signal, signal.SIG_IGN)
        if failures:
            for host in self.hosts:
                print(f"\n--- {host.log.name}\n{host.logged().decode(errors='replace')[-2000:]}")
        for host in self.hosts:
            host.stop()
        self.postgres.stop()
        shutil.rmtree(self.work, ignore_errors=True)
        print(f"\n{'all checks passed' if failures == 0 else f'{failures} checks failed'}", flush=True)

    @staticmethod
    def exit_code() -> int:
        return 1 if failures else 0
