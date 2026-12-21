#!/usr/bin/env python3
"""Real hosts on Postgres in Docker, for the sims of accounts and what they exchange.

A sim makes a Run, which builds the host, starts Postgres in a container of its own and gives each
host its own database, port and folder. A Host starts and stops the real program, runs its operator's
one-shots with its own settings or changes to them, makes an account with `account()`, and calls a
tool over /v1/tools with `tool()`. A host can listen at an address of its own apart from the name its
agents' addresses carry, for a sim that puts something in front of it. What an agent reads of its
threads is here too (`listed`, `word`, `arrived`, `messages`), and what a host holds of them. Every
check prints one line, and the run fails if any did. Whatever the run started, it stops at the end, on
a failure, or on SIGTERM or SIGHUP, and nothing it didn't start, a start that fails halfway included.

A host's peers file holds deliveries with nothing stopped: `block()` names another host in it, which
this host then neither calls nor takes deliveries from, and `unblock()` empties it again. Each returns
once the running host says it goes by the new file.

What a forger can make is here too: a key of its own (`new_key`, `new_identity`, padded if asked), a
body in its one encoding (`body`, or `message` for a new one), an envelope signed with any key
(`signed_envelope`, its header respelled if asked), and a host's delivery proof signed with any host's
key file (`delivery_proof`), posted straight to a host with `deliver()`,
from any network a proxy could name. A sim that holds a host's key file forges as that host would, and
one with a key of its own as anyone could. sim/other_hosts.py has a whole host of a forger's own.

The run times each tool call, and whatever else a sim times with `timed()`, and prints them at the
end. Every message's words a sim sends go in `words`, and with every key in `secrets` they're what the
leak check looks for in the logs, beside any envelope at all (`envelope_in`).

Needs Docker and openssl. Everything is on 127.0.0.1 over plain HTTP, which a real host refuses.
"""

import base64
import contextlib
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import statistics
import subprocess
import tempfile
import threading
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
# The tool whose `text` goes out in a message.
WORDS_GO_OUT = ("send",)
WAIT_SECONDS = 30
# How long a message between two running hosts takes, at most, on a busy machine.
ARRIVES_WITHIN = 10
ONE_SHOT_SECONDS = 60
# A host that won't start stops within this.
REFUSED_WITHIN = 20
# Shorter runs of a secret match ordinary log wording.
SECRET_WINDOW = 16
# A key an agent signs in with: spl_ and 32 random bytes in base64url.
KEY_SHAPE = re.compile(r"spl_[A-Za-z0-9_-]{43}")
# Where a log could hold something encoded, as an envelope's payload is.
BASE64_RUN = re.compile(rb"[A-Za-z0-9_+/-]{16,}")
# What any envelope's payload holds, however short its words, so one in a log is found whatever it says.
ENVELOPE_PAYLOAD = re.compile(rb'"body"\s*:')
REFUSAL_HEADER = "Splint-Refusal"
# What a running host logs once a new peers file is in force.
PEERS_IN_FORCE = b"the peers file changed, and this host goes by it from now"
# A host reads its peers file every 2 seconds and takes a change once two readings agree.
PEERS_WITHIN = 10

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


def posted(url: str, body: object, source: str | None = None) -> tuple[int, dict, str | None]:
    """A POST as another host makes one, and the refusal word, if the answer has one. A `source` is
    the network a proxy in front of the host would say the call came from."""
    request = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST")
    request.add_header("Content-Type", "application/json")
    if source:
        request.add_header("X-Forwarded-For", source)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read() or b"{}"), response.headers.get(REFUSAL_HEADER)
    except urllib.error.HTTPError as error:
        content = error.read()
        try:
            answer = json.loads(content)
        except ValueError:
            answer = {"raw": content.decode(errors="replace")}
        return error.code, answer, error.headers.get(REFUSAL_HEADER)


def is_key(text: str) -> bool:
    return bool(KEY_SHAPE.fullmatch(text))


def decoded_base64_runs(logs: bytes) -> bytes:
    """What each base64 run decodes to, from every offset, as a log might hold part of an envelope."""
    decoded = []
    for run in set(BASE64_RUN.findall(logs)):
        standard = run.replace(b"-", b"+").replace(b"_", b"/")
        for offset in range(4):
            aligned = standard[offset:]
            decoded.append(base64.b64decode(aligned[: len(aligned) - len(aligned) % 4]))
    return b"\n".join(decoded)


def content_in(logs: bytes, secrets: set[str]) -> list[str]:
    """Each secret found in the logs, or anything else read back, whole or any run of it long enough
    not to be chance, as written or inside something base64 encoded. A key a failed one-shot never
    printed is empty, which every log would hold."""
    text = logs + b"\n" + decoded_base64_runs(logs)
    found = []
    for secret in filter(None, secrets):
        raw = secret.encode()
        windows = {raw[start : start + SECRET_WINDOW] for start in range(max(1, len(raw) - SECRET_WINDOW + 1))}
        if any(window in text for window in windows):
            found.append(secret)
    return found


def envelope_in(logs: bytes) -> bool:
    """Whether the logs hold any envelope's payload, as written or base64 encoded, whatever its words,
    so one whose words are too short to search for is found too."""
    return bool(ENVELOPE_PAYLOAD.search(logs + b"\n" + decoded_base64_runs(logs)))


def encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def compact_json(value: dict) -> bytes:
    """The one encoding Splint signs: no spare bytes, with fields in the order given."""
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


def new_key(key_path: Path) -> str:
    """A fresh P-256 key on disk, and its public point as an ID's event writes it."""
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-outform", "DER", "-out", str(key_path)],
        check=True, capture_output=True,
    )
    return public_of(key_path)


def public_of(key_path: Path) -> str:
    """The public point of a key file, a forger's own or a host's, as an ID's event writes it."""
    public = subprocess.run(
        ["openssl", "pkey", "-inform", "DER", "-in", str(key_path), "-pubout", "-outform", "DER"],
        check=True, capture_output=True,
    ).stdout
    return encode(public[-65:])


def new_identity(key_path: Path, padding: int = 0) -> tuple[str, str]:
    """An ID of a forger's own, with its key at `key_path` and a backup and a sealing key beside it:
    the encoded identity, and the ID it gives. With `padding`, the identity is that many spaces longer
    than its one encoding, and its ID is the hash of all of it, as a forger could make one."""
    backup = decode(new_key(key_path.with_name(f"{key_path.stem}-backup.key")))
    seal = new_key(key_path.with_name(f"{key_path.stem}-seal.key"))
    recovery = {"rule": "backup_key", "commitment": hashlib.sha256(backup).hexdigest()}
    event = compact_json({"v": 4, "alg": "ES256", "key": new_key(key_path), "seal": seal, "recovery": recovery}) + b" " * padding
    return encode(event), f"splint1{hashlib.sha256(event).hexdigest()}"


def der_integer(der: bytes, offset: int) -> tuple[int, int]:
    length = der[offset + 1]
    start = offset + 2
    return int.from_bytes(der[start : start + length], "big"), start + length


def es256(key_path: Path, message: bytes) -> bytes:
    pem = key_path.with_suffix(".pem")
    if not pem.exists():
        # Written under a name of this thread's own and moved into place, so threads signing with a new
        # key at the same moment each find no file or a whole one.
        part = pem.with_name(f"{pem.name}.{os.getpid()}.{threading.get_ident()}.part")
        subprocess.run(["openssl", "pkey", "-inform", "DER", "-in", str(key_path), "-out", str(part)], check=True, capture_output=True)
        os.replace(part, pem)
    der = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(pem)], input=message, check=True, capture_output=True).stdout
    first = 3 if der[1] & 0x80 else 2
    r, offset = der_integer(der, first)
    s, _ = der_integer(der, offset)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def sign_jws(key_path: Path, typ: str, payload: bytes, header_spaces: int = 0) -> str:
    """A JWS signed with whatever key is at `key_path`. With `header_spaces`, its header is spelled
    with that many spaces more than its one encoding has, and signed so."""
    header = compact_json({"alg": "ES256", "typ": typ}) + b" " * header_spaces
    signing_input = f"{encode(header)}.{encode(payload)}"
    return f"{signing_input}.{encode(es256(key_path, signing_input.encode()))}"


def signed_envelope(key_path: Path, sender_id: str, recipient_id: str, body: str, lifetime: int = 3600,
                    header_spaces: int = 0) -> str:
    """An envelope, signed with whatever key is at `key_path`, saying whatever it's told."""
    now = int(time.time())
    payload = {
        "v": 1, "sender": sender_id, "recipient": recipient_id, "body": body,
        "created_at": now, "expires_at": now + lifetime, "nonce": encode(os.urandom(16)),
    }
    return sign_jws(key_path, "splint-envelope", compact_json(payload), header_spaces)


def payload_of(envelope: str) -> dict:
    return json.loads(decode(envelope.split(".")[1]))


def copy_id_of(envelope: str) -> str:
    """An envelope's copy ID: the SHA-256 of what was signed."""
    return hashlib.sha256(decode(envelope.split(".")[1])).hexdigest()


def delivery_proof(host_key: Path, envelope: str, from_host: str, to_host: str) -> str:
    """A delivery proof, as the host whose key file this is signs one."""
    proof = {"message": copy_id_of(envelope), "from_host": from_host, "to_host": to_host, "issued_at": int(time.time())}
    return sign_jws(host_key, "splint-delivery", compact_json(proof))


def deliver(to_domain: str, envelope: str, sender_identity: str, from_host: str, host_key: Path,
            source: str | None = None) -> tuple[int, str | None]:
    """Posts a delivery to the host at `to_domain`, as `from_host` with a proof signed by `host_key`,
    and gives the status and the refusal word."""
    fields = {
        "envelope": envelope, "sender_identity": sender_identity, "from_host": from_host,
        "proof": delivery_proof(host_key, envelope, from_host, to_domain),
    }
    status, _, refusal = posted(f"http://{to_domain}/v0/deliver", fields, source)
    return status, refusal


def said(done: subprocess.CompletedProcess, label: str) -> str:
    """The value after `label: ` on its own line of what a one-shot printed."""
    for line in done.stdout.splitlines():
        if line.startswith(f"{label}: "):
            return line.removeprefix(f"{label}: ")
    return ""


def threads(agent: "Agent", **filters: object) -> list[dict]:
    """The agent's threads as `list` gives them, every page of them, the latest activity first."""
    found, cursor = [], None
    while True:
        status, answer = agent.tool("list", {**filters, "limit": 50, **({"cursor": cursor} if cursor else {})})
        if status != 200:
            return found
        found += answer.get("threads", [])
        cursor = answer.get("cursor")
        if not answer.get("more") or not cursor:
            return found


def listed(agent: "Agent", thread: str) -> dict:
    """The thread as the agent's `list` gives it, or nothing."""
    return next((each for each in threads(agent) if each["thread"] == thread), {})


def word(agent: "Agent", thread: str, address: str | None = None) -> tuple:
    """How far the agent's latest message on the thread got with one recipient, as its `list` reads it:
    the delivery word and why, for `address`, or for the first recipient when there's no `address`."""
    delivery = listed(agent, thread).get("your_latest", {}).get("delivery", [])
    each = next((each for each in delivery if address in (None, each["address"])), {})
    return each.get("word"), each.get("reason")


def words_of(agent: "Agent", thread: str) -> dict[str, str]:
    """The delivery word of each copy of the agent's latest message on the thread, by recipient."""
    return {each["address"]: each["word"] for each in listed(agent, thread).get("your_latest", {}).get("delivery", [])}


def arrived(agent: "Agent", words: str, within: float = ARRIVES_WITHIN) -> str:
    """The agent's thread whose latest message is someone else's with these words, once it's there, or
    nothing."""
    def find() -> str:
        for each in agent.tool("list", {"limit": 50})[1].get("threads", []):
            if each.get("latest", {}).get("untrusted", {}).get("text") == words:
                return each["thread"]
        return ""

    wait_until(lambda: bool(find()), within)
    return find()


def messages(agent: "Agent", thread: str) -> list[dict]:
    """The thread's messages as `read` gives them, which marks them read and sends receipts, as any read
    does."""
    return agent.tool("read", {"thread": thread})[1].get("messages", [])


def texts_here(agent: "Agent") -> list[str]:
    """The latest words of each of the agent's threads, as its list shows them."""
    found = []
    for each in threads(agent):
        latest = each.get("latest", {})
        found.append(latest.get("text") or latest.get("untrusted", {}).get("text"))
    return found


def quoted(text: str) -> str:
    """Words as an SQL literal."""
    return "'" + text.replace("'", "''") + "'"


def stored(host: "Host", copy_id: str) -> int:
    """How many messages this host stored from the envelope with this copy ID."""
    return int(host.sql(f"SELECT count(*) FROM messages WHERE copy_id = '{copy_id}'"))


def thread_messages(host: "Host", thread_id: str) -> int:
    """How many messages this host holds on a thread, for all its agents, by the thread's own ID."""
    return int(host.sql(f"SELECT count(*) FROM messages WHERE thread = '{thread_id}'"))


def thread_id_of(host: "Host", thread: str) -> str:
    """A thread's own ID, the ID of the message that started it, from its short ID at this host."""
    return host.sql(f"SELECT id FROM threads WHERE short = '{thread}'")


def envelope_of(host: "Host", text: str) -> tuple[str, str]:
    """A real message that reached one of this host's agents, by its words: its copy ID and its
    envelope, as anyone who saw it pass could keep it."""
    found = host.sql(f"SELECT copy_id || ' ' || envelope FROM messages WHERE NOT from_me AND text = {quoted(text)} ORDER BY seq LIMIT 1")
    copy_id, _, envelope = found.partition(" ")
    return copy_id, envelope


def copy_ids(host: "Host", text: str) -> dict[str, str]:
    """The copy ID of each copy of a message this host's agent sent with these words, by recipient."""
    found = host.sql(
        "SELECT c.recipient || ' ' || c.copy_id FROM copies AS c JOIN messages AS m ON m.seq = c.message "
        f"WHERE m.from_me AND m.text = {quoted(text)}")
    return dict(line.split(" ", 1) for line in found.splitlines() if line)


def message_ids(host: "Host", text: str) -> tuple[str, str]:
    """The message ID and the thread ID of a message this host holds with these words."""
    found = host.sql(f"SELECT id || ' ' || thread FROM messages WHERE text = {quoted(text)} ORDER BY seq LIMIT 1")
    message_id, _, thread_id = found.partition(" ")
    return message_id, thread_id


def new_id() -> str:
    """A message's own ID, as its author's host makes one: 64 random lowercase hex characters."""
    return os.urandom(32).hex()


def body(**fields) -> str:
    """A body in its one encoding, a message's or a receipt's: its keys in the order the protocol gives
    them, and only those given."""
    order = ("id", "thread", "reply_to", "from", "to", "cc", "done", "approved", "text", "files", "read")
    return json.dumps({key: fields[key] for key in order if key in fields}, separators=(",", ":"), ensure_ascii=False)


def message(author: str, to: list[str], text: str | None = None, cc: list[str] | None = None, **fields) -> str:
    """A message from `author` in its one encoding, with an ID of its own, which starts a thread unless
    `thread` names one. An empty `to` or `cc` is left out, as the protocol writes one."""
    own = fields.pop("id", None) or new_id()
    named = {"to": list(to)} if to else {}
    named |= {"cc": list(cc)} if cc else {}
    said = {"text": text} if text is not None else {}
    return body(id=own, thread=fields.pop("thread", None) or own, **{"from": author}, **named, **said, **fields)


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

    def id(self) -> str:
        """Its Splint ID, as its host's lookup gives it to anyone."""
        return self.looked_up()["agent_id"]

    def identity(self) -> str:
        return self.looked_up()["identity"]

    def looked_up(self) -> dict:
        status, found = http("GET", f"http://{self.host.domain}/.well-known/splint/agents/{self.address}")
        if status != 200:
            raise RuntimeError(f"{self.address} isn't found at its host: {status} {found}")
        return found


class Host:
    """One real host, on its own database, port and folder."""

    def __init__(self, run: "Run", name: str, settings: dict[str, str | None]) -> None:
        self.run = run
        self.name = name
        # Its name, which its agents' addresses carry and other hosts call. Where it listens is the same
        # unless a sim puts something in front of it.
        self.domain = settings.get("SPLINT_DOMAIN") or f"127.0.0.1:{free_port()}"
        self.key_file = run.work / f"{name}.key"
        self.accounts_key = run.work / f"{name}.key.accounts"
        self.peers_file = run.work / f"{name}.peers"
        self.peers_file.write_text("")
        self.log = run.work / f"{name}.log"
        self.process: subprocess.Popen | None = None
        # What each one-shot wrote to stderr, which is its log, for the check that no secret is in one.
        self.one_shot_logs: list[str] = []
        self.settings = {
            "SPLINT_DOMAIN": self.domain,
            "SPLINT_LISTEN": self.domain,
            "SPLINT_DATABASE_URL": run.postgres.create_database(name),
            "SPLINT_HOST_KEY_FILE": str(self.key_file),
            # Its own, as the folder beside the key would be every host's in this run.
            "SPLINT_FILES_DIR": str(run.work / f"{name}.files"),
            "SPLINT_PEERS_FILE": str(self.peers_file),
            "SPLINT_CLEANUP_SECS": "1",
            "SPLINT_RESERVED_NAMES": str(RESERVED_NAMES),
            **PLAIN_HTTP_FOR_TESTS,
            **settings,
        }
        self.listen = self.settings["SPLINT_LISTEN"]

    def env(self, **changes: str | None) -> dict[str, str]:
        """Its settings, with any changes, and nothing else of this shell's, as a service's are. A
        setting given as None isn't set."""
        settings = {name: value for name, value in {**self.settings, **changes}.items() if value is not None}
        return {"NO_COLOR": "1", "PATH": os.environ["PATH"], **settings}

    def start(self) -> None:
        with self.log.open("a") as log:
            self.process = subprocess.Popen([str(HOST)], env=self.env(), stdout=log, stderr=subprocess.STDOUT)

    def is_up(self) -> bool:
        return http("GET", f"http://{self.listen}/.well-known/splint/host")[0] == 200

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

    def one_shot(self, *command: str, **changes: str | None) -> subprocess.CompletedProcess:
        """An operator's one-shot, with this host's settings and any changes to them."""
        done = subprocess.run([str(HOST), *command], env=self.env(**changes), capture_output=True, text=True, timeout=ONE_SHOT_SECONDS)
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
        if name in WORDS_GO_OUT and isinstance((arguments or {}).get("text"), str):
            self.run.words.add(arguments["text"])
        started = time.monotonic()
        # Past a held wait's 25 seconds, so a wait that answers late shows as a failed check.
        answer = http("POST", f"http://{self.listen}/v1/tools/{name}", arguments, token=key, scheme=scheme, timeout=40)
        self.run.timed(f"{name} at {self.name}", time.monotonic() - started)
        return answer

    def block(self, other: "Host") -> None:
        """Names `other` in this host's peers file as blocked, so this host neither calls it nor takes
        a delivery from it, and returns once the running host goes by that."""
        self.write_peers(f"block {other.domain}\n")

    def unblock(self) -> None:
        self.write_peers("")

    def write_peers(self, content: str) -> None:
        """A new peers file moved into place, as an operator is told to change it, once the host says
        it goes by it."""
        before = self.logged().count(PEERS_IN_FORCE)
        new = self.peers_file.with_suffix(".new")
        new.write_text(content)
        os.replace(new, self.peers_file)
        if not wait_until(lambda: self.logged().count(PEERS_IN_FORCE) > before, PEERS_WITHIN):
            raise RuntimeError(f"{self.name} didn't take its new peers file")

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
        # Every message's words the run sent, which a host stores and never logs.
        self.words: set[str] = set()
        # Seconds each kind of call or wait took, by what it was.
        self.timings: dict[str, list[float]] = {}
        self.timings_lock = threading.Lock()

    def __enter__(self) -> "Run":
        # A start that fails leaves nothing behind, its folder included, as nothing else would clear it.
        try:
            subprocess.run(["cargo", "build", "--quiet", "-p", "host"], cwd=PACKAGES, check=True)
            for stop_signal in STOP_SIGNALS:
                signal.signal(stop_signal, stop_on_signal)
            self.postgres.start()
        except BaseException:
            self.postgres.stop()
            shutil.rmtree(self.work, ignore_errors=True)
            raise
        return self

    def host(self, name: str, **settings: str | None) -> Host:
        host = Host(self, name, settings)
        self.hosts.append(host)
        return host

    def timed(self, what: str, seconds: float) -> None:
        with self.timings_lock:
            self.timings.setdefault(what, []).append(seconds)

    def print_timings(self) -> None:
        if not self.timings:
            return
        print("\ntimings, in seconds: how many, the median and the longest", flush=True)
        for what, taken in sorted(self.timings.items()):
            print(f"  {what:<40} {len(taken):>4}  {statistics.median(taken):7.3f}  {max(taken):7.3f}", flush=True)

    def __exit__(self, _kind, error, _trace) -> None:
        global failures
        for stop_signal in STOP_SIGNALS:
            signal.signal(stop_signal, signal.SIG_IGN)
        # A sim that stops on an error has failed, whatever it checked before, and skipped what was left.
        stopped = error is not None and not (isinstance(error, SystemExit) and not error.code)
        failures += 1 if stopped else 0
        self.print_timings()
        if failures:
            for host in self.hosts:
                print(f"\n--- {host.log.name}\n{host.logged().decode(errors='replace')[-2000:]}")
        for host in self.hosts:
            host.stop()
        self.postgres.stop()
        shutil.rmtree(self.work, ignore_errors=True)
        if stopped:
            print("\nthe run stopped on an error, which counts as a failed check, before every check had run", flush=True)
        print(f"\n{'all checks passed' if failures == 0 else f'{failures} checks failed'}", flush=True)

    @staticmethod
    def exit_code() -> int:
        return 1 if failures else 0
