#!/usr/bin/env python3
"""Hostile bodies, headers, paths and encodings at every route of a running host, and a hostile peer
answering one.

    python3 sim/hostile_input.py [--seed N] [--minutes M]

Two real hosts on Postgres, each with an account's agent, and a made-up host whose agent's key the sim
holds, so a delivery can carry hostile fields under a real signature. The routes are the host's own,
its agents' tools over POST /v1/tools, and its deliveries. The other direction is a hostile peer: one
answering a host's lookups with anything, one answering its deliveries with anything, and one lying
about its key.

Checks: no process crashes or panics, no 500, no 5xx with more than a fixed word, no input-triggered
503, no secret or internal detail in a response or a log, nothing a caller sent repeated in a response
but the agent's own words read back, no message's words in a log, memory stays bounded, a slow sender
is let go, and what a hostile peer says never reaches an agent's word for its message.

Each run prints its seed. The same seed makes the same choices in each worker, though timing, fresh
keys and signatures differ, so a finding also saves its input under sim/runs/.

Not shown here: TLS, real networks or a proxy in front (everything is on localhost), hardware-held
keys, or release builds (these are debug builds, which panic on overflow and so catch more).
"""

import argparse
import base64
import collections
import json
import os
import random
import re
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import real_hosts
from other_hosts import DELIVER_PATH, Forged, MadeUpHost
from real_hosts import Agent, Host, body, message, new_id

TOOLS = ("whoami", "send", "list", "read", "wait")
HOST_ROUTES = [
    ("GET", "/.well-known/splint/host"),
    ("GET", "/.well-known/splint/agents/{}"),
    ("GET", "/"),
    ("GET", "/v0/release"),
    ("POST", DELIVER_PATH),
    *(("POST", f"/v1/tools/{tool}") for tool in TOOLS),
]
# The most each route takes of a body: a delivery's, a tool's call's, and what any other route takes.
DELIVERY_BODY_LIMIT = 4 * 1024 * 1024
TOOL_BODY_LIMIT = 3 * 1024 * 1024 + 512 * 1024
OTHER_BODY_LIMIT = 512 * 1024
WORKERS = 6
TEMPLATE_LIFETIME_SECS = 60
# Past a held wait's 25 seconds, so a wait answered at the end of its hold isn't taken for no answer.
ANSWER_TIMEOUT_SECS = 30.0
INCOMPLETE_TIMEOUT_SECS = 1.0
SLOW_SENDERS = 64
# Past the longest a host gives a request, so one that's still connected at the end shows it isn't closing them.
SLOW_SECS = 55
# As many of the largest body as the room a host has for bodies, at the usual limits, holds at once.
MAX_BODY_FLOOD_REQUESTS = 32
RSS_LIMIT_MIB = 400
# What a host may read in of the largest bodies at once, the room its usual limits give bodies, which its
# allocator can then keep, and as much again for the rest of the run.
RSS_GROWTH_LIMIT_MIB = 128 + 128
RUNS = Path(__file__).resolve().parent / "runs"

# These go in every hostile string, so a log or a response that repeats one shows up in a search.
MARKER = "zqxhostilecontentzqx"
LEAK = re.compile(
    rb"panicked|sqlx|postgres|SQLSTATE|/Users/|/private/|/home/|/var/folders/|src/[a-z_]+\.rs|backtrace|spl_[A-Za-z0-9_-]{20}|PRIVATE KEY|relation \"",
    re.IGNORECASE,
)
FIXED_5XX = {
    b'{"error":"try again"}',
    b'{"error":"try_again"}',
    b'{"error":"dates don\'t fit"}',
}
# What a sending host records of a peer's answer, and what an agent reads of its own message.
DELIVERY_FAILURES = {
    "", "unreachable", "peer_error", "peer_busy", "peer_refused", "recipient_not_found", "malformed", "local_error", "other_protocol",
    "no_such_address", "not_accepted", "too_many_waiting",
}
DELIVERY_STATES = {"pending", "delivered", "rejected", "expired", "peer_removed", "retired"}
AGENTS_WORDS = {None, "sent", "waiting", "delivered", "read", "failed"}
REASONS = {None, "cant_reach_yet", "no_such_address", "not_accepted", "too_many_waiting", "refused", "ran_out", "cant_reach"}


def nul_address(_campaign: "Campaign") -> bytes:
    return request("GET", "/.well-known/splint/agents/%00", [])


def nul_sender_in_an_envelope(campaign: "Campaign") -> bytes:
    """A delivery whose envelope claims a NUL as its sender. It's read before any signature is checked."""
    now = int(time.time())
    fields = {"v": 1, "sender": "\u0000", "recipient": "x", "body": "", "created_at": now, "expires_at": now + 60, "nonce": ""}
    header = json.dumps({"alg": "ES256", "typ": "splint-envelope"}).encode()
    envelope = f"{real_hosts.encode(header)}.{real_hosts.encode(json.dumps(fields).encode())}.{real_hosts.encode(bytes(64))}"
    delivery = {"envelope": envelope, "sender_identity": "", "from_host": campaign.other.domain, "proof": "x.y.z"}
    return request("POST", DELIVER_PATH, [("Content-Type", "application/json")], json.dumps(delivery).encode())


def only_a_string(route: str, auth: list) -> bytes:
    return request("POST", route, [("Content-Type", "application/json"), *auth], f'"{MARKER}"'.encode())


def is_503(status: int | str, _answer: bytes) -> bool:
    return status == 503


def repeats_input(_status: int | str, answer: bytes) -> bool:
    return MARKER.encode() in answer


# Inputs that broke something once. Each run replays them first, and any that does again is a finding.
ONCE_BROKE = [
    {"name": "a NUL address", "raw": nul_address, "broken": is_503},
    {"name": "a NUL sender in an unsigned envelope", "raw": nul_sender_in_an_envelope, "broken": is_503},
    {"name": "a body that's only a string, at a delivery", "raw": lambda _campaign: only_a_string(DELIVER_PATH, []), "broken": repeats_input},
    {"name": "a body that's only a string, at a tool", "raw": lambda campaign: only_a_string("/v1/tools/send", campaign.auth(campaign.targets[0])),
     "broken": repeats_input},
]
# What's found and tracked by an open issue, by kind, so it doesn't fail the run. A new way to break
# something does.
OPEN_FINDINGS: dict[str, int] = {}


class Findings:
    """What broke, by kind and route, with the first input that did it."""

    def __init__(self, out: Path) -> None:
        self.lock = threading.Lock()
        self.counts: collections.Counter = collections.Counter()
        self.statuses: collections.Counter = collections.Counter()
        self.out = out
        out.mkdir(parents=True, exist_ok=True)

    def add(self, kind: str, route: str, raw: object, detail: bytes = b"") -> None:
        with self.lock:
            key = (kind, route)
            self.counts[key] += 1
            if self.counts[key] == 1:
                print(f"FINDING {kind} at {route}: {repr(raw)[:300]} -> {detail[:300]!r}", flush=True)
                with (self.out / "findings.jsonl").open("a") as saved:
                    saved.write(json.dumps({
                        "kind": kind, "route": route, "input": repr(raw)[:8192], "response": repr(detail)[:4096],
                    }) + "\n")

    def status(self, target: str, route: str, status: object) -> None:
        with self.lock:
            self.statuses[(target, route, status)] += 1




def request(method: str, path: str, headers: list[tuple[str, str | bytes]], body: bytes = b"", length: bool = True) -> bytes:
    lines = [f"{method} {path} HTTP/1.1".encode(errors="surrogateescape"), b"Host: fuzz.test", b"Connection: close"]
    for name, value in headers:
        lines.append(name.encode() + b": " + (value if isinstance(value, bytes) else value.encode()))
    if length and (body or method == "POST"):
        lines.append(b"Content-Length: " + str(len(body)).encode())
    return b"\r\n".join(lines) + b"\r\n\r\n" + body


def exchange(port: int, raw: bytes, timeout: float = ANSWER_TIMEOUT_SECS) -> tuple[int | str, bytes]:
    """Sends bytes and reads one answer. The status is a word when no answer came."""
    received = b""
    silence = "closed"
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as connection:
            try:
                connection.sendall(raw)
            except OSError:
                pass  # It may refuse before reading everything, and its answer is still there to read.
            while chunk := connection.recv(65536):
                received += chunk
    except TimeoutError:
        silence = "timeout"
    except OSError:
        silence = "reset"
    status = received_status(received)
    if status is None:
        return silence, received[:200]
    return status, received.partition(b"\r\n\r\n")[2]


def received_status(received: bytes) -> int | None:
    match = re.match(rb"HTTP/1\.[01] (\d{3})", received)
    return int(match.group(1)) if match else None




def unsigned_compact(rng: random.Random, typ: str, fields: dict) -> str:
    """Shaped like a signed object, so it passes everything that runs before the signature check."""
    hostile = dict(fields)
    if hostile and rng.random() < 0.8:
        hostile[rng.choice(list(hostile))] = rng.choice(hostile_values(rng))
    header = json.dumps({"alg": "ES256", "typ": typ}).encode()
    return f"{real_hosts.encode(header)}.{real_hosts.encode(json.dumps(hostile).encode())}.{real_hosts.encode(rng.randbytes(64))}"


def hostile_values(rng: random.Random) -> list:
    return [
        None, True, 0, -1, 1.5, 1e308, 2**64, -(2**63) - 1, "", MARKER, MARKER + "\u0000", "\u0000", "\ud800",
        "‮" + MARKER, "a\nb" + MARKER, "../../etc/passwd", "x" * rng.choice([70, 70_000]), [], {}, [MARKER],
        {"a": MARKER}, "﻿" + MARKER, "splint1" + "0" * 64, "e" * 64, "'; DROP TABLE agents; --",
    ]


def mutate_compact(rng: random.Random, compact: str) -> str:
    parts = compact.split(".")
    choice = rng.randrange(9)
    if choice == 0:
        return ".".join(parts[:-1])
    if choice == 1:
        return compact + ".AAAA"
    if choice == 2:
        return compact + "=="
    if choice == 3:
        return compact.replace("-", "+").replace("_", "/")
    if choice == 4:
        return compact.replace(".", "。", 1)
    if choice == 5:
        return " " + compact
    if choice == 6:
        return compact[: rng.randrange(len(compact) + 1)]
    position = rng.randrange(len(compact))
    return compact[:position] + rng.choice("AB-_.=%\u0000") + compact[position + 1:]




def hostile_body(rng: random.Random, template: dict, limit: int) -> bytes:
    """A body made from a valid one, in one of the ways a JSON reader can go wrong."""
    good = json.dumps(template)
    field = rng.choice(list(template)) if template else "x"
    choice = rng.randrange(19)
    if choice <= 3:
        return json.dumps({**template, field: rng.choice(hostile_values(rng))}).encode()
    if choice == 4:
        return json.dumps({name: value for name, value in template.items() if name != field}).encode()
    if choice == 5:
        return ('{"%s":%s,' % (field, json.dumps(MARKER)) + good[1:]).encode()
    if choice == 6:
        return json.dumps({**template, "extra" + MARKER: MARKER}).encode()
    if choice == 7:
        escaped = "".join(f"\\u{ord(character):04x}" for character in field)
        return good.replace(f'"{field}"', f'"{escaped}"', 1).encode()
    if choice == 8:
        return good.encode()[: rng.randrange(len(good) + 1)]
    if choice == 9:
        raw = bytearray(good.encode())
        raw[rng.randrange(len(raw))] = rng.randrange(256)
        return bytes(raw)
    if choice == 10:
        depth = rng.choice([129, 1_000, 100_000])
        return rng.choice(["[", '{"a":']).encode() * depth
    if choice == 11:
        return rng.choice([f'"{MARKER}"', f'["{MARKER}"]', "null", "0", "1e999", "NaN", "true", f'{{"{MARKER}":1}}']).encode()
    if choice == 12:
        return rng.choice([b"\xef\xbb\xbf" + good.encode(), good.encode("utf-16"), good.encode("utf-32"), good.encode() + b"garbage"])
    if choice == 13:
        return good.replace(MARKER, "", 1).encode().replace(b'"', rng.choice([b"'", b'\xff"', b'\xc0\x80"']), 2)
    if choice == 14:
        return good.encode() + b" " * (limit + 1 - len(good) + rng.randrange(2))
    if choice == 15:
        return json.dumps({**template, field: "x" * (limit - len(good))}).encode()
    if choice == 16:
        return json.dumps({**template, field: "x" * (limit + 1)}).encode()
    if choice == 17 and isinstance(template.get(field), str) and template[field].count(".") == 2:
        compact = template[field]
        if rng.random() < 0.5:
            return json.dumps({**template, field: mutate_compact(rng, compact)}).encode()
        typ = json.loads(real_hosts.decode(compact.split(".")[0]))["typ"]
        return json.dumps({**template, field: unsigned_compact(rng, typ, real_hosts.payload_of(compact))}).encode()
    return json.dumps(template).encode().replace(b'"', b"\t\"\r\n ", 2)




def hostile_path(rng: random.Random, route: str) -> str:
    values = [
        "%00", "%ff", "%c0%80", "..%2f..%2fetc%2fpasswd", "%2e%2e", MARKER, "x" * rng.choice([1_000, 9_000, 70_000]),
        "é".encode().decode("latin-1"), "%F0%9F%98%80", "a%0d%0aX-Injected:%20" + MARKER, "%2500", "a;b=c",
        "a?x=" + MARKER, "a#b", "a/b", "ab" * rng.choice([32, 5_000]), "%E2%80%AE" + MARKER, "'%20OR%20'1'='1",
    ]
    if "{}" in route:
        return route.format(rng.choice(values))
    other = [
        route + "/", route.upper(), route + "?" + "a=" * 500, route + "?" + MARKER, "/" + route, route.replace("/", "//"),
        "http://other.test" + route, "*", route + "%00", route + "/.." + route, route + "/%2e%2e" + route,
    ]
    return rng.choice(other)




def hostile_framing(rng: random.Random, method: str, path: str, auth: list, body: bytes) -> tuple[bytes, bool]:
    """The same request, with its headers or framing wrong. True if it's fair for it to get no answer."""
    choice = rng.randrange(17)
    plain = [("Content-Type", "application/json"), *auth]
    if choice == 0:
        return request(method, path, auth, body), False
    if choice == 1:
        kind = rng.choice(["text/plain", "application/json; charset=utf-16", "application/jsonx", "", MARKER, "x" * 9000])
        return request(method, path, [("Content-Type", kind), *auth], body), False
    if choice == 2:
        return request(method, path, plain, body, length=False), False
    if choice == 3:
        return request(method, path, [*plain, ("Content-Length", str(len(body) + 50))], body, length=False), True
    if choice == 4:
        return request(method, path, [*plain, ("Content-Length", str(max(len(body) - 5, 0)))], body, length=False), False
    if choice == 5:
        length = rng.choice(["-1", "+5", "0x10", "18446744073709551616", "1,1", "5, 6", MARKER])
        return request(method, path, [*plain, ("Content-Length", length)], body, length=False), False
    if choice == 6:
        return request(method, path, [*plain, ("Content-Length", "1"), ("Content-Length", "2")], body, length=False), False
    if choice == 7:
        chunked = f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n"
        return request(method, path, [*plain, ("Transfer-Encoding", "chunked")], chunked, length=False), False
    if choice == 8:
        broken = rng.choice([b"zz\r\nabc\r\n", b"ffffffffffffffffff\r\n", b"5\r\nabc", b"-1\r\n", b"5;" + b"x" * 9000 + b"\r\n"])
        return request(method, path, [*plain, ("Transfer-Encoding", "chunked")], broken, length=False), True
    if choice == 9:
        chunk = b"x" * 65536
        many = (b"10000\r\n" + chunk + b"\r\n") * 40 + b"0\r\n\r\n"
        return request(method, path, [*plain, ("Transfer-Encoding", "chunked")], many, length=False), False
    if choice == 10:
        return request(method, path, [*plain, ("Transfer-Encoding", "chunked"), ("Content-Length", "3")], b"0\r\n\r\n", length=False), False
    if choice == 11:
        kind = rng.choice([("Transfer-Encoding", "gzip"), ("Content-Encoding", "gzip"), ("Expect", "100-continue"), ("Upgrade", "h2c")])
        return request(method, path, [*plain, kind], body), False
    if choice == 12:
        return request(method, path, [*plain, *[(f"X-{n}", "y" * 1024) for n in range(rng.choice([50, 200]))]], body), False
    if choice == 13:
        return request(method, path, [*plain, ("X-Long", "y" * rng.choice([9_000, 70_000, 400_000]))], body), False
    if choice == 14:
        bad = rng.choice([b"a\r\n b", b"a\x00b", b"\xff\xfe", b"a\nX-Injected: b", MARKER.encode() + b"\r\n"])
        return request(method, path, [*plain, ("X-Bad", bad)], body), False
    if choice == 15:
        return request(method, path, plain, body).replace(b"\r\n", b"\n"), False
    return request(method, path, plain, body)[: rng.randrange(1, 60)], True




def garbage(rng: random.Random) -> bytes:
    return rng.choice([
        rng.randbytes(rng.choice([1, 100, 70_000])),
        b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + rng.randbytes(64),
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        b"GET /\r\n\r\n",
        b"GET / HTTP/9.9\r\n\r\n",
        b"\r\n" * 1000,
        b"A" * 1_000_000,
        b"\x00" * 10_000,
    ])




class HostileServer:
    """Answers with whatever bytes it's told to, valid HTTP or not. It plays the host an address names."""

    def __init__(self) -> None:
        self.answer: bytes | None = b""
        self.requests: list[tuple[str, str]] = []
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(128)
        self.domain = f"127.0.0.1:{self.listener.getsockname()[1]}"
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        while True:
            connection, _ = self.listener.accept()
            threading.Thread(target=self.handle, args=(connection,), daemon=True).start()

    def handle(self, connection: socket.socket) -> None:
        with connection:
            try:
                connection.settimeout(5)
                received = b""
                while b"\r\n\r\n" not in received:
                    chunk = connection.recv(65536)
                    if not chunk:
                        return
                    received += chunk
                head, _, rest = received.partition(b"\r\n\r\n")
                match = re.search(rb"content-length: (\d+)", head, re.IGNORECASE)
                while match and len(rest) < int(match.group(1)):
                    rest += connection.recv(65536)
                if self.answer is None:
                    time.sleep(7)  # Longer than a host waits for a lookup.
                else:
                    connection.sendall(self.answer)
            except OSError:
                pass



def names_another_host(sent: bytes, template: dict) -> bool:
    """Whether a delivery names a sending host other than the one its template does, which a host has
    to call for its key."""
    try:
        named = json.loads(sent).get("from_host")
    except (ValueError, AttributeError):
        return False
    return isinstance(named, str) and named != template.get("from_host")


class Target:
    """One running host, an agent of its own whose key signs tools' calls, and where it listens."""

    def __init__(self, name: str, host: Host, agent: Agent) -> None:
        self.name, self.host, self.agent = name, host, agent
        self.port = int(host.listen.rsplit(":", 1)[1])


def body_limit(route: str) -> int:
    if route == DELIVER_PATH:
        return DELIVERY_BODY_LIMIT
    if route.startswith("/v1/tools/"):
        return TOOL_BODY_LIMIT
    return OTHER_BODY_LIMIT


class Campaign:
    """Runs hostile requests at every route, and checks what comes back."""

    def __init__(self, run: real_hosts.Run, targets: list[Target], other: MadeUpHost, forger: Forged, findings: Findings, seed: int) -> None:
        self.run, self.targets, self.other, self.forger, self.findings, self.seed = run, targets, other, forger, findings, seed
        self.templates: dict[str, dict] = {}
        self.template_lock = threading.Lock()
        self.templates_at = 0.0
        self.sent = 0
        self.rss_samples: dict[str, list[int]] = collections.defaultdict(list)
        self.health_slowest = 0.0
        # An agent reads back its own words and what reached it, the hostile ones included.
        self.acceptable_echo_routes = {f"/v1/tools/{tool}" for tool in ("list", "read", "wait")}
        self.fuzzed_on: dict[str, str] = {}

    @staticmethod
    def auth(target: Target) -> list[tuple[str, str]]:
        return [("Authorization", f"Bearer {target.agent.key}")]

    def auth_for(self, target: Target, route: str) -> list[tuple[str, str]]:
        return self.auth(target) if route.startswith("/v1/tools/") else []

    def refresh_templates(self) -> None:
        """Valid bodies, so a mutated one fails on the thing mutated, and not on being stale."""
        with self.template_lock:
            if time.monotonic() - self.templates_at < TEMPLATE_LIFETIME_SECS:
                return
            a, b = self.targets[0], self.targets[1]
            if not self.fuzzed_on:
                status, answer = a.agent.tool("send", {"to": b.agent.address, "text": f"{MARKER} a thread to fuzz the tools on"})
                self.fuzzed_on = answer if status == 200 else {"thread": "", "message": ""}
            to_b = self.forger.envelope(b.agent.id(), message(self.forger.address, [b.agent.address], f"{MARKER} a message"))
            self.templates = {
                DELIVER_PATH: {
                    "envelope": to_b, "sender_identity": self.forger.identity, "from_host": self.other.domain,
                    "proof": real_hosts.delivery_proof(self.other.key, to_b, self.other.domain, b.host.domain),
                },
                "/v1/tools/whoami": {},
                "/v1/tools/send": {"to": [b.agent.address], "cc": [], "text": f"{MARKER} a reply", "reply_to": self.fuzzed_on.get("message", ""),
                                   "done": False, "approved": "person"},
                "/v1/tools/list": {"unread": True, "addressed": False, "done": True, "since": "2026-01-01T00:00:00Z", "limit": 10},
                "/v1/tools/read": {"thread": self.fuzzed_on.get("thread", ""), "after": 0, "from_char": 0},
                "/v1/tools/wait": {"seconds": 1, "since": 0},
            }
            self.templates_at = time.monotonic()

    def check(self, target: Target, route: str, raw: object, status: int | str, answer: bytes, may_be_silent: bool,
              told_by_hostile_server: bool = False) -> None:
        findings = self.findings
        findings.status(target.name, route, status)
        if status == 500:
            findings.add("500", f"{target.name} {route}", raw, answer)
        elif isinstance(status, int) and status >= 500 and answer not in FIXED_5XX:
            findings.add("5xx with more than a fixed word", f"{target.name} {route}", raw, answer)
        elif status == 503 and not told_by_hostile_server:
            # A 503 tells a sending host to keep retrying, so nothing in a request should cause one.
            findings.add("input-triggered 503", f"{target.name} {route}", raw, answer)
        if LEAK.search(answer):
            findings.add("internal detail in a response", f"{target.name} {route}", raw, answer)
        if MARKER.encode() in answer and route not in self.acceptable_echo_routes:
            findings.add("raw input repeated in a response", f"{target.name} {route}", raw, answer)
        if isinstance(status, str) and status != "closed" and not may_be_silent:
            findings.add(f"no answer ({status})", f"{target.name} {route}", raw, answer)

    def one_request(self, rng: random.Random) -> None:
        target = rng.choice(self.targets)
        method, route = rng.choice(HOST_ROUTES)
        template = self.templates.get(route, {})
        path = route.format(rng.choice([target.agent.address, f"nobody.x~{target.host.domain}"])) if "{}" in route else route
        strategy = rng.randrange(10)
        may_be_silent = False
        names_a_host = False
        if strategy <= 4 and method != "GET":
            sent = hostile_body(rng, template, body_limit(route))
            raw = request(method, path, [("Content-Type", "application/json"), *self.auth_for(target, route)], sent)
            names_a_host = route == DELIVER_PATH and names_another_host(sent, template)
        elif strategy <= 4:
            raw = request(method, path, self.hostile_auth(rng, target))
        elif strategy == 5:
            path = hostile_path(rng, route)
            raw = request(method, path, self.auth_for(target, route))
        elif strategy == 6:
            word = rng.choice(["PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT", "PROPFIND", "get", "G" * 9000, "GET\x00"])
            raw = request(word, path, self.auth_for(target, route), json.dumps(template).encode())
            may_be_silent = word in ("HEAD", "CONNECT")
        elif strategy == 7:
            raw = request(method, path, [("Content-Type", "application/json"), *self.hostile_auth(rng, target)], json.dumps(template).encode())
        elif strategy == 8:
            sent = json.dumps(template).encode() if template else b""
            raw, may_be_silent = hostile_framing(rng, method, path, self.auth_for(target, route), sent)
        else:
            raw, may_be_silent = garbage(rng), True
        timeout = INCOMPLETE_TIMEOUT_SECS if may_be_silent else ANSWER_TIMEOUT_SECS
        status, answer = exchange(target.port, raw, timeout)
        # A delivery naming a host this one can't reach is told to come back, as that host may be back.
        self.check(target, route, raw[:4096], status, answer, may_be_silent, names_a_host)
        self.sent += 1

    def hostile_auth(self, rng: random.Random, target: Target) -> list:
        key = target.agent.key
        value = rng.choice([
            f"Bearer {key}x", f"Bearer {key[:-1]}", f"bearer {key}", f"Bearer  {key}", f"Bearer {key.upper()}", "Bearer ", "Bearer",
            MARKER, b"Bearer \xff\xfe", "Bearer " + "A" * rng.choice([9_000, 70_000]), f"Basic {base64.b64encode(MARKER.encode()).decode()}",
            f"Splint {key}", f"Bearer spl_{MARKER}", "Bearer spl_" + "A" * 43,
        ])
        extra = [("Authorization", MARKER)] if rng.random() < 0.1 else []
        return [("Authorization", value), *extra]

    def sample_memory(self) -> None:
        for host in self.run.hosts:
            if host.process and host.process.poll() is None:
                listed = subprocess.run(["ps", "-o", "rss=", "-p", str(host.process.pid)], capture_output=True, text=True).stdout.strip()
                if listed:
                    self.rss_samples[host.name].append(int(listed) // 1024)

    def still_healthy(self, where: str) -> bool:
        healthy = True
        for target in self.targets:
            if target.host.process is None or target.host.process.poll() is not None:
                self.findings.add("process exited", where, target.name)
                healthy = False
                continue
            started = time.monotonic()
            status, _ = exchange(target.port, request("POST", "/v1/tools/whoami", [("Content-Type", "application/json"), *self.auth(target)], b"{}"))
            if status != 200:
                self.findings.add(f"health check got {status}", where, target.name)
                healthy = False
            self.health_slowest = max(self.health_slowest, time.monotonic() - started)
        return healthy

    def fuzz_for(self, seconds: float) -> None:
        deadline = time.monotonic() + seconds
        errors: list[BaseException] = []

        def work(worker: int) -> None:
            rng = random.Random(f"{self.seed}-{worker}")
            while time.monotonic() < deadline and not errors:
                try:
                    self.one_request(rng)
                except Exception as error:  # A bug here must not pass for a quiet run.
                    errors.append(error)

        threads = [threading.Thread(target=work, args=(worker,), daemon=True) for worker in range(WORKERS)]
        for thread in threads:
            thread.start()
        while time.monotonic() < deadline and not errors:
            time.sleep(5)
            self.refresh_templates()
            self.sample_memory()
            self.still_healthy("during the fuzz run")
            print(f"  {self.sent} requests, {deadline - time.monotonic():.0f}s left", flush=True)
        for thread in threads:
            thread.join(ANSWER_TIMEOUT_SECS + 10)
        if errors:
            raise errors[0]

    def replay_once_broke(self) -> None:
        target = self.targets[0]
        for breaker in ONCE_BROKE:
            status, answer = exchange(target.port, breaker["raw"](self))
            broken = breaker["broken"](status, answer)
            print(f"  {'FAIL' if broken else 'ok  '} {breaker['name']}: {status}", flush=True)
            if broken:
                self.findings.add("what broke once broke again", target.name, breaker["name"], answer)


def deliveries_out_of_place(campaign: Campaign) -> None:
    """A real delivery, and its proof where it doesn't fit. Each has a control that succeeds."""
    findings, other, forger = campaign.findings, campaign.other, campaign.forger
    b = campaign.targets[1]

    def expect(name: str, got: object, *wanted: object) -> None:
        if got not in wanted:
            findings.add("a delivery out of place wasn't refused", name, got)
        print(f"  {'ok  ' if got in wanted else 'FAIL'} {name}: {got}", flush=True)

    words = f"{MARKER} delivered twice"
    envelope = forger.envelope(b.agent.id(), message(forger.address, [b.agent.address], words))
    expect("control: a real delivery", other.deliver(b.host, envelope, forger)[0], 200)
    expect("the same delivery again is answered as taken", other.deliver(b.host, envelope, forger)[0], 200)
    expect("and stored once", b.host.sql(f"SELECT count(*) FROM messages WHERE copy_id = '{real_hosts.copy_id_of(envelope)}'"), "1")
    another = forger.envelope(b.agent.id(), message(forger.address, [b.agent.address], f"{MARKER} another"))
    fields = {"envelope": envelope, "sender_identity": forger.identity, "from_host": other.domain,
              "proof": real_hosts.delivery_proof(other.key, another, other.domain, b.host.domain)}
    expect("another message's delivery proof", real_hosts.posted(f"http://{b.host.domain}{DELIVER_PATH}", fields)[0], 400)
    fields["proof"] = real_hosts.delivery_proof(other.key, envelope, other.domain, campaign.targets[0].host.domain)
    expect("a delivery proof for another host", real_hosts.posted(f"http://{b.host.domain}{DELIVER_PATH}", fields)[0], 400)


def signed_hostile_envelopes(campaign: Campaign) -> None:
    """Hostile fields under a real signature and a real proof, which is what gets past the checks that
    come first."""
    findings, other, forger = campaign.findings, campaign.other, campaign.forger
    b = campaign.targets[1]
    now = int(time.time())
    to_b = [b.agent.address]
    first = message(forger.address, to_b, f"{MARKER} signed")
    good = {"v": 1, "sender": forger.id, "recipient": b.agent.id(), "body": first, "created_at": now, "expires_at": now + 3600,
            "nonce": real_hosts.encode(os.urandom(16))}
    cases = {
        "a NUL recipient": {"recipient": "\u0000"},
        "a huge recipient": {"recipient": "x" * 100_000},
        "a lone surrogate recipient": {"recipient": "\ud800"},
        "an unknown recipient": {"recipient": "splint1" + "0" * 64},
        "an empty nonce": {"nonce": ""},
        "no nonce": {"nonce": None},
        "expiry before creation": {"created_at": now + 60, "expires_at": now + 30},
        "the body as a number": {"body": 1},
        "a body that isn't a message's": {"body": f"{MARKER} words"},
        "a NUL in its words": {"body": message(forger.address, to_b, f"{MARKER}\u0000")},
        "a from at another host": {"body": message(f"x.y~{campaign.targets[0].host.domain}", to_b, MARKER)},
        "a from that isn't an address": {"body": message(MARKER, to_b, MARKER)},
        "a message that doesn't name its recipient": {"body": message(forger.address, [f"x.y~{other.domain}"], MARKER)},
        "a message naming 21": {"body": message(forger.address, to_b + [f"x{number}.y~{other.domain}" for number in range(20)], MARKER)},
        "a receipt with words": {"body": body(thread="e" * 64, read=["e" * 64], text=MARKER)},
        "a receipt for a thread not held": {"body": body(thread=new_id(), read=[new_id()])},
        "a thread that's no message's": {"body": body(id=new_id(), thread=MARKER, **{"from": forger.address}, to=to_b, text=MARKER)},
        "a body's keys out of order": {"body": json.dumps({"text": MARKER, "from": forger.address, "id": "e" * 64, "thread": "e" * 64, "to": to_b},
                                                          separators=(",", ":"))},
    }
    for name, change in cases.items():
        fields = {**good, **change}
        # In the one encoding, so it's the odd field that's refused and not the spacing.
        compact = real_hosts.sign_jws(forger.key, "splint-envelope", json.dumps(fields, separators=(",", ":")).encode())
        status, refusal = other.deliver(b.host, compact, forger)
        print(f"  {name}: {status} {refusal}", flush=True)
        if status in (500, 503):
            findings.add(f"input-triggered {status}", f"signed envelope with {name}", compact)


def largest_bodies_at_once(campaign: Campaign) -> None:
    """Every request as large as a route allows, all at once, which is the memory check's worst case."""
    for target in campaign.targets:
        for method, route in HOST_ROUTES:
            if method == "GET":
                continue
            raw = request(method, route, [("Content-Type", "application/json"), *campaign.auth_for(target, route)], b" " * (body_limit(route) - 1))
            threads = [threading.Thread(target=exchange, args=(target.port, raw), daemon=True) for _ in range(MAX_BODY_FLOOD_REQUESTS)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(ANSWER_TIMEOUT_SECS * 2)
            campaign.sample_memory()
    campaign.still_healthy("largest bodies")


def slow_senders(campaign: Campaign) -> dict[str, object]:
    """Connections that send one byte at a time, split across headers and bodies, against a live check."""
    results: dict[str, object] = {}
    target = campaign.targets[0]
    connections = []
    for number in range(SLOW_SENDERS):
        connection = socket.create_connection(("127.0.0.1", target.port), timeout=5)
        if number % 2:
            connection.sendall(f"POST /v1/tools/whoami HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {target.agent.key}\r\nContent-Length: 1000\r\n\r\n".encode())
        else:
            connection.sendall(b"GET /.well-known/splint/host HTTP/1.1\r\nHost: x\r\nX-Slow: ")
        connections.append(connection)
    slowest, failed = 0.0, 0
    deadline = time.monotonic() + SLOW_SECS
    while time.monotonic() < deadline:
        alive = []
        for connection in connections:
            try:
                connection.sendall(b"a")
                alive.append(connection)
            except OSError:
                connection.close()
        connections = alive
        started = time.monotonic()
        status, _ = exchange(target.port, request("GET", "/.well-known/splint/host", []), 10)
        slowest = max(slowest, time.monotonic() - started)
        failed += status != 200
        time.sleep(1)
    campaign.sample_memory()
    results[target.name] = {
        "slow senders": SLOW_SENDERS, "still connected after seconds": SLOW_SECS, "still connected": len(connections),
        "live check slowest seconds": round(slowest, 3), "live checks failed": failed,
    }
    if connections:
        campaign.findings.add("a host kept a slow sender past its deadline", target.name, len(connections))
    if failed:
        campaign.findings.add("slow senders stopped a live check", target.name, failed)
    for connection in connections:
        connection.close()
    return results


def http_answer(status: str, content: bytes, extra: bytes = b"") -> bytes:
    return f"HTTP/1.1 {status}\r\nContent-Length: {len(content)}\r\n".encode() + extra + b"Connection: close\r\n\r\n" + content


def hostile_answers(rng: random.Random, good: dict) -> list[tuple[str, bytes | None]]:
    """What a hostile server can say, around a valid answer of the right shape."""
    answers: list[tuple[str, bytes | None]] = [("mutated json", http_answer("200 OK", hostile_body(rng, good, 1 << 16))) for _ in range(60)]
    good_bytes = json.dumps(good).encode()
    answers += list({
        "server error": http_answer("500 Internal Server Error", f"{MARKER} stack".encode()),
        "redirect": http_answer("302 Found", b"", b"Location: http://169.254.169.254/\r\n"),
        "no content": http_answer("204 No Content", b""),
        "teapot": http_answer("418 I'm a teapot", f'{{"error":"{MARKER}"}}'.encode()),
        "not found with a word": http_answer("404 Not Found", MARKER.encode(), b"Splint-Refusal: no_such_address\r\n"),
        "not found with a hostile word": http_answer("404 Not Found", MARKER.encode(), f"Splint-Refusal: {MARKER}\r\n".encode()),
        "empty": b"",
        "garbage": rng.randbytes(1000),
        "bad status line": b"HTTP/1.1 9999 " + MARKER.encode() + b"\r\n\r\n",
        "bad version": b"HTTP/7.7 200 OK\r\nContent-Length: 2\r\n\r\n{}",
        "length too short": b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n" + good_bytes,
        "length too long": b"HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\n" + good_bytes,
        "length negative": b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n" + good_bytes,
        "two lengths": b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}",
        "no framing": b"HTTP/1.1 200 OK\r\n\r\n" + good_bytes,
        "broken chunks": b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc",
        "gzip claim": http_answer("200 OK", good_bytes, b"Content-Encoding: gzip\r\n"),
        "huge header": http_answer("200 OK", good_bytes, b"X-Big: " + b"y" * 500_000 + b"\r\n"),
        "bad header": http_answer("200 OK", good_bytes, b"X-Bad: \xff\x00\r\n"),
        "many continues": b"HTTP/1.1 100 Continue\r\n\r\n" * 1000 + http_answer("200 OK", good_bytes),
        "deep json": http_answer("200 OK", b"[" * 100_000),
        "another address's agent": http_answer("200 OK", json.dumps({**good, "address": f"x.y~{MARKER}.example"}).encode()),
        "an ID its identity doesn't hash to": http_answer("200 OK", json.dumps({**good, "agent_id": "splint1" + "0" * 64}).encode()),
        "never answers": None,
    }.items())
    return answers


def a_hostile_peer_answering_lookups(campaign: Campaign, rng: random.Random) -> None:
    """An agent's messages to addresses at a host that answers its lookups with anything. The send
    answers with fixed words, and an agent's word for each copy is one of its own."""
    findings, forger = campaign.findings, campaign.forger
    target = campaign.targets[0]
    server = HostileServer()
    answers = hostile_answers(rng, {})
    for number, (name, raw) in enumerate(answers):
        address = f"h{number}.x~{server.domain}"
        good = {"agent_id": forger.id, "identity": forger.identity, "address": address}
        server.answer = raw if name != "mutated json" else http_answer("200 OK", hostile_body(rng, good, 1 << 16))
        sent = json.dumps({"to": address, "text": f"{MARKER} to a hostile host"}).encode()
        status, answer = exchange(target.port, request("POST", "/v1/tools/send", [("Content-Type", "application/json"), *campaign.auth(target)], sent))
        campaign.check(target, f"/v1/tools/send, lookup told: {name}", (name, raw if raw is None else raw[:2048]), status, answer, False, True)
    # Each copy that waits to be looked up again would be, at a host nobody runs after this.
    target.host.sql(f"DELETE FROM outbound WHERE recipient_host = '{server.domain}'")
    for each in real_hosts.threads(target.agent):
        for delivery in each.get("your_latest", {}).get("delivery", []):
            if delivery.get("word") not in AGENTS_WORDS or delivery.get("reason") not in REASONS:
                findings.add("a hostile host's words reached an agent's word", "/v1/tools/list", each)
    print(f"  {len(answers)} hostile lookup answers", flush=True)


def a_hostile_peer_answering_deliveries(campaign: Campaign, rng: random.Random) -> None:
    """A host that answers lookups as a host does, and its deliveries with any status, word and body.
    What it says reaches only the sending host's fixed words, and the agent's."""
    findings, other = campaign.findings, campaign.other
    target = campaign.targets[0]
    desk = other.agent("desk")
    statuses = [200, 201, 204, 301, 400, 401, 403, 404, 408, 409, 413, 422, 425, 429, 500, 502, 503, 599]
    words = [{}, {"Splint-Refusal": "malformed"}, {"Splint-Refusal": "no_such_address"}, {"Splint-Refusal": MARKER},
             {"Splint-Refusal": "\xff"}, {"X-Big": "y" * 60_000}, {"splint-protocol": MARKER}]
    other.respond = lambda method, path, _sent: (rng.choice(statuses), rng.choice(words), rng.randbytes(rng.choice([0, 1000]))) \
        if method == "POST" and path == DELIVER_PATH else None
    sent = []
    for number in range(40):
        status, answer = target.agent.tool("send", {"to": desk.address, "text": f"{MARKER} to a hostile peer, {number}"})
        if status == 200:
            sent.append(answer["thread"])
    time.sleep(10)
    if not sent:
        findings.add("control: nothing was taken to go to the hostile peer", "/v1/tools/send", 0)
    rows = target.host.sql("SELECT status || '|' || coalesce(last_failure, '') FROM outbound WHERE recipient_host = "
                           f"'{other.domain}'")
    for line in rows.splitlines():
        state, failure = line.split("|")
        findings.status(target.name, "outbound to a hostile peer", state)
        if state not in DELIVERY_STATES or failure not in DELIVERY_FAILURES:
            findings.add("a peer's words reached a delivery's status", "outbound", line)
    for thread in sent:
        for shown in real_hosts.messages(target.agent, thread):
            for delivery in shown.get("delivery", []):
                if delivery.get("word") not in AGENTS_WORDS or delivery.get("reason") not in REASONS:
                    findings.add("a peer's words reached an agent's word for its message", "/v1/tools/read", shown)
    other.respond = None
    print(f"  {len(sent)} messages to a hostile peer, {len(rows.splitlines())} queued rows read", flush=True)


def a_hostile_peer_lying_about_its_key(campaign: Campaign, rng: random.Random) -> None:
    """A peer that lies about its key on the way in. A delivery passes only on the key it really holds."""
    findings, forger = campaign.findings, campaign.forger
    b = campaign.targets[1]
    liar = MadeUpHost(campaign.run, "liar")
    good = {"domain": liar.domain, "key": liar.published}

    def deliver() -> tuple[int | str, bytes]:
        envelope = forger.envelope(b.agent.id(), message(f"x.y~{liar.domain}", [b.agent.address], f"{MARKER} via a liar {time.monotonic_ns()}"))
        fields = {"envelope": envelope, "sender_identity": forger.identity, "from_host": liar.domain,
                  "proof": real_hosts.delivery_proof(liar.key, envelope, liar.domain, b.host.domain)}
        return exchange(b.port, request("POST", DELIVER_PATH, [("Content-Type", "application/json")], json.dumps(fields).encode()))

    # A host it doesn't name is gone by what it last found for a while, so only one it names has each
    # answer below read at all.
    b.host.write_peers(f"peer {liar.domain}\n")
    for _ in range(150):
        # A pinned key isn't asked for again, and it's the first answer that a lie could get through.
        b.host.sql(f"DELETE FROM peer_keys WHERE domain = '{liar.domain}'")
        told = hostile_body(rng, good, 1 << 16)
        liar.respond = lambda method, path, _sent, told=told: (rng.choice([200, 200, 200, 404, 500, 302]), {}, told) if method == "GET" else None
        asked = len(liar.hits)
        status, answer = deliver()
        if len(liar.hits) == asked:
            findings.add("control: a hostile key answer was never read", "host-b /v0/deliver", told[:2048], answer)
        campaign.check(b, "/v0/deliver, peer key told hostile", told[:2048], status, answer, False, True)
        if status == 200:
            try:
                parsed = json.loads(told)
            except ValueError:
                parsed = {}
            if parsed.get("key") != liar.published or parsed.get("domain") != liar.domain:
                findings.add("a delivery passed on a wrong peer key", "host-b /v0/deliver", told, answer)
    b.host.unblock()
    liar.stop()
    print("  150 hostile key answers", flush=True)


def scan_logs(campaign: Campaign, out: Path) -> dict[str, dict[str, int]]:
    """Everything the hosts and their one-shots wrote, for panics, secrets and message content."""
    findings, run = campaign.findings, campaign.run
    logs = {host.name: host.logged() + "\n".join(host.one_shot_logs).encode() for host in run.hosts}
    everything = b"\n".join(logs.values())
    if b"panicked" in everything:
        findings.add("panic in a log", "logs", [line for line in everything.splitlines() if b"panicked" in line][:5])
    secrets = {}
    for host in run.hosts:
        for path in (host.key_file, host.accounts_key):
            if path.exists():
                raw = path.read_bytes()
                secrets[f"{path.name} as hex"] = raw.hex().encode()
                secrets[f"{path.name} as base64"] = base64.b64encode(raw)
                secrets[f"{path.name} as url base64"] = real_hosts.encode(raw).encode()
    for name, secret in secrets.items():
        if secret in everything:
            findings.add("secret in a log", "logs", name)
    found = real_hosts.content_in(everything, {secret for secret in run.secrets})
    if found:
        findings.add("an agent's key in a log", "logs", len(found))
    if MARKER.encode() in everything:
        lines = [line[:300] for line in everything.splitlines() if MARKER.encode() in line][:5]
        findings.add("raw input in a log", "logs", lines)
    if real_hosts.envelope_in(everything):
        findings.add("an envelope in a log", "logs", "")
    levels: dict[str, dict[str, int]] = {}
    for name, text in logs.items():
        levels[name] = {level: text.count(f" {level} ".encode()) for level in ("ERROR", "WARN")}
        levels[name]["bytes"] = len(text)
    samples = [line.decode(errors="replace")[:220] for line in everything.splitlines() if b" ERROR " in line][:10]
    (out / "error-log-samples.txt").write_text("\n".join(samples) + "\n")
    return levels


def report(campaign: Campaign, seed: int, slow: dict, levels: dict, seconds: float, out: Path) -> int:
    findings = campaign.findings
    print(f"\nseed {seed}: {campaign.sent} random requests in {seconds:.0f}s with {WORKERS} workers, debug builds")
    print("\nanswers by target and route")
    rows: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for (target, route, status), count in findings.statuses.items():
        rows[f"{target} {route}"][str(status)] += count
    for row in sorted(rows):
        print(f"  {row}: " + ", ".join(f"{status}={count}" for status, count in sorted(rows[row].items())))
    print("\nmemory in MiB (first sample, largest, last)")
    for name, samples in sorted(campaign.rss_samples.items()):
        print(f"  {name}: {samples[0]}, {max(samples)}, {samples[-1]}")
        if max(samples) > RSS_LIMIT_MIB or samples[-1] - samples[0] > RSS_GROWTH_LIMIT_MIB:
            findings.add("memory grew past its bound", name, samples[-10:])
    print(f"\nslowest live check while fuzzing: {campaign.health_slowest:.3f}s")
    print("\nslow senders")
    for name, result in slow.items():
        print(f"  {name}: {result}")
    print("\nlog lines by host")
    for name, counts in sorted(levels.items()):
        print(f"  {name}: {counts}")
    print("\nfindings")
    fresh = 0
    for (kind, route), count in sorted(findings.counts.items()):
        issue = OPEN_FINDINGS.get(kind)
        fresh += issue is None
        print(f"  {count:>7}  {kind} at {route}{f' (open: #{issue})' if issue else ' (NEW)'}")
    print(f"\ninputs saved under {out}")
    print(f"{'nothing new broke' if not fresh else f'{fresh} new findings'}")
    return 1 if fresh else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seed", type=int, default=int.from_bytes(os.urandom(4), "big"))
    parser.add_argument("--minutes", type=float, default=float(os.environ.get("SPLINT_FUZZ_MINUTES", "10")))
    arguments = parser.parse_args()
    seed = arguments.seed
    print(f"seed {seed}: replay with python3 sim/hostile_input.py --seed {seed}", flush=True)
    out = RUNS / f"hostile-input-{seed}"
    findings = Findings(out)
    rng = random.Random(seed)
    with real_hosts.Run() as run:
        a, b = run.host("host_a"), run.host("host_b")
        if not real_hosts.check("control: two hosts start", a.started() and b.started()):
            return run.exit_code()
        other = MadeUpHost(run, "fuzzer")
        try:
            targets = [Target("host-a", a, a.account("ana@example.com", "ana", "desk")), Target("host-b", b, b.account("ben@example.com", "ben", "books"))]
            campaign = Campaign(run, targets, other, other.agent("mal"), findings, seed)
            campaign.refresh_templates()
            campaign.sample_memory()
            print("\nwhat broke once", flush=True)
            campaign.replay_once_broke()
            print("\ndeliveries out of place", flush=True)
            deliveries_out_of_place(campaign)
            print("\nsigned envelopes with hostile fields", flush=True)
            signed_hostile_envelopes(campaign)
            print("\nhostile requests", flush=True)
            started = time.monotonic()
            campaign.fuzz_for(arguments.minutes * 60)
            seconds = time.monotonic() - started
            print("\nlargest bodies at once", flush=True)
            largest_bodies_at_once(campaign)
            print("\nslow senders", flush=True)
            slow = slow_senders(campaign)
            print("\na hostile peer answering a host", flush=True)
            a_hostile_peer_answering_lookups(campaign, rng)
            a_hostile_peer_answering_deliveries(campaign, rng)
            a_hostile_peer_lying_about_its_key(campaign, rng)
            campaign.still_healthy("at the end")
            campaign.sample_memory()
            levels = scan_logs(campaign, out)
            outcome = report(campaign, seed, slow, levels, seconds, out)
        finally:
            other.stop()
    return outcome or run.exit_code()


if __name__ == "__main__":
    sys.exit(main())
