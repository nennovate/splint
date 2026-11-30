#!/usr/bin/env python3
"""The other side of an exchange, for sims of what a real host does with it: a host anyone could run,
here on 127.0.0.1 with a key of its own.

A MadeUpHost publishes its key and answers lookups for the agents it makes, whose keys the sim holds,
so the sim can sign as them, as anyone could for agents of their own. It takes every delivery for one
of its agents and keeps it, refuses one for an agent it was told refuses with `not_accepted`, and says
`no_such_address` for anyone else. A scenario can set `respond` to answer any call its own way first,
as a broken, slow or hostile host would, and `publish` to have it publish another key. It stands in
for the other side, never for a host under test.
"""

import json
import socket
import threading
import urllib.parse
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import real_hosts

HOST_PAGE = "/.well-known/splint/host"
AGENTS_PATH = "/.well-known/splint/agents/"
DELIVER_PATH = "/v0/deliver"
# Its own send buffer while it streams an answer, small so what it holds once the caller stops reading
# is the same on every machine, rather than whatever the kernel lets a socket grow to.
STREAMING_SEND_BUFFER = 1024 * 1024

# What a scenario's `respond` gives: a status, headers and a body, or a body's chunks, which are sent
# until the caller stops reading. None leaves the call to the host's own answer.
Answer = tuple[int, dict[str, str], bytes | Iterable[bytes]]


@dataclass
class Forged:
    """An agent at a made-up host, whose key the sim holds."""

    address: str
    key: Path
    identity: str
    id: str

    def envelope(self, to_id: str, said_in_it: str, lifetime: int = 3600) -> str:
        return real_hosts.signed_envelope(self.key, self.id, to_id, said_in_it, lifetime)


def answer_naming(sent: bytes) -> bytes:
    """What a real host answers a delivery it took with, naming the message, or nothing for a call
    that isn't one."""
    try:
        return json.dumps({"message_id": real_hosts.message_id_of(json.loads(sent)["envelope"])}).encode()
    except (ValueError, KeyError, TypeError, IndexError):
        return b"{}"


class MadeUpHost:
    """A host anyone could run, on 127.0.0.1 under `domain_name`, with a key of its own."""

    def __init__(self, run: real_hosts.Run, name: str = "made-up", domain_name: str = "127.0.0.1") -> None:
        self.run = run
        self.name = name
        self.key = run.work / f"{name}-host.key"
        self.published = real_hosts.new_key(self.key)
        self.agents: dict[str, Forged] = {}
        self.refusing: set[str] = set()
        self.taken: list[str] = []
        self.hits: list[str] = []
        self.last_headers: dict[str, str] = {}
        self.bytes_sent = 0
        self.respond: Callable[[str, str, bytes], Answer | None] | None = None
        self.lock = threading.Lock()
        made_up = self

        class Handler(BaseHTTPRequestHandler):
            def answer_call(self) -> None:
                sent = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                path = urllib.parse.unquote(self.path)
                with made_up.lock:
                    made_up.hits.append(path)
                    made_up.last_headers = {header.lower(): value for header, value in self.headers.items()}
                respond = made_up.respond
                answered = respond(self.command, path, sent) if respond else None
                status, headers, body = answered or made_up.answer(self.command, path, sent)
                self.send_response(status)
                for header, value in headers.items():
                    self.send_header(header, value)
                if isinstance(body, bytes):
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.write(body)
                    return
                self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, STREAMING_SEND_BUFFER)
                self.end_headers()
                for chunk in body:
                    if not self.write(chunk):
                        return

            def write(self, chunk: bytes) -> bool:
                try:
                    self.wfile.write(chunk)
                except OSError:
                    # A caller that hung up, which is what a limit should make it do.
                    return False
                with made_up.lock:
                    made_up.bytes_sent += len(chunk)
                return True

            do_GET = answer_call
            do_POST = answer_call

            def log_message(self, *_) -> None:
                pass

        class Server(ThreadingHTTPServer):
            # The default of 5 refuses some connections from a host sending a backlog.
            request_queue_size = 128
            daemon_threads = True

        self.server = Server(("127.0.0.1", 0), Handler)
        self.domain = f"{domain_name}:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def agent(self, name: str, refuses: bool = False, padding: int = 0) -> Forged:
        """An agent here, whose key the sim holds, which this host answers lookups for. One that
        `refuses` is refused every message, as an agent that won't take someone's is."""
        key = self.run.work / f"{self.name}-{name}.key"
        identity, agent_id = real_hosts.new_identity(key, padding)
        forged = Forged(f"{name}.{self.name}~{self.domain}", key, identity, agent_id)
        self.agents[forged.address] = forged
        if refuses:
            self.refusing.add(agent_id)
        return forged

    def publish(self, public: str) -> None:
        """Publishes another key on its page from now, as a host whose key changed, or whose name
        someone else took, would."""
        self.published = public

    def answer(self, method: str, path: str, sent: bytes) -> Answer:
        """What this host answers on its own."""
        if method == "GET" and path == HOST_PAGE:
            return 200, {}, json.dumps({"domain": self.domain, "key": self.published}).encode()
        if method == "GET" and path.startswith(AGENTS_PATH):
            agent = self.agents.get(path.removeprefix(AGENTS_PATH))
            if agent is None:
                return 404, {real_hosts.REFUSAL_HEADER: "no_such_address"}, b'{"error":"no_such_address"}'
            return 200, {}, json.dumps({"agent_id": agent.id, "identity": agent.identity, "address": agent.address}).encode()
        if method == "POST" and path == DELIVER_PATH:
            try:
                envelope = json.loads(sent)["envelope"]
                recipient = real_hosts.payload_of(envelope)["recipient"]
            except (ValueError, KeyError, TypeError, IndexError):
                return 400, {real_hosts.REFUSAL_HEADER: "malformed"}, b'{"error":"malformed"}'
            if recipient in self.refusing:
                return 403, {real_hosts.REFUSAL_HEADER: "not_accepted"}, b'{"error":"not_accepted"}'
            if recipient not in {agent.id for agent in self.agents.values()}:
                return 404, {real_hosts.REFUSAL_HEADER: "no_such_address"}, b'{"error":"no_such_address"}'
            with self.lock:
                self.taken.append(envelope)
            return 200, {}, answer_naming(sent)
        return 404, {}, b"{}"

    def deliver(self, to: real_hosts.Host, envelope: str, sender: Forged) -> tuple[int, str | None]:
        """Delivers as this host, with its own key's proof, as a host anyone runs would."""
        return real_hosts.deliver(to.domain, envelope, sender.identity, self.domain, self.key)

    def took(self, said_in_it: str) -> list[str]:
        """The envelopes it took whose body holds these words."""
        with self.lock:
            taken = list(self.taken)
        return [envelope for envelope in taken if said_in_it in real_hosts.payload_of(envelope)["body"]]

    def delivered_here(self) -> int:
        """How many deliveries were posted to it."""
        with self.lock:
            return self.hits.count(DELIVER_PATH)

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
