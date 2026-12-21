#!/usr/bin/env python3
"""What keeps callers from stopping a host, and the limits its operator sets.

    python3 sim/host_limits.py

These run the real host program on Postgres and count on nothing behaving: an idle caller, a slow
caller, a flood, a caller that never reads its answer, and an agent with more waiting to go out than
its share. Calls say who they're from the way a host's proxy does, in X-Forwarded-For, as there's no
proxy here. Each refusal has a control:

- A wrong limit stops the host by its name, beside a right one, which warns when raised, and
  deploy/limits.env lists every limit there is at the number a host really uses.
- The proxy's settings deploy/install.sh writes are well formed, send a person's browser to the
  operator's site and nothing else, and a site written wrong is refused.
- One source can't hold every call, every byte of the room for bodies, or every byte of the room for
  answers, beside another source and a call that holds nothing, and hanging up gives it all back. A
  signed-in caller is its sign-in, so two behind one network each have answer room of their own. One
  source can't flood the host with calls.
- One stuck destination leaves an agent's queue to the rest, by count and by bytes, for one recipient
  and for one host, and sends at once can't each take the last place.
- A flood of connections stops at the cap while what's queued still goes out, and idle and slow
  callers are closed.

What this can't show: a real proxy and firewall in front, which needs a server (the proxy's settings
are only validated here), and what a real server carries.
"""

import contextlib
import http.client
import json
import re
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import real_hosts
import tls_rules
from other_hosts import DELIVER_PATH, MadeUpHost
from real_hosts import Agent, Host, check, quoted, wait_until

DEPLOY = real_hosts.ROOT / "deploy"
HOST_PATH = "/.well-known/splint/host"
# Longer than a host gives a request, so what's still open then isn't being closed.
PAST_THE_DEADLINE_SECS = 55
CONNECTIONS = 48
CALLS_AT_ONCE = 24
CALLS_AT_ONCE_PER_SOURCE = 16
CALLS_PER_SOURCE_PER_SECOND = 20
# The least an operator can set, which is the largest body a host takes, a tool's call's: room for two
# in all, one a source.
LARGEST_BODY = 8 * 1024 * 1024
# A tool's call is the route that takes a body that large, and its body is read before anyone signs in.
LARGEST_BODY_PATH = "/v1/tools/whoami"
BODY_BYTES_AT_ONCE = 2 * LARGEST_BODY
BODY_BYTES_AT_ONCE_PER_SOURCE = LARGEST_BODY
# Nearly all of one source's share, a body that fits in what's left of it, and one that doesn't.
HELD_BODY = LARGEST_BODY - 4096
FITS_BESIDE_IT = 2048
TOO_MUCH_BESIDE_IT = 20_000
# The least an operator can set, which is a page of answers: room for two in all, one a source.
ANSWER_PAGE = 1024 * 1024
ANSWER_BYTES_AT_ONCE = 2 * ANSWER_PAGE
ANSWER_BYTES_AT_ONCE_PER_SOURCE = ANSWER_PAGE
# What a connection reads ahead of a call, so the longest a request's first line and headers can be.
LONGEST_HEAD = 16 * 1024
# A message's words, each a character JSON writes as six, so a few of them make most of a page of a
# request that its agent reads back.
LONG_WORDS = "\u0001" * 20_000
LONG_MESSAGES = 7
# What one agent can have waiting to go out, and the part of that one host and one recipient can hold.
QUEUED_PER_AGENT = 128
QUEUED_PER_RECIPIENT_HOST = 64
QUEUED_PER_RECIPIENT = 32
QUEUED_BYTES_PER_RECIPIENT_HOST = 4 * 1024 * 1024
QUEUED_BYTES_PER_RECIPIENT = 2 * 1024 * 1024
# More than a message takes, so one fits just under a share of the bytes.
ROOM_FOR_ONE = 8 * 1024
SENDS_AT_ONCE = 8
CADDY_IMAGE = "caddy:2.8-alpine"
# Where the proxy listens inside its container in a check here, with no name, so it needs no certificate.
PROXY_PORT = 8089
PEOPLE_SITE = "https://people.example/start"
# What a browser sends when a person opens an address, and nothing else sends.
A_BROWSER_OPENING_A_PAGE = {"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate", "Accept": "text/html,application/xhtml+xml"}
GUARDED = {
    "SPLINT_MAX_CONNECTIONS": str(CONNECTIONS),
    "SPLINT_MAX_CALLS_AT_ONCE": str(CALLS_AT_ONCE),
    "SPLINT_MAX_CALLS_AT_ONCE_PER_SOURCE": str(CALLS_AT_ONCE_PER_SOURCE),
    "SPLINT_MAX_CALLS_PER_SOURCE_PER_SECOND": str(CALLS_PER_SOURCE_PER_SECOND),
    "SPLINT_MAX_BODY_BYTES_AT_ONCE": str(BODY_BYTES_AT_ONCE),
    "SPLINT_MAX_BODY_BYTES_AT_ONCE_PER_SOURCE": str(BODY_BYTES_AT_ONCE_PER_SOURCE),
    "SPLINT_MAX_ANSWER_BYTES_AT_ONCE": str(ANSWER_BYTES_AT_ONCE),
    "SPLINT_MAX_ANSWER_BYTES_AT_ONCE_PER_SOURCE": str(ANSWER_BYTES_AT_ONCE_PER_SOURCE),
}


def port_of(host: Host) -> int:
    return int(host.listen.rsplit(":", 1)[1])


def ask(port: int, source: str | None = None, path: str = HOST_PATH, body: bytes | None = None, **headers: str) -> tuple[int, str | None]:
    """A status and any Retry-After, or 0 for a connection the host closed without an answer."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        headers |= {"X-Forwarded-For": source} if source else {}
        connection.request("POST" if body is not None else "GET", path, body=body, headers=headers)
        answer = connection.getresponse()
        answer.read()
        return answer.status, answer.getheader("Retry-After")
    except (OSError, http.client.HTTPException):
        return 0, None
    finally:
        connection.close()


def held_open(port: int, sent: bytes) -> socket.socket:
    connection = socket.create_connection(("127.0.0.1", port), timeout=10)
    connection.sendall(sent)
    return connection


def slow_body(port: int, source: str, size: int = 1000, sent: int = 0, path: str = DELIVER_PATH) -> socket.socket:
    """A call that says how long its body is, sends this much of it and then nothing."""
    return held_open(port, f"POST {path} HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: {source}\r\nContent-Type: application/json\r\nContent-Length: {size}\r\n\r\n".encode() + b"x" * sent)


def whole_body(port: int, source: str, size: int) -> tuple[int, str | None]:
    """What a whole body of this size is told. It isn't a delivery, so past the door the route refuses it."""
    return ask(port, source, DELIVER_PATH, b"x" * size, **{"Content-Type": "application/json"})


def was_closed(connection: socket.socket, within: float) -> bool:
    readable, _, _ = select.select([connection], [], [], within)
    if not readable:
        return False
    try:
        return connection.recv(4096) == b""
    except OSError:
        return True


def closed_with_or_without_an_answer(connection: socket.socket, within: float) -> bool:
    """A host may say something first: what counts is that it ends."""
    deadline = time.monotonic() + within
    while time.monotonic() < deadline:
        readable, _, _ = select.select([connection], [], [], deadline - time.monotonic())
        if not readable:
            return False
        try:
            if connection.recv(4096) == b"":
                return True
        except OSError:
            return True
    return False


class World:
    def __init__(self, run: real_hosts.Run, host: Host, other: MadeUpHost) -> None:
        self.run, self.host, self.other = run, host, other
        self.port = port_of(host)
        self.dan = host.account("dan@example.com", "dan", "desk")
        self.ana = host.account("ana@example.com", "ana", "desk")
        self.ben, self.cat = other.agent("ben"), other.agent("cat")
        self.elsewhere = MadeUpHost(run, "elsewhere")
        self.eve = self.elsewhere.agent("eve")


def idle_and_slow_callers_get_closed(world: World) -> None:
    """Issue 93: these were all still open after 130 seconds."""
    print("\nidle and slow callers", flush=True)
    port = world.port
    callers = {
        "a connection that never sends anything": held_open(port, b""),
        "half a header": held_open(port, b"GET / HTTP/1.1\r\nHost: x\r\nX-Slow: "),
        "half a body": held_open(port, b"POST /v0/deliver HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{"),
    }
    time.sleep(1)
    for name, caller in callers.items():
        check(f"control: {name} isn't closed at once", not was_closed(caller, 0))
    started = time.monotonic()
    for name, caller in callers.items():
        check(f"{name} is closed", closed_with_or_without_an_answer(caller, PAST_THE_DEADLINE_SECS - (time.monotonic() - started)))
        caller.close()
    # Sending a little every so often doesn't buy any more time.
    dripping = held_open(port, b"GET / HTTP/1.1\r\nHost: x\r\nX-Slow: ")
    started = time.monotonic()
    alive = True
    while alive and time.monotonic() - started < PAST_THE_DEADLINE_SECS:
        try:
            dripping.sendall(b"a")
            alive = not was_closed(dripping, 1)
        except OSError:
            alive = False
    check("nor is a caller sending a byte a second kept", not alive, time.monotonic() - started)
    dripping.close()


def a_flood_of_connections_stops_at_the_cap_and_delivery_goes_on(world: World) -> None:
    """Issue 93: past its file limit a host answered nobody, in or out."""
    print("\na flood of connections", flush=True)
    host, port, other = world.host, world.port, world.other
    other.respond = lambda method, path, _sent: (503, {}, b"{}") if method == "POST" and path == DELIVER_PATH else None
    queued = [f"Queued before the flood, number {number}." for number in range(3)]
    sent = [world.dan.tool("send", {"to": world.ben.address, "text": words})[0] for words in queued]
    of = lambda words, column: host.sql(f"SELECT {column} FROM outbound WHERE message_id IN (SELECT c.copy_id FROM copies AS c JOIN messages AS m ON m.seq = c.message WHERE m.from_me AND m.text = {quoted(words)})")  # noqa: E731
    stored = lambda words: of(words, "status")  # noqa: E731
    check("control: the peer isn't taking them", sent == [200] * 3 and wait_until(lambda: all(int(of(words, "attempts") or 0) >= 1 for words in queued)),
          [stored(words) for words in queued])
    flood = []
    for _ in range(CONNECTIONS * 4):
        try:
            flood.append(socket.create_connection(("127.0.0.1", port), timeout=10))
        except OSError:
            break
    time.sleep(1)
    kept = [connection for connection in flood if not was_closed(connection, 0)]
    check(f"at most {CONNECTIONS} are held", len(kept) <= CONNECTIONS, len(kept))
    check("control: and it's a real flood", len(flood) - len(kept) >= CONNECTIONS * 2, (len(flood), len(kept)))
    other.respond = None
    # Read from the database, as the host's own door is what's full.
    host.sql("UPDATE outbound SET next_attempt_at = now() WHERE status = 'pending'")
    check("what's queued still goes, all through the flood", wait_until(lambda: all(stored(words) == "delivered" for words in queued), 60),
          [stored(words) for words in queued])
    for connection in flood:
        connection.close()
    check("once it stops, the host answers", wait_until(lambda: ask(port)[0] == 200, 3))
    log = host.logged()
    check("and it never ran out of files", b"Too many open files" not in log and b"couldn't accept" not in log)


def one_source_cant_hold_every_call(world: World) -> None:
    """Issue 157: past the ceiling calls waited until everyone timed out, and nothing said to come back."""
    print("\none source holding calls", flush=True)
    port = world.port
    check("control: a call is answered", ask(port, "203.0.113.7")[0] == 200)
    # A call the host closed at the door or has answered holds nothing, so another is made in its place
    # until all of them wait.
    held: list[socket.socket] = []
    turned_away, answer, deadline = 0, (0, None), time.monotonic() + 30
    while answer != (429, "1") and time.monotonic() < deadline:
        waiting = [connection for connection in held if not select.select([connection], [], [], 0)[0]]
        for connection in held:
            if connection not in waiting:
                connection.close()
        turned_away += len(held) - len(waiting)
        held = waiting + [slow_body(port, "203.0.113.7") for _ in range(CALLS_AT_ONCE_PER_SOURCE - len(waiting))]
        time.sleep(0.25)
        answer = ask(port, "203.0.113.7")
    check(f"a source holding {CALLS_AT_ONCE_PER_SOURCE} calls is told to wait", answer == (429, "1"), (answer, f"{turned_away} held calls were turned away or answered"))
    check("whatever it adds in front of what the proxy wrote", ask(port, "198.51.100.200, 203.0.113.7")[0] == 429)
    check("someone else isn't held up by that", ask(port, "203.0.113.8")[0] == 200)
    held += [slow_body(port, "203.0.113.8") for _ in range(CALLS_AT_ONCE - CALLS_AT_ONCE_PER_SOURCE + 1)]
    time.sleep(0.5)
    check(f"{len(held)} calls waiting for a body are past the {CALLS_AT_ONCE} at once", len(held) > CALLS_AT_ONCE)
    check("and take nothing from anyone else", ask(port, "203.0.113.10")[0] == 200)
    check("nor from a call with no proxy's word", ask(port)[0] == 200)
    # A delivery and a tool's call have longer to send their bodies, as they can be large, so this one is
    # to a route with the usual time.
    answered = slow_body(port, "203.0.113.20", path=HOST_PATH)
    said = b""
    answered.settimeout(15)
    try:
        said = answered.recv(4096)
    except OSError:
        pass
    check("a body that stops coming is told so, in time", said.startswith(b"HTTP/1.1 408"), said[:40])
    answered.close()
    for connection in held:
        connection.close()
    check("hanging up gives a source its place back", wait_until(lambda: ask(port, "203.0.113.7")[0] == 200, 5))
    check("and the total", wait_until(lambda: ask(port, "203.0.113.10")[0] == 200, 5))


def callers_holding_bodies_stop_at_the_room_and_it_comes_back(world: World) -> None:
    """A review before release: bodies were held up to a fixed 256 MiB, 16 MiB of it from any one source,
    and a connection kept 400 KB more that nothing counted, on a server with 2 GB for everything."""
    print("\ncallers holding bodies", flush=True)
    port = world.port
    one, another, anyone = "203.0.113.30", "203.0.113.31", "203.0.113.32"
    taken, _ = whole_body(port, anyone, TOO_MUCH_BESIDE_IT)
    check("control: with nothing held a body gets as far as the route, which refuses what isn't a delivery", taken in (400, 422), taken)

    def told(source: str, size: int, tries: int = 10) -> tuple[int, str | None]:
        """Few enough tries that a source stays far under its calls a second, which are refused the same way."""
        answer = (0, None)
        for _ in range(tries):
            answer = whole_body(port, source, size)
            if answer[0] not in (taken, 0):
                break
            time.sleep(0.2)
        return answer

    def hold(source: str) -> socket.socket:
        """All but the last byte, so the host has it and the call never finishes."""
        holding = slow_body(port, source, HELD_BODY, HELD_BODY - 1, LARGEST_BODY_PATH)
        time.sleep(1)
        return holding

    held = [hold(one)]
    answer = told(one, TOO_MUCH_BESIDE_IT)
    check("a source holding nearly its share of bodies is told to wait for the rest", answer == (429, "1"), answer)
    check("control: it's bytes it's over, as a call of its own with none is answered", ask(port, one)[0] == 200)
    check("and what's left of its share is still its own", whole_body(port, one, FITS_BESIDE_IT)[0] == taken)
    check("someone else isn't held up by that", whole_body(port, anyone, TOO_MUCH_BESIDE_IT)[0] == taken)
    held.append(hold(another))
    answer = told(anyone, TOO_MUCH_BESIDE_IT)
    check("with the room for bodies nearly full, anyone is told to come back", answer == (503, "1"), answer)
    check("a body that fits in what's left is taken", whole_body(port, anyone, FITS_BESIDE_IT)[0] == taken)
    check("and so is a call with no body", ask(port, anyone)[0] == 200)
    held.pop(0).close()
    check("hanging up gives the room back", wait_until(lambda: whole_body(port, anyone, TOO_MUCH_BESIDE_IT)[0] == taken, 5))
    check("and that source its share", wait_until(lambda: whole_body(port, one, TOO_MUCH_BESIDE_IT)[0] == taken, 5))
    held.pop().close()
    padded = ask(port, anyone, **{"X-Padding": "a" * (LONGEST_HEAD + 1024)})[0]
    check("a request whose headers are longer than a connection reads ahead is refused", padded == 431, padded)
    check("control: and one with headers half as long is answered", ask(port, anyone, **{"X-Padding": "a" * (LONGEST_HEAD // 2)})[0] == 200)


def read_as(agent: Agent, tool: str, arguments: dict, source: str) -> tuple[int, str | None]:
    """A tool's answer, read to the end, from a source: the status and any Retry-After."""
    connection = http.client.HTTPConnection("127.0.0.1", port_of(agent.host), timeout=30)
    try:
        connection.request("POST", f"/v1/tools/{tool}", body=json.dumps(arguments).encode(),
                           headers={"Authorization": f"Bearer {agent.key}", "Content-Type": "application/json", "X-Forwarded-For": source})
        answer = connection.getresponse()
        answer.read()
        return answer.status, answer.getheader("Retry-After")
    finally:
        connection.close()


def unread_answer(agent: Agent, thread: str, source: str) -> socket.socket:
    """The agent reading its long request from a caller that reads the first line of the answer and no
    more. Its socket takes in as little as one can, so part of the answer is still with the host, which
    is all it takes for the host to go on holding the answer's room."""
    connection = socket.socket()
    connection.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    try:
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 536)
    except OSError:
        pass
    connection.settimeout(10)
    connection.connect(("127.0.0.1", port_of(agent.host)))
    body = json.dumps({"thread": thread}).encode()
    connection.sendall(f"POST /v1/tools/read HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: {source}\r\nAuthorization: Bearer {agent.key}\r\n"
                       f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
    started = connection.recv(12)
    if started != b"HTTP/1.1 200":
        raise RuntimeError(f"a call that should have been answered got {started!r}")
    return connection


def read_to_the_end(connection: socket.socket) -> None:
    """Reads the rest of an answer whose first line was read."""
    connection.settimeout(30)
    content = b""
    while b"\r\n\r\n" not in content:
        content += connection.recv(65536)
    head, _, body = content.partition(b"\r\n\r\n")
    length = int(re.search(rb"content-length: (\d+)", head, re.IGNORECASE).group(1))
    while len(body) < length:
        more = connection.recv(65536)
        if not more:
            raise RuntimeError("the host hung up before the end of an answer")
        body += more


def another_sign_in(agent: Agent) -> Agent:
    """The same agent signed in with a key of its own, as a second app would be."""
    done = agent.host.one_shot("account", "key", agent.address)
    key = real_hosts.said(done, "Key")
    agent.host.run.secrets.add(key)
    check("control: the operator makes the agent another key", done.returncode == 0 and real_hosts.is_key(key), done.stderr[-300:])
    return Agent(agent.host, agent.address, key)


def answers_held_stop_at_the_room_and_it_comes_back(world: World) -> None:
    """A review before release: a host held each answer until its caller had read it, with no limit.
    A signed-in caller is its sign-in, so here three of Ana's, all behind one network, are three
    callers, as the people using one hosted app are."""
    print("\nanswers nobody reads", flush=True)
    ana, dan = world.ana, world.dan
    network = "203.0.113.50"
    one, another, anyone = ana, another_sign_in(ana), another_sign_in(ana)
    status, answer = ana.tool("send", {"to": dan.address, "text": LONG_WORDS})
    thread = answer.get("thread", "")
    check("control: Ana writes to Dan, on her own host, at length", status == 200 and wait_until(lambda: real_hosts.word(ana, thread)[0] == "delivered"), (status, answer))
    replies = [ana.tool("send", {"reply_to": answer.get("message"), "to": dan.address, "text": LONG_WORDS})[0] for _ in range(LONG_MESSAGES - 1)]
    check("control: and adds to it at length", replies == [200] * (LONG_MESSAGES - 1), replies)
    long = {"thread": thread}
    check("control: with nothing held, a sign-in reads the long thread", read_as(one, "read", long, network)[0] == 200)

    first = unread_answer(one, thread, network)
    answer = read_as(one, "read", long, network)
    check("a sign-in whose unread answer holds its share is told to wait for another", answer == (429, "1"), answer)
    check("control: it's answers it's over, as a short one is answered", read_as(one, "whoami", {}, network)[0] == 200)
    check("another sign-in behind the same network isn't held up by that", read_as(anyone, "read", long, network)[0] == 200)
    second = unread_answer(another, thread, network)
    answer = read_as(anyone, "read", long, network)
    check("with the room nearly full of unread answers, anyone is told to come back", answer == (503, "1"), answer)
    check("a short answer is still given, as one that small takes no room", read_as(anyone, "whoami", {}, network)[0] == 200)
    read_to_the_end(first)
    check("an answer its caller has read gives its room back", wait_until(lambda: read_as(anyone, "read", long, network)[0] == 200, 5))
    check("and its sign-in its share", wait_until(lambda: read_as(one, "read", long, network)[0] == 200, 5))
    answer = read_as(another, "read", long, network)
    check("control: the other sign-in still holds its own", answer == (429, "1"), answer)
    second.close()
    check("hanging up on an unread answer gives the room back too", wait_until(lambda: read_as(another, "read", long, network)[0] == 200, 5))
    first.close()


def one_source_cant_flood_with_calls(world: World) -> None:
    """Issue 157: anyone could make a host verify signatures as fast as they could connect."""
    print("\none source flooding with calls", flush=True)
    port = world.port
    answers = [ask(port, "203.0.113.11", DELIVER_PATH, b"{}", **{"Content-Type": "application/json"})[0] for _ in range(CALLS_PER_SOURCE_PER_SECOND * 4)]
    check("a source past its rate is told to wait", 429 in answers, answers)
    check("control: it got something first", any(status in (400, 422) for status in answers), answers)
    check("someone else isn't held up by that", ask(port, "203.0.113.12")[0] == 200)
    check("and after a moment it can call again", wait_until(lambda: ask(port, "203.0.113.11")[0] == 200, 3))


def one_stuck_destination_leaves_the_queue_to_the_rest(world: World) -> None:
    """Issue 533: one dead peer or one full inbox could take all an agent had waiting, and it could send to nobody."""
    print("\none stuck destination", flush=True)
    host, dan = world.host, world.dan
    dan_id = dan.id()

    def waiting(rows: int, recipient: str, recipient_host: str, size: int = 1) -> None:
        # Ones the worker won't touch: held for a host off the list, or due only tomorrow.
        status, due = ("peer_removed", "now()") if recipient_host == "removed-peer.example" else ("pending", "now() + interval '1 day'")
        host.sql(f"DELETE FROM outbound WHERE sender = '{dan_id}'")
        host.sql(f"""
            INSERT INTO outbound (message_id, sender, envelope, sender_identity, recipient_host, recipient, expires_at, status, next_attempt_at)
            SELECT 'stuck-' || number, '{dan_id}', repeat('x', {size}), 'x', '{recipient_host}', {recipient}, 4000000000, '{status}', {due}
            FROM generate_series(1, {rows}) AS number""")

    def send(to: str) -> tuple[int, dict]:
        return dan.tool("send", {"to": to, "text": f"While one place is stuck, {time.monotonic_ns()}."})

    anyone = "'someone-' || number"
    waiting(QUEUED_PER_AGENT, anyone, "removed-peer.example")
    full = send(world.ben.address)
    check(f"control: {QUEUED_PER_AGENT} waiting for anyone fill an agent's queue", full[0] == 429, full)

    # Each send counts the queue again as it's stored, one at a time, so sends at once can't each take the last place.
    waiting(QUEUED_PER_AGENT - 1, anyone, "removed-peer.example")
    answers = [answer[0] for answer in at_once([lambda: send(world.ana.address) for _ in range(SENDS_AT_ONCE)])]
    check(f"{SENDS_AT_ONCE} sends at once for the last place: one gets it", sorted(answers) == [200] + [429] * (SENDS_AT_ONCE - 1), sorted(answers))
    queued = host.sql(f"SELECT count(*) FROM outbound WHERE sender = '{dan_id}' AND status IN ('pending', 'peer_removed')")
    check("and the queue took no more than its limit", int(queued) == QUEUED_PER_AGENT, queued)

    def share_holds(what: str, to: str, other: str, recipient: str, recipient_host: str, under: tuple[int, int], at: tuple[int, int]) -> None:
        rows, size = under
        waiting(rows, recipient, recipient_host, size)
        control = send(to)
        check(f"control: just under {what}, one more goes", control[0] == 200, control)
        rows, size = at
        waiting(rows, recipient, recipient_host, size)
        refused = send(to)
        check(f"{what} stops more there, with the same refusal as a full queue", refused == full, (refused, full))
        check("but another still gets them", send(other)[0] == 200)

    ben, cat, eve = world.ben, world.cat, world.eve
    share_holds(f"{QUEUED_PER_RECIPIENT} waiting for one recipient", ben.address, cat.address, f"'{ben.id}'", "removed-peer.example",
                (QUEUED_PER_RECIPIENT - 1, 1), (QUEUED_PER_RECIPIENT, 1))
    share_holds(f"{QUEUED_PER_RECIPIENT_HOST} waiting for one host", cat.address, eve.address, anyone, world.other.domain,
                (QUEUED_PER_RECIPIENT_HOST - 1, 1), (QUEUED_PER_RECIPIENT_HOST, 1))
    share_holds("one recipient's share of the bytes", ben.address, cat.address, f"'{ben.id}'", "removed-peer.example",
                (1, QUEUED_BYTES_PER_RECIPIENT - ROOM_FOR_ONE), (1, QUEUED_BYTES_PER_RECIPIENT))
    share_holds("one host's share of the bytes", cat.address, eve.address, anyone, world.other.domain,
                (1, QUEUED_BYTES_PER_RECIPIENT_HOST - ROOM_FOR_ONE), (1, QUEUED_BYTES_PER_RECIPIENT_HOST))
    host.sql(f"DELETE FROM outbound WHERE sender = '{dan_id}' AND message_id LIKE 'stuck-%'")


def at_once(calls: list) -> list:
    answers: list = [None] * len(calls)
    start = threading.Barrier(len(calls))

    def run(index: int) -> None:
        start.wait()
        answers[index] = calls[index]()

    threads = [threading.Thread(target=run, args=(index,)) for index in range(len(calls))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return answers


def a_mistaken_setting_stops_the_host() -> None:
    print("\nlimits a host won't start with", flush=True)
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)

        def outcome(**changes: str) -> tuple[int | None, str]:
            return tls_rules.run_until_it_stops(tls_rules.host_settings(work, **changes))

        for setting, words in (
            ({"SPLINT_MAX_AGENT": "9000"}, "isn't a limit"),
            ({"SPLINT_MAX_AGENTS": "many"}, "whole number"),
            ({"SPLINT_MAX_CONNECTIONS": "0"}, "at least 1"),
            ({"SPLINT_MAX_BODY_BYTES_AT_ONCE": "64"}, "largest body"),
            ({"SPLINT_MAX_BODY_BYTES_AT_ONCE_PER_SOURCE": str(LARGEST_BODY - 1)}, "largest body"),
            ({"SPLINT_MAX_ANSWER_BYTES_AT_ONCE": "4096"}, "page of answers"),
            ({"SPLINT_MAX_ANSWER_BYTES_AT_ONCE_PER_SOURCE": str(ANSWER_PAGE - 1)}, "page of answers"),
        ):
            code, output = outcome(**setting)
            check(f"a host refuses {setting}", code not in (0, None) and words in output, (code, output[-300:]))
        code, output = outcome(SPLINT_MAX_AGENTS="9000")
        check("control: a right one gets past that", code is None, output[-300:])
        check("and a raised one warns in the log", "WARN" in output and "SPLINT_MAX_AGENTS" in output, output[-300:])
        listed = re.findall(r"^#(SPLINT_MAX_\w+)=(\d+)$", (DEPLOY / "limits.env").read_text(), re.MULTILINE)
        # The limits a host has: every name its code reads, less those it passes over as removed, and less
        # its unit tests' misspellings.
        code = (real_hosts.PACKAGES / "host/src/limits.rs").read_text().split("#[cfg(test)]")[0]
        removed = set(re.findall(r'"(SPLINT_MAX_\w+)"', code.split("pub const REMOVED")[1].split("];")[0]))
        in_code = set(re.findall(r'"(SPLINT_MAX_\w+)"', code)) - removed
        check("what an operator is shown lists every limit there is, and none it no longer has", {name for name, _ in listed} == in_code,
              {name for name, _ in listed} ^ in_code)
        code, output = outcome(**dict(listed), SPLINT_RESERVED_NAMES=str(DEPLOY / "reserved-names"))
        check("and each at the number a host really uses", code is None and "WARN" not in output, output[-300:])


def proxy_settings(domain: str, people_site: str = "") -> subprocess.CompletedProcess:
    """What deploy/install.sh writes for the proxy, made by the script it makes them with."""
    return subprocess.run(["bash", str(DEPLOY / "caddyfile.sh"), domain, people_site], capture_output=True, text=True)


@contextlib.contextmanager
def a_proxy_with(settings: str) -> Iterator[int]:
    """The proxy alone, with those settings, on a port of this machine. Nothing runs behind it, so
    whatever it passes on comes back as a 502, which is how to tell that from what it answers itself."""
    with tempfile.TemporaryDirectory() as directory:
        config = Path(directory) / "Caddyfile"
        config.write_text(settings)
        config.chmod(0o644)
        Path(directory).chmod(0o755)
        port = real_hosts.free_port()
        started = subprocess.run(
            ["docker", "run", "--rm", "-d", "-p", f"127.0.0.1:{port}:{PROXY_PORT}", "-v", f"{directory}:/config:ro", CADDY_IMAGE,
             "caddy", "run", "--adapter", "caddyfile", "--config", "/config/Caddyfile"],
            capture_output=True, text=True,
        )
        try:
            check("the proxy starts with them", started.returncode == 0 and wait_until(lambda: asked_of_the_proxy(port, "/")[0] != 0), started.stderr[-500:])
            yield port
        finally:
            subprocess.run(["docker", "rm", "-f", started.stdout.strip()], capture_output=True)


def asked_of_the_proxy(port: int, path: str, **headers: str) -> tuple[int, str | None]:
    """A status and where it sends the caller, or 0 while nothing answers."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request("GET", path, headers=headers)
        answer = connection.getresponse()
        answer.read()
        return answer.status, answer.getheader("Location")
    except (OSError, http.client.HTTPException):
        return 0, None
    finally:
        connection.close()


def a_person_in_a_browser_goes_to_the_operators_site() -> None:
    """Bugs caught: a rule that also sends agents away, so they never read the host's own note; and a
    site an operator typed that adds settings of its own to the proxy."""
    with a_proxy_with(proxy_settings(f":{PROXY_PORT}", PEOPLE_SITE).stdout) as port:
        check("a browser opening the host is sent to the site", asked_of_the_proxy(port, "/", **A_BROWSER_OPENING_A_PAGE) == (302, PEOPLE_SITE),
              asked_of_the_proxy(port, "/", **A_BROWSER_OPENING_A_PAGE))
        for who, headers in (
            ("an agent asking for the host's note", {"Accept": "text/markdown, text/html, */*", "User-Agent": "an-agent/1.0"}),
            ("a crawler that says it's a browser but isn't opening a page", {"Accept": "text/html", "User-Agent": "Mozilla/5.0 (compatible; a-crawler/1.0)"}),
            ("a page's own script fetching it", {"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors"}),
        ):
            check(f"{who} goes through to the host", asked_of_the_proxy(port, "/", **headers) == (502, None), asked_of_the_proxy(port, "/", **headers))
        elsewhere = asked_of_the_proxy(port, "/.well-known/splint/host", **A_BROWSER_OPENING_A_PAGE)
        check("and so does a browser opening anything but the front", elsewhere == (502, None), elsewhere)
    with a_proxy_with(proxy_settings(f":{PROXY_PORT}").stdout) as port:
        unsent = asked_of_the_proxy(port, "/", **A_BROWSER_OPENING_A_PAGE)
        check("control: with no site named, a browser goes through too", unsent == (502, None), unsent)
    for mistaken in ("http://people.example", "people.example", "https://people.example { respond gotcha }", "https://people.example\nrespond gotcha"):
        refused = proxy_settings("host.example", mistaken)
        check(f"a site written as {mistaken!r} is refused", refused.returncode != 0 and "SPLINT_PEOPLE_SITE" in refused.stderr and not refused.stdout, refused.stderr[-200:])


def the_server_setup_is_at_least_well_formed() -> None:
    """Not run for real here, which needs a server."""
    print("\nthe proxy's settings", flush=True)
    for script in ("install.sh", "caddyfile.sh"):
        syntax = subprocess.run(["bash", "-n", str(DEPLOY / script)], capture_output=True, text=True)
        check(f"{script} parses", syntax.returncode == 0, syntax.stderr)
    for which, settings in (("its settings", proxy_settings("host.example")), ("them with a site for people", proxy_settings("host.example", PEOPLE_SITE))):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "Caddyfile"
            config.write_text(settings.stdout)
            config.chmod(0o644)
            Path(directory).chmod(0o755)
            validated = subprocess.run(
                ["docker", "run", "--rm", "-v", f"{directory}:/config:ro", CADDY_IMAGE, "caddy", "validate", "--adapter", "caddyfile", "--config", "/config/Caddyfile"],
                capture_output=True, text=True,
            )
            check(f"the proxy takes {which}", settings.returncode == 0 and validated.returncode == 0, (settings.stderr + validated.stderr)[-500:])
    a_person_in_a_browser_goes_to_the_operators_site()


def main() -> int:
    with real_hosts.Run() as run:
        a_mistaken_setting_stops_the_host()
        the_server_setup_is_at_least_well_formed()
        host = run.host("host_a", **GUARDED)
        if not check("the host starts, with its limits low", host.started(), host.logged()[-600:]):
            return run.exit_code()
        other = MadeUpHost(run, "other")
        world = World(run, host, other)
        try:
            for scenario in (
                one_source_cant_hold_every_call,
                callers_holding_bodies_stop_at_the_room_and_it_comes_back,
                one_source_cant_flood_with_calls,
                one_stuck_destination_leaves_the_queue_to_the_rest,
                answers_held_stop_at_the_room_and_it_comes_back,
                a_flood_of_connections_stops_at_the_cap_and_delivery_goes_on,
                idle_and_slow_callers_get_closed,
            ):
                scenario(world)
        finally:
            other.stop()
            world.elsewhere.stop()
    return run.exit_code()


if __name__ == "__main__":
    sys.exit(main())
