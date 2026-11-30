#!/usr/bin/env python3
"""A client hanging up can't leave the database in a transaction, so a 200 from a host stays true.

The bug this names: sqlx sends `BEGIN` and only counts the transaction as open once Postgres answers.
A client that hung up in between had its handler dropped there, so the connection went back to the
pool inside a transaction nobody owned. Unrelated writes then ran inside it and were answered 200, and
all of them rolled back when that connection closed, at a restart or when the pool retired it.

Nothing here leaves that to chance. A small gate on the socket between the real host and real Postgres
holds each `BEGIN` back for as long as a scenario says, and adds nothing else, which the first scenario
shows. So every connection the host has is waiting for `BEGIN` at the moment its clients go away. The
calls are an agent's messages to another agent on the same host, over POST /v1/tools, each of which
opens a transaction to store the message it answers 200 for.

A flood of callers who hang up while every connection waits leaves no more BEGINs after it than
`database::begin` has places, one for each connection, beside the same callers held up and staying,
who bring more than that. A send reads before it opens its transaction, so most of the flood hangs up
waiting for a connection to read with. What the bound shows is the callers that got as far as `begin`
before the connections filled, each of which waits for a place, and costs nothing once it's gone.

    python3 sim/hanging_up.py

Not shown: a real proxy in front, or a client hanging up at any other moment of a request, where sqlx's
own rollback already holds. No keys are hardware-held, and no agent has network limits.
"""

import json
import socket
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import real_hosts
from real_hosts import Agent, Host, check

# What a host's pool holds, and what's left once one listens for notices from other connections, so a
# hold with that many waiting has every connection there is to do anything else.
HOST_CONNECTIONS = 10
FREE_CONNECTIONS = HOST_CONNECTIONS - 1
# More callers than connections, so the pool is sure to be full.
CALLERS = 24
# Long enough for a host to see a reset connection and drop what was handling it.
NOTICED_SECS = 1.0
NOTES = 40
FLOOD = 400
FLOOD_AT_ONCE = 32
# A caller waiting at `database::begin` has a BEGIN sent for it only once it holds one of begin's places,
# one for each connection, and whoever hangs up while waiting for one leaves nothing. So past the BEGINs
# held at the gate, one more can follow a flood, with a couple of the host's own workers' beside it.
LEFT_BEHIND_AT_MOST = HOST_CONNECTIONS - FREE_CONNECTIONS + 2
LEAK_WARNING = "there is already a transaction in progress"
RESET_ON_CLOSE = struct.pack("ii", 1, 0)


def read_exactly(connection: socket.socket, count: int) -> bytes:
    read = b""
    while len(read) < count:
        more = connection.recv(count - len(read))
        if not more:
            raise ConnectionError
        read += more
    return read


class DatabaseGate:
    """Passes every byte between a host and Postgres in order, and while told to, keeps `BEGIN` back."""

    def __init__(self, postgres_port: str) -> None:
        self.postgres_port = int(postgres_port)
        self.changed = threading.Condition()
        self.holding = False
        self.begins = 0
        self.held = 0
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self) -> None:
        while True:
            host_side, _ = self.listener.accept()
            database = socket.create_connection(("127.0.0.1", self.postgres_port))
            for connection in (host_side, database):
                connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(target=self.host_to_database, args=(host_side, database), daemon=True).start()
            threading.Thread(target=self.database_to_host, args=(host_side, database), daemon=True).start()

    def host_to_database(self, host_side: socket.socket, database: socket.socket) -> None:
        try:
            length = read_exactly(host_side, 4)
            database.sendall(length + read_exactly(host_side, struct.unpack("!I", length)[0] - 4))
            while True:
                head = read_exactly(host_side, 5)
                body = read_exactly(host_side, struct.unpack("!I", head[1:])[0] - 4)
                if head[:1] == b"Q" and body.startswith(b"BEGIN"):
                    self.wait_at_the_gate()
                database.sendall(head + body)
        except OSError:
            database.close()
            host_side.close()

    def database_to_host(self, host_side: socket.socket, database: socket.socket) -> None:
        try:
            while more := database.recv(65536):
                host_side.sendall(more)
        except OSError:
            pass
        host_side.close()
        database.close()

    def wait_at_the_gate(self) -> None:
        with self.changed:
            self.begins += 1
            if self.holding:
                self.held += 1
                self.changed.notify_all()
            while self.holding:
                self.changed.wait()

    def hold(self) -> None:
        with self.changed:
            self.holding, self.held = True, 0

    def release(self) -> None:
        with self.changed:
            self.holding = False
            self.changed.notify_all()

    def has_held(self, count: int) -> bool:
        with self.changed:
            return self.changed.wait_for(lambda: self.held >= count, real_hosts.WAIT_SECONDS)


def postgres_log(run: real_hosts.Run) -> str:
    said = subprocess.run(["docker", "logs", run.postgres.name], capture_output=True, text=True, check=True)
    return said.stdout + said.stderr


class World:
    def __init__(self, run: real_hosts.Run, gate: DatabaseGate, host: Host, agents: list[Agent]) -> None:
        self.run, self.gate, self.host = run, gate, host
        # Every agent writes to every other in turn, so no sender's share of its queue for one recipient fills
        # while the host delivers to itself.
        self.pairs = [(sender, recipient) for sender in agents for recipient in agents if sender is not recipient]
        self.calls = 0

    def pair(self) -> tuple[Agent, Agent]:
        self.calls += 1
        return self.pairs[self.calls % len(self.pairs)]


def leave_a_note(world: World) -> tuple[int, str]:
    """A message from one agent to another on the same host, and the thread the host answered for it."""
    sender, recipient = world.pair()
    status, answer = sender.tool("send", {"to": recipient.address, "text": f"A note that has to outlast a restart, number {world.calls}."})
    return status, answer.get("thread", "")


def notes_answered_200(world: World, count: int) -> list[str]:
    left = [leave_a_note(world) for _ in range(count)]
    check(f"control: the host answers 200 for all {count} notes", all(status == 200 for status, _ in left), [status for status, _ in left])
    return [thread for status, thread in left if status == 200]


def lost_at_a_restart(world: World, answered: list[str]) -> list[str]:
    """Kills the host as a crash or an upgrade does, and says which notes it answered 200 for are gone."""
    world.host.stop()
    check("control: the host comes back", world.host.started())
    # A sender's thread, by the short ID its send answered with: one it wrote a message on.
    kept = set(world.host.sql("SELECT t.short FROM threads AS t WHERE EXISTS "
                              "(SELECT 1 FROM messages AS m WHERE m.agent = t.agent AND m.thread = t.id AND m.from_me)").split())
    return [thread for thread in answered if thread not in kept]


def a_call_that_opens_a_transaction(world: World) -> bytes:
    """A real call, a send, whose one write is in a transaction it opens once it has read what it needs."""
    sender, recipient = world.pair()
    body = json.dumps({"to": recipient.address, "text": "A message whose caller may not wait for it."}).encode()
    head = (f"POST /v1/tools/send HTTP/1.1\r\nHost: {world.host.domain}\r\nAuthorization: Bearer {sender.key}\r\n"
            f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n")
    return head.encode() + body


def nothing_waits_to_be_delivered(world: World) -> bool:
    """Whether every message the host has answered has reached the agent it's for, so no delivery of its
    own to itself opens a transaction while the gate holds."""
    return real_hosts.wait_until(lambda: world.host.sql("SELECT count(*) FROM outbound WHERE status = 'pending'") == "0")


def calling(world: World, call: bytes) -> socket.socket:
    host, port = world.host.listen.rsplit(":", 1)
    client = socket.create_connection((host, int(port)), timeout=real_hosts.WAIT_SECONDS)
    client.sendall(call)
    return client


def read_to_the_end(client: socket.socket) -> bytes:
    """What a client that stays reads, up to the end of the answer's head."""
    answer = b""
    while b"\r\n\r\n" not in answer:
        more = client.recv(65536)
        if not more:
            break
        answer += more
    client.close()
    return answer


def hang_up(client: socket.socket) -> None:
    """Resets the connection, as a client that's gone does, with no goodbye for the host to read first."""
    client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, RESET_ON_CLOSE)
    client.close()


def open_transactions_nobody_owns(world: World) -> str:
    """Transactions open longer than any of the host's own. One left open goes on being used by whatever
    the pool hands its connection to, so it's seldom idle, but it stays as old as its `BEGIN`."""
    return world.host.sql(f"SELECT count(*) FROM pg_stat_activity WHERE datname = '{world.host.name}' AND pid <> pg_backend_pid() "
                          "AND now() - xact_start > interval '1 second'")


def the_gate_changes_nothing_while_it_holds_nothing(world: World) -> None:
    """Bug caught: a gate that breaks the host by itself, which would make what follows mean nothing."""
    print("\nthe gate, holding nothing", flush=True)
    answered = notes_answered_200(world, 5)
    check("with nothing held back, every note survives a restart", lost_at_a_restart(world, answered) == [])
    check("and Postgres has no warning of a transaction left open", LEAK_WARNING not in postgres_log(world.run))
    check("control: and the host's calls to Postgres went through the gate", world.gate.begins > 0, world.gate.begins)


def a_client_hanging_up_cant_leave_a_transaction_open(world: World) -> None:
    """Bug caught: the connection going back to the pool inside a transaction, and writes after it
    answered 200 and then rolled back."""
    print("\na client hanging up while its BEGIN is held", flush=True)
    gate = world.gate
    check("control: nothing waits to be delivered as they call", nothing_waits_to_be_delivered(world))
    gate.hold()
    clients = [calling(world, a_call_that_opens_a_transaction(world)) for _ in range(CALLERS)]
    full = gate.has_held(FREE_CONNECTIONS)
    check("control: every connection the host has is waiting for BEGIN", full, gate.held)
    for client in clients:
        hang_up(client)
    time.sleep(NOTICED_SECS)
    gate.release()

    time.sleep(2 * NOTICED_SECS)
    check("no transaction is left open once they've gone", open_transactions_nobody_owns(world) == "0", open_transactions_nobody_owns(world))
    answered = notes_answered_200(world, NOTES)
    # Ordinary calls that open transactions of their own, as any host's next minutes bring, on whatever
    # connections the pool hands out.
    finished = [read_to_the_end(calling(world, a_call_that_opens_a_transaction(world))) for _ in range(CALLERS)]
    check("control: those calls are answered", all(answer.startswith(b"HTTP/1.1 200") for answer in finished), {answer[:12] for answer in finished})
    warnings = postgres_log(world.run).count(LEAK_WARNING)
    check("Postgres never saw a BEGIN inside a transaction left open", warnings == 0, f"{warnings} times")
    lost = lost_at_a_restart(world, answered)
    check("every note the host answered 200 for survives a restart", lost == [], f"{len(lost)} of {len(answered)} lost")


def held_callers_who_stay(world: World) -> int:
    """How many BEGINs reach Postgres once the gate lets go, when every caller it held up stays to be
    answered: each of their sends, whatever it waited for, and what its delivery opens after."""
    gate = world.gate
    check("control: nothing waits to be delivered as they call", nothing_waits_to_be_delivered(world))
    gate.hold()
    staying = [calling(world, a_call_that_opens_a_transaction(world)) for _ in range(CALLERS)]
    check("control: every connection the host has is waiting for BEGIN", gate.has_held(FREE_CONNECTIONS), gate.held)
    time.sleep(NOTICED_SECS)
    before = gate.begins
    gate.release()
    answered = [read_to_the_end(client) for client in staying]
    check("control: and once it lets go, all of them are answered", all(answer.startswith(b"HTTP/1.1 200") for answer in answered),
          {answer[:12] for answer in answered})
    nothing_waits_to_be_delivered(world)
    return gate.begins - before


def a_flood_of_hang_ups_leaves_no_work_behind(world: World) -> None:
    """Bug caught: each caller who hung up leaving a task behind to open a transaction nobody wants, so
    a flood costs the database long after it ends."""
    print("\na flood of callers who hang up", flush=True)
    gate = world.gate
    after_staying = held_callers_who_stay(world)
    check(f"control: callers held up as the flood's are, who stay, bring more than {LEFT_BEHIND_AT_MOST} BEGINs after the gate lets go, "
          "so the bound below isn't one their number keeps under", after_staying > LEFT_BEHIND_AT_MOST, after_staying)
    check("control: nothing waits to be delivered as the flood starts", nothing_waits_to_be_delivered(world))
    gate.hold()
    waiting = [calling(world, a_call_that_opens_a_transaction(world)) for _ in range(CALLERS)]
    check("control: every connection is taken while the flood comes", gate.has_held(FREE_CONNECTIONS), gate.held)
    call = a_call_that_opens_a_transaction(world)

    def called_and_gone(_: int) -> None:
        client = calling(world, call)
        time.sleep(0.02)
        hang_up(client)

    with ThreadPoolExecutor(FLOOD_AT_ONCE) as flood:
        list(flood.map(called_and_gone, range(FLOOD)))
    for client in waiting:
        hang_up(client)
    time.sleep(NOTICED_SECS)
    before = gate.begins
    gate.release()
    time.sleep(2 * NOTICED_SECS)
    behind = gate.begins - before
    print(f"     {behind} BEGINs reached Postgres after {FLOOD} callers hung up", flush=True)
    check(f"{FLOOD} callers who hung up leave almost nothing to open afterwards", behind <= LEFT_BEHIND_AT_MOST, behind)
    check("no transaction is left open by the flood", open_transactions_nobody_owns(world) == "0", open_transactions_nobody_owns(world))
    answered = notes_answered_200(world, 5)
    check("and what's answered after it survives a restart too", lost_at_a_restart(world, answered) == [])


def main() -> int:
    with real_hosts.Run() as run:
        gate = DatabaseGate(run.postgres.port)
        host = run.host("host_a", SPLINT_DATABASE_URL=f"postgres://splint:splint@127.0.0.1:{gate.port}/host_a?sslmode=disable")
        if not check("control: the host starts, reaching Postgres through the gate", host.started(), host.logged()[-600:]):
            return run.exit_code()
        world = World(run, gate, host, [host.account(f"{name}@example.com", name, "desk") for name in ("ana", "bea", "cat", "dan")])
        for scenario in (
            the_gate_changes_nothing_while_it_holds_nothing,
            a_client_hanging_up_cant_leave_a_transaction_open,
            a_flood_of_hang_ups_leaves_no_work_behind,
        ):
            scenario(world)
    return run.exit_code()


if __name__ == "__main__":
    sys.exit(main())
