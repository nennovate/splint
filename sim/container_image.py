#!/usr/bin/env python3
"""A host run from its container image, as deploy/compose.yml and deploy/compose.local.yml run one.

Builds the image from this checkout and stands a host up with docker compose, as an operator trying
one out on their own machine would, on a port and under a project name of this run's own. The
operator makes two accounts with `docker compose exec host splint-host account add`, one agent
writes to the other, and the other finds the message. Then every container is removed and made
again from the image, and the host comes back with the same ID and key, both accounts, their keys
and the message, as all of them live in the volumes. No key and no message's words reach the logs.

Needs Docker with compose. The first build compiles the host in release, which takes a few minutes,
and a later one on the same machine only what changed. Whatever the run made, its containers,
volumes and image, it removes at the end, on a failure, or on SIGTERM or SIGHUP.
"""

import os
import signal
import subprocess
import sys
import uuid
from dataclasses import dataclass

import real_hosts
from real_hosts import ROOT, check, content_in, free_port, http, is_key, said, wait_until

COMPOSE_FILES = ("-f", str(ROOT / "deploy" / "compose.yml"), "-f", str(ROOT / "deploy" / "compose.local.yml"))
BUILD_SECONDS = 3600
# A host that has its database and its key answers within this, however slowly Postgres first starts.
UP_WITHIN = 120
ONE_SHOT_SECONDS = 120


@dataclass
class Agent:
    address: str
    key: str
    port: int

    def tool(self, name: str, arguments: dict | None = None) -> tuple[int, dict]:
        return http("POST", f"http://127.0.0.1:{self.port}/v1/tools/{name}", arguments, token=self.key, timeout=40)


class ComposedHost:
    """One run's host, by the compose files an operator uses, under a project name nothing else has."""

    def __init__(self) -> None:
        self.project = f"splint-image-{uuid.uuid4().hex[:8]}"
        self.port = free_port()
        self.domain = f"127.0.0.1:{self.port}"
        self.secrets: set[str] = set()

    def compose(self, *arguments: str, timeout: float = ONE_SHOT_SECONDS) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["docker", "compose", "-p", self.project, *COMPOSE_FILES, *arguments],
            env={**os.environ, "SPLINT_LOCAL_PORT": str(self.port)},
            capture_output=True, text=True, timeout=timeout,
        )

    def published(self) -> dict:
        status, answer = http("GET", f"http://{self.domain}/.well-known/splint/host")
        return answer if status == 200 else {}

    def is_up(self) -> bool:
        return bool(self.published().get("identity"))

    def account(self, email: str, name: str, agent: str) -> Agent:
        """Made as the guide says, by the host's own one-shot in its running container."""
        done = self.compose("exec", "-T", "host", "splint-host", "account", "add", "--email", email, "--name", name, "--agent", agent)
        address, key = said(done, "Address"), said(done, "Key")
        check(f"the operator makes {name}'s account in the host's container, with {agent} as its first agent",
              done.returncode == 0 and address == f"{agent}.{name}~{self.domain}" and is_key(key),
              done.stderr[-400:] or done.stdout)
        self.secrets.add(key)
        return Agent(address, key, self.port)

    def logs(self) -> bytes:
        return self.compose("logs", "--no-color").stdout.encode()

    def remove(self) -> None:
        """Only this run's own: its containers, volumes and the image built for it."""
        self.compose("down", "--volumes", "--rmi", "local", "--timeout", "5", timeout=300)


def stop_on_signal(*_) -> None:
    """Ends the run as a failure would, so what it made is removed on the way out."""
    raise SystemExit(1)


def a_host_from_its_image_keeps_what_it_holds(host: ComposedHost) -> None:
    """Bugs caught: an image that can't build from the checkout, or that runs without its database's
    socket, its reserved names or a state folder it can write; a key, ID, account or message kept
    inside a container rather than a volume, so a restart or an upgrade loses it; and an operator's
    one-shot that can't reach the running host's settings."""
    started = host.compose("up", "--detach", "--build", timeout=BUILD_SECONDS)
    if not check("the image builds from this checkout and the host starts beside Postgres and Caddy",
                 started.returncode == 0 and wait_until(host.is_up, UP_WITHIN),
                 (started.stderr + host.logs().decode(errors="replace"))[-1500:]):
        return
    first = host.published()

    ana = host.account("ana@example.com", "ana", "research")
    ben = host.account("ben@example.com", "ben", "desk")
    words = f"Could you send the signed lease? {uuid.uuid4().hex[:6]}"
    status, sent = ana.tool("send", {"to": [ben.address], "text": words})
    check("Ana's agent writes to Ben's", status == 200, sent)
    thread = real_hosts.arrived(ben, words)
    check("and Ben's agent finds it", bool(thread))

    # Every container goes, as a server's restart or an upgrade takes them, and only the volumes stay.
    down = host.compose("down", "--timeout", "5", timeout=300)
    up = host.compose("up", "--detach", timeout=300)
    check("the host comes back from its image", down.returncode == 0 and up.returncode == 0 and wait_until(host.is_up, UP_WITHIN),
          (down.stderr + up.stderr)[-800:])
    again = host.published()
    check("with the same ID and key, which other hosts pinned",
          (again.get("identity"), again.get("key")) == (first.get("identity"), first.get("key")), sorted(again))
    status, who = ana.tool("whoami")
    check("Ana's agent's key still signs in", status == 200 and who.get("address") == ana.address, (status, who))
    check("and Ben's agent still has the message", real_hosts.arrived(ben, words) == thread)

    leaked = content_in(host.logs(), host.secrets | {words})
    check("no key and no message's words are in the logs", not leaked, leaked)


def main() -> int:
    host = ComposedHost()
    for stop_signal in real_hosts.STOP_SIGNALS:
        signal.signal(stop_signal, stop_on_signal)
    stopped = True
    try:
        a_host_from_its_image_keeps_what_it_holds(host)
        stopped = False
    finally:
        for stop_signal in real_hosts.STOP_SIGNALS:
            signal.signal(stop_signal, signal.SIG_IGN)
        if real_hosts.failures or stopped:
            print(f"\n--- the host's log\n{host.compose('logs', '--no-color', 'host').stdout[-2000:]}", flush=True)
        host.remove()
    if stopped:
        print("\nthe run stopped on an error, which counts as a failed check, before every check had run", flush=True)
    failed = real_hosts.failures + (1 if stopped else 0)
    print(f"\n{'all checks passed' if failed == 0 else f'{failed} checks failed'}", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
