"""Real hosts and real programs on this machine, each computer in a folder of its own.

Nothing here is faked: the hosts are `splint-host`, and an agent's tools are called as an agent's own
program calls them, over the program's standard input and output.
"""

import contextlib
import json
import os
import signal
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILT = ROOT / "packages" / "target" / "debug"


def build() -> None:
    """The program is built to find hosts on this machine, which a release never can."""
    if "SPLINT_BUILT" in os.environ:
        return
    cargo = ["cargo", "build", "--quiet"]
    subprocess.run([*cargo, "-p", "host"], cwd=ROOT / "packages", check=True)
    subprocess.run(
        [*cargo, "-p", "splint", "--features", "local-hosts"], cwd=ROOT / "packages", check=True
    )


def free_port() -> int:
    with socket.socket() as one:
        one.bind(("127.0.0.1", 0))
        return one.getsockname()[1]


class Host:
    def __init__(self, folder: Path, domain: str, **settings: str) -> None:
        self.domain, self.port = domain, free_port()
        self.data = folder / domain
        self.settings = {
            **os.environ,
            "SPLINT_DOMAIN": domain,
            "SPLINT_DATA": str(self.data),
            "SPLINT_LISTEN": f"127.0.0.1:{self.port}",
            **settings,
        }
        self.start()

    def start(self) -> None:
        self.running = subprocess.Popen(
            [BUILT / "splint-host"], env=self.settings, stdout=subprocess.DEVNULL
        )
        for _ in range(100):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{self.port}/", timeout=1).read()
                return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("the host didn't start")

    def stop(self) -> None:
        self.running.send_signal(signal.SIGTERM)
        self.running.wait(timeout=10)

    def invite(self, person: str) -> str:
        done = subprocess.run(
            [BUILT / "splint-host", "invite", person],
            env=self.settings, capture_output=True, text=True, check=True,
        )
        return done.stdout.splitlines()[-1]


class Refused(Exception):
    """A tool said no, and why."""


class Agent:
    """One agent's program, called as its agent calls it. `computer` holds everything it keeps."""

    def __init__(self, computer: Path, hosts: dict[str, int], name: str = "notes", session: str = "s1") -> None:
        self.project = computer / "project"
        self.project.mkdir(parents=True, exist_ok=True)
        self.name, self.computer = name, computer
        self.settings = {
            **os.environ,
            "HOME": str(computer),
            "SPLINT_SESSION": session,
            "SPLINT_LOCAL_HOSTS": ",".join(f"{name}=127.0.0.1:{port}" for name, port in hosts.items()),
            # This computer's address on Tailscale, once a test says it has one.
            "SPLINT_LOCAL_NETWORK": str(computer / "network"),
        }
        self.program = subprocess.Popen(
            [BUILT / "splint", "agent", name], cwd=self.project, env=self.settings,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        self.asked = 0
        self.ask("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}})

    def ask(self, method: str, params: dict | None = None) -> dict:
        self.asked += 1
        line = {"jsonrpc": "2.0", "id": self.asked, "method": method, "params": params or {}}
        self.program.stdin.write(json.dumps(line) + "\n")
        self.program.stdin.flush()
        answer = json.loads(self.program.stdout.readline())
        assert answer["id"] == self.asked, answer
        return answer["result"]

    def tools(self) -> list[str]:
        return [tool["name"] for tool in self.ask("tools/list")["tools"]]

    def call(self, tool: str, **arguments: object) -> dict:
        result = self.ask("tools/call", {"name": tool, "arguments": arguments})
        text = result["content"][0]["text"]
        if result["isError"]:
            raise Refused(text)
        return json.loads(text)

    def hook(self, what: str, session: str = "s1", seconds: float = 30) -> subprocess.CompletedProcess:
        return subprocess.run(
            [BUILT / "splint", what, self.name], cwd=self.project, env=self.settings, text=True,
            input=json.dumps({"session_id": session}), capture_output=True, timeout=seconds,
        )

    def start(self, what: str, session: str) -> subprocess.Popen:
        """A hook that waits, left to it."""
        hook = subprocess.Popen(
            [BUILT / "splint", what, self.name], cwd=self.project, env=self.settings, text=True,
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        hook.stdin.write(json.dumps({"session_id": session}))
        hook.stdin.close()
        hook.stdin = None
        return hook

    def news(self) -> str:
        """What a new session is told as it starts."""
        hello = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}) + "\n"
        done = subprocess.run(
            [BUILT / "splint", "agent", self.name], cwd=self.project, env=self.settings, text=True,
            input=hello, stdout=subprocess.PIPE, timeout=30, check=True,
        )
        lines = json.loads(done.stdout)["result"]["instructions"].splitlines()
        return "\n".join(line for line in lines if line.startswith("Splint: "))

    def use(self, *asked: str) -> subprocess.CompletedProcess:
        """What an agent with only a shell runs, which has no session."""
        settings = {name: value for name, value in self.settings.items() if name != "SPLINT_SESSION"}
        return subprocess.run(
            [BUILT / "splint", "use", self.name, *asked], cwd=self.project, env=settings, text=True,
            capture_output=True, timeout=30,
        )

    def folder(self) -> Path:
        return self.computer / ".splint" / "v1" / self.name

    def close(self) -> None:
        self.program.stdin.close()
        self.program.wait(timeout=10)
        self.program.stdout.close()


def soon(look: Callable[[], object], seconds: float = 15) -> object:
    """What `look` gives once it's something, as a program does its chores after it has answered."""
    until = time.monotonic() + seconds
    while not (found := look()) and time.monotonic() < until:
        time.sleep(0.1)
    return found


@contextlib.contextmanager
def change(agent: Agent):
    """The program's own database, as someone who changes their own program could write to it."""
    db = sqlite3.connect(agent.folder() / "splint.db", timeout=10)
    yield db
    db.commit()
    db.close()


def look_again(agent: Agent) -> None:
    """Has the program check its listing now, as it otherwise does every ten minutes."""
    with change(agent) as db:
        db.execute("UPDATE me SET checked = 0")
    agent.call("read")


class Computers:
    """A place for hosts and agents, all stopped and gone at the end."""

    def __init__(self) -> None:
        self.place = tempfile.TemporaryDirectory(prefix="splint-")
        self.root = Path(self.place.name).resolve()
        self.hosts: dict[str, Host] = {}
        self.at: dict[str, int] = {}
        self.agents: list[Agent] = []

    def host(self, domain: str, **settings: str) -> Host:
        host = Host(self.root, domain, **settings)
        self.hosts[domain], self.at[domain] = host, host.port
        return host

    def agent(self, computer: str, name: str = "notes", session: str = "s1") -> Agent:
        agent = Agent(self.root / computer, self.at, name, session)
        self.agents.append(agent)
        return agent

    def joined(self, person: str, domain: str, computer: str | None = None, name: str = "notes") -> Agent:
        agent = self.agent(computer or person, name)
        agent.link = agent.call("join", code=self.hosts[domain].invite(person))["link"]
        return agent

    def close(self) -> None:
        for agent in self.agents:
            agent.close()
        for host in self.hosts.values():
            if host.running.poll() is None:
                host.stop()
        self.place.cleanup()
