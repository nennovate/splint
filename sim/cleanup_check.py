#!/usr/bin/env python3
"""Make sim runs go wrong, and check they leave no process, container, volume or folder behind.

    python3 sim/cleanup_check.py

An earlier version of this leak filled the Docker disk. Each case runs a sim's own `real_hosts.Run` in a
process of its own, against real Docker and the real host program, and that process's own cleanup is
what's under test: a start whose Postgres never comes up, a run that stops on an error with a host
running and another that wouldn't start, a SIGTERM while Postgres starts, and a SIGTERM in the middle
of sim/accounts.py. Each has a control that there was something to leave. This file only removes what's
left if that cleanup fails, so a failing check doesn't leak too.

Not shown here: a SIGKILL, which no process can handle, so it still leaves everything behind.
"""

import os
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

import real_hosts
from real_hosts import check

HERE = Path(__file__).resolve().parent
# A run stopped by a signal ends as one that stopped on an error does.
STOPPED = 1


def container_of(pid: int) -> str:
    return f"splint-sim-{pid}"


def container_exists(name: str) -> bool:
    return subprocess.run(["docker", "inspect", name], capture_output=True).returncode == 0


def volumes_of(name: str) -> list[str]:
    listed = subprocess.run(["docker", "inspect", "-f", "{{range .Mounts}}{{.Name}} {{end}}", name], capture_output=True, text=True)
    return listed.stdout.split()


def volume_exists(name: str) -> bool:
    return subprocess.run(["docker", "volume", "inspect", name], capture_output=True).returncode == 0


def still_running(pids: list[int]) -> list[int]:
    def running(pid: int) -> bool:
        state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout
        return bool(state.strip()) and not state.strip().startswith("Z")

    return [pid for pid in pids if running(pid)]


def hosts_started_by(pid: int) -> list[int]:
    """The host processes a run started, by its process ID, and nothing else it runs for a moment."""
    children = subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True).stdout.split()
    named = {child: subprocess.run(["ps", "-o", "args=", "-p", child], capture_output=True, text=True).stdout.split() for child in children}
    return [int(child) for child, command in named.items() if command[:1] == [str(real_hosts.HOST)]]


def report(kind: str, value: object) -> None:
    print(f"started {kind} {value}", flush=True)


def report_volumes() -> None:
    for volume in volumes_of(container_of(os.getpid())):
        report("volume", volume)


def run_failing_child(case: str) -> None:
    """Goes wrong partway through, and reports what it started so far."""
    if case == "postgres":
        def never_ready(*_arguments: object, **_named: object) -> bool:
            report_volumes()
            return False

        real_hosts.wait_until = never_ready
        with real_hosts.Run():
            print("started everything", flush=True)
        return
    real_start = real_hosts.Host.start

    def reporting_start(host: real_hosts.Host) -> None:
        real_start(host)
        report("process", host.process.pid)

    real_hosts.Host.start = reporting_start
    with real_hosts.Run() as run:
        report_volumes()
        if not run.host("host_a").started():
            raise RuntimeError("host_a didn't start")
        broken = run.host("host_b", SPLINT_DATABASE_URL="not a database")
        broken.start()
        if broken.stopped_by_itself() is not None:
            raise RuntimeError("host_b didn't start")
        print("started everything", flush=True)


class Leftovers:
    """What a run started, so that a failed check can say what stayed and then clear it up."""

    def __init__(self, container: str, temp: Path) -> None:
        self.container = container
        self.temp = temp
        self.pids: list[int] = []
        self.volumes: list[str] = []

    def read(self, output: str) -> None:
        for line in output.splitlines():
            match line.split(" ", 2):
                case ["started", "process", pid]:
                    self.pids.append(int(pid))
                case ["started", "volume", volume]:
                    self.volumes.append(volume)

    def check(self, case: str) -> None:
        check(f"{case}: no process is left", not still_running(self.pids), still_running(self.pids))
        check(f"{case}: no container is left", not container_exists(self.container), self.container)
        stayed = [volume for volume in self.volumes if volume_exists(volume)]
        check(f"{case}: no volume is left", not stayed, stayed)
        stayed = list(self.temp.iterdir())
        check(f"{case}: no folder is left", not stayed, stayed)

    def clear(self) -> None:
        for pid in still_running(self.pids):
            subprocess.run(["kill", "-KILL", str(pid)], capture_output=True)
        if container_exists(self.container):
            subprocess.run(["docker", "rm", "-f", "-v", self.container], capture_output=True)


def with_temp_dir(temp: str) -> dict[str, str]:
    """A run's folder lands somewhere only that run uses, to see whether it's still there."""
    return {**os.environ, "TMPDIR": temp}


def a_run_that_fails(case: str, child: str, expected_processes: int, expected_error: str) -> None:
    with tempfile.TemporaryDirectory() as temp:
        finished = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--fail", child],
                                  capture_output=True, text=True, env=with_temp_dir(temp))
        # A child's PID is only known afterwards, and its container takes its name from it.
        pid = int(finished.stdout.split("pid ", 1)[1].split()[0]) if "pid " in finished.stdout else 0
        left = Leftovers(container_of(pid), Path(temp))
        left.read(finished.stdout)
        try:
            check(f"{case}: control: it failed as intended", expected_error in finished.stdout + finished.stderr and finished.returncode != 0,
                  (finished.returncode, (finished.stdout + finished.stderr)[-600:]))
            check(f"{case}: control: it had a volume to leak", bool(left.volumes), finished.stdout)
            check(f"{case}: control: it had processes to leak", len(left.pids) == expected_processes, left.pids)
            left.check(case)
        finally:
            left.clear()


def a_real_run(temp: str) -> subprocess.Popen:
    return subprocess.Popen([sys.executable, str(HERE / "accounts.py")], stdout=subprocess.PIPE, text=True, env=with_temp_dir(temp))


def sigterm(case: str, run: subprocess.Popen, left: Leftovers) -> None:
    run.send_signal(signal.SIGTERM)
    code = run.wait(timeout=real_hosts.WAIT_SECONDS)
    check(f"{case}: it stops as a stopped run should", code == STOPPED, code)
    left.check(case)


def a_kill_during_a_run() -> None:
    case = "SIGTERM mid-run"
    with tempfile.TemporaryDirectory() as temp:
        run = a_real_run(temp)
        left = Leftovers(container_of(run.pid), Path(temp))
        try:
            for line in run.stdout:
                if "the host starts" in line:
                    break
            left.pids = hosts_started_by(run.pid)
            left.volumes = volumes_of(left.container)
            check(f"{case}: control: its host is running", len(still_running(left.pids)) >= 1, left.pids)
            check(f"{case}: control: its container has a volume", bool(left.volumes), left.container)
            check(f"{case}: control: its folder exists", any(left.temp.iterdir()), temp)
            sigterm(case, run, left)
        finally:
            run.kill()
            left.clear()


def a_kill_while_postgres_starts() -> None:
    case = "SIGTERM during Postgres startup"
    with tempfile.TemporaryDirectory() as temp:
        run = a_real_run(temp)
        left = Leftovers(container_of(run.pid), Path(temp))
        try:
            appeared = real_hosts.wait_until(lambda: container_exists(left.container), 120)
            left.volumes = volumes_of(left.container)
            check(f"{case}: control: its container exists", appeared and bool(left.volumes), left.container)
            sigterm(case, run, left)
        finally:
            run.kill()
            left.clear()


def main() -> int:
    if sys.argv[1:2] == ["--fail"]:
        print(f"pid {os.getpid()}", flush=True)
        run_failing_child(sys.argv[2])
        return 0
    subprocess.run(["cargo", "build", "--quiet", "-p", "host"], cwd=real_hosts.PACKAGES, check=True)
    a_run_that_fails("Postgres never starts", "postgres", 0, "Postgres didn't start")
    a_run_that_fails("a host won't start, with another running", "host", 2, "host_b didn't start")
    a_kill_while_postgres_starts()
    a_kill_during_a_run()
    print(f"\n{'all checks passed' if real_hosts.failures == 0 else f'{real_hosts.failures} checks failed'}", flush=True)
    return real_hosts.Run.exit_code()


if __name__ == "__main__":
    sys.exit(main())
