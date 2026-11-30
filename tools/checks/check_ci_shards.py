#!/usr/bin/env python3
"""Fails if CI's shards stop adding up to what make runs, as a dropped sim would otherwise pass unseen.
The same goes for the sims that run only on demand, and for a sim that no make target runs."""

import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "ci"))

import shards  # noqa: E402

WORKFLOW = ROOT / ".github" / "workflows" / "check.yml"
CORE_MAKEFILE = ROOT / "make" / "core.mk"
# What `make check` runs that isn't the end-to-end half, which CI's check job runs.
FAST_HALF = {"rules", "rust", "deps", "verifier"}
# Make targets whose sims neither suite runs, each started by hand or nightly.
OUTSIDE_THE_SUITES = ("test-hostile-input",)
RUNS_AS_A_PROGRAM = re.compile(r'^if __name__ == "__main__":', re.MULTILINE)
# Without these the workflow could run fewer shards than the plan splits the sims across, other sims
# than the plan chose, or the on-demand suite on a change.
WORKFLOW_MUST_SAY = (
    "SPLINT_SUITE: ${{ github.event_name == 'workflow_dispatch' && 'on-demand' || 'every-change' }}",
    "tools/ci/shards.py needed",
    "fromJSON(needs.plan.outputs.shards)",
    "tools/ci/shards.py run ${{ matrix.shard }} --of ${{ needs.plan.outputs.count }} --sims \"${{ needs.plan.outputs.sims }}\"",
)


def check_targets() -> list[str]:
    found = re.search(r"^check:(.*)$", CORE_MAKEFILE.read_text(), re.MULTILINE)
    suites = set(found.group(1).split()) - FAST_HALF if found else set()
    if suites != set(shards.EVERY_CHANGE):
        return [f"make check runs {sorted(suites)}, but the shards cover {sorted(shards.EVERY_CHANGE)}"]
    return []


def sims_in(folder: Path) -> set[str]:
    """The sims in a folder: each Python file there that runs as a program, which a file sims share
    doesn't. One that another sim imports or starts, as host_limits.py imports tls_rules.py, is still a
    sim, and only a make target of its own runs its checks."""
    return {path.stem for path in folder.glob("*.py") if RUNS_AS_A_PROGRAM.search(path.read_text())}


def check_suites(made: dict[str, list[str]], outside: list[str], folder: Path = shards.SIMS) -> list[str]:
    """A sim belongs to one suite, or to a make target `outside` them. One in two suites would run twice,
    and one that nothing runs would never run, though its file is still here and reads as a test."""
    listed = {name: {shards.name_of(sim) for sim in shards.classify(lines).sims} for name, lines in made.items()}
    every = set().union(*listed.values())
    names = sorted(listed)
    problems = [f"{sim} is in more than one suite" for sim in sorted(every)
                if sum(sim in listed[name] for name in names) > 1]
    problems += [f"sim/{sim}.py has a time in tools/ci/shards.py, but no suite runs it" for sim in sorted(set(shards.SECONDS) - every)]
    run_somewhere = every | {shards.name_of(sim) for sim in shards.classify(outside).sims}
    problems += [f"sim/{sim}.py is a sim no make target runs" for sim in sorted(sims_in(folder) - run_somewhere)]
    return problems


def check_plan(made: list[str], count: int) -> list[str]:
    """Compares the lists the shards run with make's own lines, apart from how the plan sorts them."""
    wanted = Counter(sim for line in made for sim in re.findall(r"\bsim/\w+\.py\b", line))
    if not wanted:
        return ["make would run no sims, so the plan can't be checked"]
    problems = [f"make runs {sim} {times} times" for sim, times in wanted.items() if times > 1]
    commands = shards.classify(made)
    runs = [shards.shard_commands(commands, number, count) for number in range(1, count + 1)]
    on_shards = Counter(command for run in runs for command in set(run))
    on_every_shard = [shards.PROGRAMS]
    problems += [f"no shard runs `{line}`" for line in dict.fromkeys(made) if line not in on_shards]
    problems += [f"a shard runs `{line}`, but make doesn't" for line in on_shards if line not in {*made, shards.PROGRAMS}]
    problems += [f"more than one shard runs `{line}`" for line, times in on_shards.items() if times > 1 and line not in on_every_shard]
    problems += [f"shard {number} skips what every shard runs first" for number, run in enumerate(runs, 1)
                 if run[:len(on_every_shard)] != on_every_shard]
    return problems


def check_workflow() -> list[str]:
    text = WORKFLOW.read_text()
    return [f"{WORKFLOW.relative_to(ROOT)} no longer says `{words}`" for words in WORKFLOW_MUST_SAY if words not in text]


def main() -> int:
    try:
        made = {name: shards.make_commands(targets) for name, targets in shards.SUITES.items()}
        outside = shards.make_commands(OUTSIDE_THE_SUITES)
        problems = check_targets() + check_workflow() + check_suites(made, outside)
        # However many shards a machine's cores make of it, from one to the most.
        for name, lines in made.items():
            for count in range(1, shards.SHARD_COUNT + 1):
                problems += [f"{name}, split {count} ways: {problem}" for problem in check_plan(lines, count)]
    except shards.PlanError as problem:
        problems = [str(problem)]
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
