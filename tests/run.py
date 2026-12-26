"""Runs every test here, several at a time, as most of what each does is wait."""

import os
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).parent
AT_ONCE = 6


def names(suite: unittest.TestSuite):
    for one in suite:
        if isinstance(one, unittest.TestSuite):
            yield from names(one)
        else:
            yield one.id()


def run(name: str) -> tuple[str, subprocess.CompletedProcess]:
    asked = [sys.executable, "-m", "unittest", name]
    return name, subprocess.run(asked, cwd=HERE, capture_output=True, text=True, timeout=300)


def main() -> int:
    sys.path.insert(0, str(HERE))
    from computers import build

    build()
    os.environ["SPLINT_BUILT"] = "1"
    failed = 0
    with ThreadPoolExecutor(AT_ONCE) as several:
        for name, done in several.map(run, names(unittest.defaultTestLoader.discover(str(HERE)))):
            sys.stdout.write(f"{'ok    ' if done.returncode == 0 else 'FAILED'} {name}\n")
            if done.returncode != 0:
                failed += 1
                sys.stdout.write(done.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
