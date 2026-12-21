"""The Claude Code plugin getting the program, with a download that can be anything."""

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from computers import BUILT, build

PLUGIN = Path(__file__).parent.parent / "adapters" / "claude-code"
PLATFORMS = ("macos-arm64", "macos-amd64", "linux-arm64", "linux-amd64")


def setUpModule() -> None:
    build()


class Plugin(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        shutil.copytree(PLUGIN, self.root / "plugin")
        real = hashlib.sha256((BUILT / "splint").read_bytes()).hexdigest()
        named = "".join(f"{platform} {real}\n" for platform in PLATFORMS)
        (self.root / "plugin" / "release").write_text(f"version v9.9.9\n{named}")
        # Stands in for the network: whatever is in `download` is what comes.
        (self.root / "bin").mkdir()
        curl = self.root / "bin" / "curl"
        curl.write_text(
            '#!/bin/sh\necho "$@" >>"$ASKED"\n'
            'while [ "$1" != -o ]; do shift; done\ncp "$DOWNLOAD" "$2"\n'
        )
        curl.chmod(0o755)

    def run_it(self, what: str, said: str = "") -> subprocess.CompletedProcess:
        return subprocess.run(
            ["sh", self.root / "plugin" / "splint.sh", what], input=said, text=True, capture_output=True,
            env={
                "HOME": str(self.root), "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}",
                "ASKED": str(self.root / "asked"), "DOWNLOAD": str(self.root / "download"),
            },
        )

    def test_only_the_released_program_ever_runs(self) -> None:
        hello = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n"
        # Before there's a program, the hooks fetch nothing and say nothing.
        for hook in ("news", "wake"):
            done = self.run_it(hook, "{}")
            self.assertEqual((done.returncode, done.stdout, done.stderr), (0, "", ""))
        self.assertFalse((self.root / "asked").exists())
        ran = self.root / "ran"
        (self.root / "download").write_text(f"#!/bin/sh\ntouch '{ran}'\n")
        for _ in range(2):
            done = self.run_it("agent", hello)
            self.assertNotEqual(done.returncode, 0)
            self.assertIn("isn't the program", done.stderr)
        self.assertFalse(ran.exists())
        shutil.copy(BUILT / "splint", self.root / "download")
        done = self.run_it("agent", hello)
        self.assertIn('"join"', done.stdout, done.stderr)
        asked = (self.root / "asked").read_text().splitlines()
        self.assertIn("--proto =https", asked[-1])
        self.assertIn("https://github.com/nennovate/splint/releases/download/v9.9.9/splint-", asked[-1])
        # Once it's here, it isn't fetched again.
        self.run_it("agent", hello)
        self.assertEqual(len((self.root / "asked").read_text().splitlines()), len(asked))


if __name__ == "__main__":
    unittest.main()
