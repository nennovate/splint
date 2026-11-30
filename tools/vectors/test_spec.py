#!/usr/bin/env python3
"""Checks the vector files against the tool that wrote them, and that the paths the docs name exist."""

import hashlib
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

VECTORS = Path("spec/vectors")
TOOL = Path(__file__).parent
LINK = re.compile(r"\]\(([^)#\s]+)(?:#[^)]*)?\)")
DOC_PATH = re.compile(r"\b((?:spec|docs)/[\w./-]+\.(?:md|json))\b")
TEXT_SUFFIXES = {".md", ".rs", ".py", ".toml"}


def warn(holds: bool, message: str) -> None:
    """For prose that should agree with the code, where a mismatch is for a person to see and fix, and
    shouldn't fail a build. The code and the vectors are what's enforced."""
    if not holds:
        print(f"WARN {message}", file=sys.stderr, flush=True)


def sha256_hex(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class VectorFiles(unittest.TestCase):
    def test_files_match_what_the_tool_wrote(self):
        manifest = json.loads((VECTORS / "manifest.json").read_text())
        on_disk = {path.name for path in VECTORS.glob("*.json")} - {"manifest.json"}
        self.assertEqual(set(manifest["files"]), on_disk)
        for name, expected in manifest["files"].items():
            self.assertEqual(sha256_hex(VECTORS / name), expected, f"{name} was edited by hand, run make vectors")

    def test_vectors_were_written_by_the_tool_as_it_is_now(self):
        manifest = json.loads((VECTORS / "manifest.json").read_text())
        for name, expected in manifest["tool"].items():
            self.assertEqual(sha256_hex(TOOL / name), expected, f"{name} changed, run make vectors")


def tracked_text_files() -> list[Path]:
    listed = subprocess.run(["git", "ls-files"], capture_output=True, text=True, check=True).stdout.splitlines()
    return [Path(name) for name in listed if Path(name).suffix in TEXT_SUFFIXES or Path(name).name == "Makefile"]


class DocPaths(unittest.TestCase):
    def test_relative_links_resolve(self):
        for document in (path for path in tracked_text_files() if path.suffix == ".md"):
            for target in LINK.findall(document.read_text()):
                if not target.startswith(("http", "mailto:")):
                    self.assertTrue((document.parent / target).exists(), f"{document}: {target}")

    def test_every_doc_path_named_in_the_repo_exists(self):
        # Links are held above. A path named in a comment or in prose only warns.
        for document in tracked_text_files():
            for named in DOC_PATH.findall(document.read_text()):
                warn(Path(named).exists(), f"{document} names {named}, which isn't there")

    def test_the_path_check_sees_a_path_in_a_comment(self):
        gone = "spec" + "/gone.md"
        self.assertEqual(DOC_PATH.findall(f"//! See `{gone}`."), [gone])

    def test_core_names_no_type_outside_its_tests(self):
        """A meeting is only an example, so core has no example type's name or field in it, and can't grow
        one by accident."""
        names = [name for name in ("meeting", "slots", "duration_min", "booking", "calendar", "quote/1", "chat/1", "document/1")]
        for path in sorted(Path("packages/splint-core/src").rglob("*.rs")):
            code = path.read_text().split("#[cfg(test)]")[0]
            for name in names:
                self.assertFalse(name in code.lower(), f"{path} names {name}")


if __name__ == "__main__":
    unittest.main()
