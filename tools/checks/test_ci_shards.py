#!/usr/bin/env python3
"""Fails if CI would leave out a sim that a change could affect, as a sim left out passes unseen."""

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "ci"))

import check_ci_shards  # noqa: E402
import shards  # noqa: E402

# A sim folder in small: `shared` is imported by two sims, one of them through `helper`, `script.sh` is
# read by one, `runner` starts another as a program, and `alone` touches nothing.
FILES = {
    "shared.py": "",
    "helper.py": "import shared\n",
    "first.py": "from helper import thing\n",
    "second.py": "import shared\n",
    "reader.py": 'SCRIPT = HERE / "script.sh"\n',
    "runner.py": 'subprocess.run([sys.executable, str(HERE / "alone.py")])\n',
    "alone.py": '"""Says shared.py and script.sh in its docstring, and runs neither."""\n',
    "script.sh": "",
}
EVERY = ["first", "second", "reader", "runner", "alone"]
SIMS = tuple(f"python3 sim/{name}.py" for name in EVERY)


class WhichSimsAChangeNeeds(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.kept = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.kept.cleanup)
        for name, source in FILES.items():
            (Path(cls.kept.name) / name).write_text(source)

    def needed(self, *changed: str) -> list[str]:
        return [shards.name_of(sim) for sim in shards.sims_for(list(changed), SIMS, Path(self.kept.name))]

    def test_product_code_and_ci_itself_run_every_sim(self) -> None:
        # Bug caught: a change to product code, or to what picks the sims, running only some of them.
        for path in ("packages/host/src/main.rs", "spec/vectors/envelope.json", "deploy/install.sh",
                     "make/core.mk", "Makefile", "tools/ci/shards.py", ".github/workflows/check.yml"):
            self.assertEqual(self.needed(path), EVERY, path)

    def test_a_sim_file_runs_every_sim_that_could_run_it(self) -> None:
        # Bug caught: a change to a file sims share running none of them, or only the ones importing it directly.
        self.assertEqual(self.needed("sim/shared.py"), ["first", "second"])
        self.assertEqual(self.needed("sim/helper.py"), ["first"])
        self.assertEqual(self.needed("sim/script.sh"), ["reader"])
        self.assertEqual(self.needed("sim/alone.py"), ["runner", "alone"])
        self.assertEqual(self.needed("sim/first.py", "README.md"), ["first"])

    def test_product_code_beside_a_sim_still_runs_every_sim(self) -> None:
        # Bug caught: one sim file in a change narrowing what the product code in it needs.
        self.assertEqual(len(self.needed("sim/first.py", "packages/host/src/delivery.rs")), len(SIMS))

    def test_what_no_sim_runs_needs_none(self) -> None:
        self.assertEqual(self.needed("README.md", "docs/how-it-works.md", ".github/workflows/scorecard.yml"), [])

    def test_a_sim_no_make_target_runs_is_named(self) -> None:
        # Bug caught: a sim left out of every make target, or never given a time, passing `make rules`
        # though nothing runs its checks, one that another sim imports included, as host_limits.py
        # imports tls_rules.py. A file sims share isn't a sim.
        program = 'if __name__ == "__main__":\n    sys.exit(main())\n'
        files = {"shared.py": "", "imported.py": "import shared\n" + program,
                 "importer.py": "import imported\n" + program, "alone.py": program}
        made = {"every-change": ["python3 sim/importer.py"], "on-demand": []}
        with tempfile.TemporaryDirectory() as folder:
            for name, source in files.items():
                (Path(folder) / name).write_text(source)

            def unrun(outside: list[str]) -> list[str]:
                found = check_ci_shards.check_suites(made, outside, Path(folder))
                return sorted(problem.split()[0] for problem in found if "no make target" in problem)

            self.assertEqual(unrun([]), ["sim/alone.py", "sim/imported.py"])
            self.assertEqual(unrun(["python3 sim/alone.py", "python3 sim/imported.py"]), [])

    def test_as_few_shards_as_hold_the_sims(self) -> None:
        # Bug caught: one changed sim spread over nine machines, or every sim given to one.
        every = shards.classify(shards.make_commands()).sims
        self.assertEqual(shards.count_for(every[:1], 2), 1)
        self.assertGreater(shards.count_for(every, 1), shards.count_for(every, 4))
        self.assertLessEqual(shards.count_for(every, 1), shards.SHARD_COUNT)

    def test_each_suite_is_its_own_list(self) -> None:
        # Bug caught: the sims that run only on demand running on every change, or the other way round.
        on_a_change = set(shards.classify(shards.make_commands(shards.EVERY_CHANGE)).sims)
        on_demand = set(shards.classify(shards.make_commands(shards.ON_DEMAND)).sims)
        self.assertIn("python3 sim/between_hosts.py", on_a_change)
        self.assertIn("python3 sim/host_limits.py", on_demand)
        self.assertFalse(on_a_change & on_demand)


if __name__ == "__main__":
    unittest.main()
