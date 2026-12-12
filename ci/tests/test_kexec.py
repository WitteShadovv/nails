"""The kexec fence lane's planner (ci/kexec.py)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from ci import kexec


class CellsTest(unittest.TestCase):
    def test_the_lane_s_built_cells_sorted_without_a_pending_stop(self) -> None:
        names = kexec.cells()
        self.assertEqual(names, sorted(names))
        self.assertIn("kexec-fence-f1", names)
        self.assertIn("kexec-fence-w1", names)
        self.assertIn("kexec-fence-w6", names)
        self.assertIn("kexec-fence-e1", names)
        raw = json.loads(kexec.CELLS_JSON.read_text(encoding="utf-8"))
        pending = [n for n, s in raw["stops"].items() if s.get("pending")]
        for name in pending:
            self.assertNotIn(name, names)
        for name in names:
            self.assertTrue(name.startswith("kexec-"), name)

    def test_a_cells_file_of_its_own(self) -> None:
        lane = {
            "cells": {"kexec-b": {}},
            "stops": {"kexec-a": {}, "kexec-p": {"pending": "why"}},
            "ends": {"kexec-c": {}},
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cells.json"
            path.write_text(json.dumps(lane), encoding="utf-8")
            self.assertEqual(kexec.cells(path), ["kexec-a", "kexec-b", "kexec-c"])


class RotatingTest(unittest.TestCase):
    def test_successive_runs_walk_the_whole_lane(self) -> None:
        names = [f"c{i:02}" for i in range(10)]
        self.assertEqual(kexec.rotating(names, 0), ["c00", "c01", "c02", "c03"])
        self.assertEqual(kexec.rotating(names, 1), ["c04", "c05", "c06", "c07"])
        self.assertEqual(kexec.rotating(names, 2), ["c08", "c09", "c00", "c01"])
        seen: set[str] = set()
        for key in range(3):
            seen.update(kexec.rotating(names, key))
        self.assertEqual(seen, set(names))

    def test_a_short_lane_and_an_empty_one(self) -> None:
        self.assertEqual(kexec.rotating(["a", "b"], 7), ["a", "b"])
        self.assertEqual(kexec.rotating([], 3), [])


class SelectTest(unittest.TestCase):
    NAMES = ["kexec-a", "kexec-b", "kexec-c", "kexec-d", "kexec-e"]

    def test_all_rotating_and_names(self) -> None:
        self.assertEqual(kexec.select(["all"], self.NAMES, 0), self.NAMES)
        self.assertEqual(
            kexec.select(["rotating"], self.NAMES, 1), kexec.rotating(self.NAMES, 1)
        )
        self.assertEqual(
            kexec.select(["kexec-c,kexec-a kexec-c"], self.NAMES, 0),
            ["kexec-c", "kexec-a"],
        )

    def test_an_unknown_cell_or_nothing_is_refused(self) -> None:
        for spec in (["kexec-z"], [""], ["all", "kexec-a"], ["rotating", "all"]):
            with self.subTest(spec=spec), self.assertRaises(kexec.PlanError):
                kexec.select(spec, self.NAMES, 0)


class MainTest(unittest.TestCase):
    def test_the_plan_as_a_github_matrix(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out):
            code = kexec.main(["plan", "kexec-fence-f1", "--format", "github-matrix"])
        self.assertEqual(code, 0)
        self.assertEqual(
            json.loads(out.getvalue()), {"include": [{"cell": "kexec-fence-f1"}]}
        )

    def test_a_bad_plan_exits_2(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(kexec.main(["plan", "kexec-nothing"]), 2)


if __name__ == "__main__":
    unittest.main()
