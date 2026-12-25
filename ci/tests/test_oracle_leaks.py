"""Tests for ci/oracle/leaks-found.sh, which passes only a verdict that fails
on every trace ci/oracle/plant-leaks.sh planted."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

SCRIPT = Path(__file__).resolve().parents[2] / "ci" / "oracle" / "leaks-found.sh"

PLANTED: list[dict[str, Any]] = [
    {
        "tool": "btrfs_restore",
        "path": "/var/lib/nails-oracle/left-behind",
        "holds": "",
    },
    {"tool": "btrfs_restore", "path": "/var/log/dpkg.log", "holds": ""},
    {"tool": "bulk_extractor", "path": None, "holds": "hidden-system@oracle.example"},
    {"tool": "plaso", "path": "/var/log/dpkg.log", "holds": "nails-hidden"},
]


def leak(tool: str, path: str, field: str) -> dict[str, str]:
    return {
        "kind": "unexplained_residue",
        "change": "new",
        "tool": tool,
        "path": path,
        "field": field,
    }


VERDICT: dict[str, Any] = {
    "status": "fail",
    "blind": False,
    "failures": [
        leak("btrfs_restore", "/var/lib/nails-oracle/left-behind", "sha256:00"),
        leak("btrfs_restore", "/var/log/dpkg.log", "sha256:01"),
        leak("bulk_extractor", "email", "hidden-system@oracle.example"),
        leak("plaso", "/var/log/dpkg.log", "dpkg body=installed nails-hidden:amd64"),
    ],
}


@unittest.skipUnless(shutil.which("jq"), "needs jq")
class LeaksFoundTest(unittest.TestCase):
    def found(self, verdict: object, planted: object = PLANTED) -> int:
        with tempfile.TemporaryDirectory() as tmp:
            files = []
            for name, value in (("verdict", verdict), ("planted", planted)):
                path = Path(tmp) / f"{name}.json"
                path.write_text(json.dumps(value), encoding="utf-8")
                files.append(str(path))
            return subprocess.run(
                ["bash", str(SCRIPT), *files], capture_output=True, check=False
            ).returncode

    def test_a_verdict_that_names_every_trace_passes(self) -> None:
        self.assertEqual(self.found(VERDICT), 0)

    def test_each_missed_trace_fails(self) -> None:
        for n in range(len(PLANTED)):
            verdict = copy.deepcopy(VERDICT)
            del verdict["failures"][n]
            self.assertEqual(self.found(verdict), 1, PLANTED[n])

    def test_another_channel_or_value_does_not_stand_in(self) -> None:
        for key, value in (("tool", "plaso"), ("field", "other@oracle.example")):
            verdict = copy.deepcopy(VERDICT)
            verdict["failures"][2][key] = value
            self.assertEqual(self.found(verdict), 1, key)

    def test_a_clean_or_blind_verdict_or_nothing_planted_fails(self) -> None:
        for change in ({"status": "clean"}, {"status": "partial"}, {"blind": True}):
            self.assertEqual(self.found({**VERDICT, **change}), 1, change)
        self.assertEqual(self.found(VERDICT, []), 1)
        self.assertNotEqual(self.found({}), 0)

    def test_a_file_that_is_not_one_verdict_fails(self) -> None:
        good = json.dumps(VERDICT)
        for text in ("", "\n", good + good, f"[{good}]", "null", good[:-1]):
            with tempfile.TemporaryDirectory() as tmp:
                verdict, planted = Path(tmp, "verdict.json"), Path(tmp, "planted.json")
                verdict.write_text(text, encoding="utf-8")
                planted.write_text(json.dumps(PLANTED), encoding="utf-8")
                done = subprocess.run(
                    ["bash", str(SCRIPT), str(verdict), str(planted)],
                    capture_output=True,
                    check=False,
                )
            self.assertNotEqual(done.returncode, 0, text[:20])


if __name__ == "__main__":
    unittest.main()
