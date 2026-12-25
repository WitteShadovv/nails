# SPDX-FileCopyrightText: 2025-2026 WitteShadovv
# SPDX-License-Identifier: GPL-3.0-or-later
"""scripts/empty-tmpdir.sh: a command that leaves a file in TMPDIR fails."""

import subprocess
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "empty-tmpdir.sh"


def run(command: str) -> "subprocess.CompletedProcess[str]":
    """The end of the shell line ``command`` under the script."""
    return subprocess.run(
        ["bash", str(SCRIPT), "sh", "-c", command],
        check=False,
        capture_output=True,
        text=True,
    )


class EmptyTmpdirTest(unittest.TestCase):
    def test_a_command_that_cleans_up_passes(self) -> None:
        done = run('touch "$TMPDIR/a" && rm "$TMPDIR/a" && echo "$TMPDIR"')
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        self.assertTrue(done.stdout.startswith("/tmp/tests."))
        self.assertFalse(Path(done.stdout.strip()).exists())

    def test_a_file_left_behind_fails_and_is_named(self) -> None:
        done = run('mkdir "$TMPDIR/left" && touch "$TMPDIR/left/file"; echo "$TMPDIR"')
        self.assertEqual(done.returncode, 1)
        self.assertIn("/left/file\n", done.stderr)
        self.assertFalse(Path(done.stdout.strip()).exists())

    def test_the_commands_own_failure_stays_its_result(self) -> None:
        done = run('touch "$TMPDIR/left"; exit 7')
        self.assertEqual((done.returncode, done.stderr), (7, ""))


if __name__ == "__main__":
    unittest.main()
