"""What the update cell sends to its machine."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from nails_kexec import flow, update_cell


class Shell:
    """The driver's shell, on this machine."""

    def execute(self, command: str) -> tuple[int, str]:
        line = ["bash", "-c", f"set -euo pipefail; {command}"]
        ran = subprocess.run(line, capture_output=True, text=True, check=False)
        return ran.returncode, ran.stdout

    def succeed(self, command: str) -> str:
        status, output = self.execute(command)
        if status != 0:
            raise AssertionError(command)
        return output


class SendTest(unittest.TestCase):
    def test_a_file_larger_than_one_argument_arrives_whole(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "file"
            target.write_text("before")
            for size in (0, 1, 3 * update_cell.PIECE + 7):
                data = os.urandom(size)
                update_cell._send(Shell(), data, str(target))
                self.assertEqual(target.read_bytes(), data)

    def test_a_piece_that_fails_is_said(self) -> None:
        class Full(Shell):
            def execute(self, command: str) -> tuple[int, str]:
                return (1, "no space") if "base64" in command else (0, "")

        with self.assertRaisesRegex(flow.FlowError, "no space"):
            update_cell._send(Full(), b"x", "/dev/null")


if __name__ == "__main__":
    unittest.main()
