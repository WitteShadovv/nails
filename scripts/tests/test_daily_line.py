# SPDX-FileCopyrightText: 2025-2026 WitteShadovv
# SPDX-License-Identifier: GPL-3.0-or-later
"""The line that opens the volume each day, as docs/kexec-preview.md prints it.

The script is cut out of the page and run in ``sh``, ``bash`` and, where it
is installed, ``dash``, with stand-ins for the tools: no device, no mount and
no root. The stand-ins keep the state in files: ``mapper/data`` is the open
volume, ``mounted`` its mount in the line's own namespace and ``elsewhere``
the desktop's.
"""

import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

PAGE = Path(__file__).resolve().parents[2] / "docs" / "kexec-preview.md"
SHELLS = [shell for shell in ("sh", "bash", "dash") if shutil.which(shell)]

TOOLS = {
    "cryptsetup": """case "$1" in
open) [ ! -e "$T/fail-open" ] || exit 1
  [ ! -e "$T/mapper/data" ] || { echo "Device data already exists." >&2; exit 5; }
  : > "$T/mapper/data" ;;
close) [ ! -e "$T/mounted" ] && [ ! -e "$T/elsewhere" ] ||
    { echo "Device data is still in use." >&2; exit 5; }
  rm "$T/mapper/data" ;;
esac""",
    "mount": '[ ! -e "$T/fail-mount" ] || exit 32\n: > "$T/mounted"',
    "umount": 'rm "$T/mounted"',
    "mountpoint": '[ -e "$T/mounted" ]',
    "findmnt": '[ ! -e "$T/elsewhere" ] || echo "/media/u/data"',
}

# What `activate` does: refuse, close the volume itself, or wait for a signal.
REFUSES = "exit 1"
CLOSES = 'rm "$T/mounted" "$T/mapper/data"'
WAITS = ': > "$T/waiting"\nexec sleep 60'


def script() -> str:
    """The text between the quotes of the page's `sh -c '...'`."""
    found = re.findall(
        r"^sudo unshare [^\n]*? sh -c '(.*?)'$", PAGE.read_text(), re.S | re.M
    )
    if len(found) != 1:
        raise AssertionError(f"{len(found)} daily lines in {PAGE.name}")
    return str(found[0])


def default_signals() -> None:
    """A terminal's shell starts so; a trap cannot undo an ignore it inherits."""
    for number in (signal.SIGINT, signal.SIGHUP, signal.SIGQUIT):
        signal.signal(number, signal.SIG_DFL)


class DailyLine(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)

    def start(self, shell: str, activate: str, *marks: str) -> "subprocess.Popen[str]":
        shutil.rmtree(self.dir)
        for name in ("bin", "mapper", "run/data"):
            (self.dir / name).mkdir(parents=True)
        for mark in marks:
            (self.dir / mark).touch()
        tools = {f"bin/{name}": text for name, text in TOOLS.items()}
        for name, text in {**tools, "run/data/nails": activate}.items():
            path = self.dir / name
            path.write_text(f"#!/bin/sh\n{text}\n")
            path.chmod(0o755)
        text = script().replace("/run/data", f"{self.dir}/run/data")
        text = text.replace("[ ! -e /dev/mapper/", f"[ ! -e {self.dir}/mapper/")
        env = {
            **os.environ,
            "T": str(self.dir),
            "PATH": f"{self.dir}/bin:{os.environ['PATH']}",
        }
        return subprocess.Popen(
            [shell, "-c", text],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
            preexec_fn=default_signals,
        )

    def start_waiting(self, shell: str) -> "subprocess.Popen[str]":
        line = self.start(shell, WAITS)
        until = time.monotonic() + 30
        while not (self.dir / "waiting").exists():
            self.assertLess(time.monotonic(), until, "activate did not start")
            time.sleep(0.01)
        return line

    def end(self, line: "subprocess.Popen[str]") -> str:
        try:
            return line.communicate(timeout=30)[0]
        except subprocess.TimeoutExpired:
            os.killpg(line.pid, signal.SIGKILL)
            line.communicate()
            raise

    def is_open(self) -> bool:
        return (self.dir / "mapper/data").exists()

    def test_a_refusal_closes_the_volume_without_a_word(self) -> None:
        for shell in SHELLS:
            with self.subTest(shell):
                self.assertEqual(self.end(self.start(shell, REFUSES)), "")
                self.assertFalse(self.is_open())
                self.assertFalse((self.dir / "mounted").exists())

    def test_a_failed_open_or_mount_leaves_nothing_open(self) -> None:
        for shell in SHELLS:
            for mark in ("fail-open", "fail-mount"):
                with self.subTest(shell, mark=mark):
                    self.assertEqual(self.end(self.start(shell, REFUSES, mark)), "")
                    self.assertFalse(self.is_open())

    def test_a_volume_that_activate_closed_is_left_alone(self) -> None:
        for shell in SHELLS:
            with self.subTest(shell):
                self.assertEqual(self.end(self.start(shell, CLOSES)), "")

    def test_a_volume_that_does_not_close_is_said_to_be_open(self) -> None:
        for shell in SHELLS:
            with self.subTest(shell):
                said = self.end(self.start(shell, REFUSES, "elsewhere"))
                self.assertTrue(self.is_open())
                for part in (
                    "Device data is still in use.",
                    "/media/u/data",
                    "STILL OPEN",
                    "sudo umount -A /dev/mapper/data",
                    "sudo cryptsetup close data",
                ):
                    self.assertIn(part, said)

    def test_an_interrupt_or_a_closed_terminal_still_closes_the_volume(self) -> None:
        for shell in SHELLS:
            for number in (signal.SIGINT, signal.SIGHUP):
                with self.subTest(shell, signal=number.name):
                    line = self.start_waiting(shell)
                    os.killpg(line.pid, number)
                    self.end(line)
                    self.assertFalse(self.is_open())
                    self.assertFalse((self.dir / "mounted").exists())

    def test_the_quit_key_ends_nothing_and_the_interrupt_key_still_closes(self) -> None:
        for shell in SHELLS:
            with self.subTest(shell):
                line = self.start_waiting(shell)
                os.killpg(line.pid, signal.SIGQUIT)
                time.sleep(0.2)
                self.assertIsNone(line.poll(), "the quit key ended the shell")
                self.assertTrue(self.is_open(), "the quit key ended activate")
                os.killpg(line.pid, signal.SIGINT)
                self.end(line)
                self.assertFalse(self.is_open())


if __name__ == "__main__":
    unittest.main()
