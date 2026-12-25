"""The hold of the decoy's shutdown: its answer, and what follows it."""

from __future__ import annotations

import os
import pty
import re
import select
import subprocess
import tempfile
import time
import tty
import unittest
from pathlib import Path

from nails_kexec import flow

DECOY = Path(__file__).resolve().parents[2] / "flow-decoy.nix"
START = "[    0.000000] Linux version 6.12.122 (nixbld@localhost)"
KEXEC = "[  107.125616] kexec_core: Starting new kernel"
#: The end of kexec-flow-h1's entry in run 51755553728: the hook lost the
#: release, and systemd-shutdown ended it after 90 s.
LOST = (
    f"{START}\n[   17.031756] kexec-flow: held\n"
    + f"{flow.HOLD}\n{flow.RELEASE}\n"
    + f"{flow.HOLD}\n" * 89
    + "[  107.029333] systemd-shutdown[1]: Successfully changed into root pivot.\n"
    + f"{KEXEC}\n[    1.736278] systemd-modules-load[191]: Using 2 probe threads\n"
)
#: The same entry with the release taken, as the other runs show it.
TAKEN = LOST.replace(f"{flow.HOLD}\n" * 89, f"{flow.RELEASED}\n")


class FromTheHoldTest(unittest.TestCase):
    def judged(self, console: str) -> tuple[list[str], list[str]]:
        said: list[str] = []
        return flow._from_the_hold(console, said.append, "x:"), said

    def test_the_decoy_s_own_start_is_not_the_session_s(self) -> None:
        self.assertEqual(self.judged(TAKEN), ([], []))

    def test_a_lost_release_is_named_and_the_console_logged(self) -> None:
        failures, said = self.judged(LOST)
        self.assertEqual(len(failures), 1)
        self.assertIn("the decoy did not take the release", failures[0])
        self.assertEqual(
            said[:3],
            [
                f"x: the entry's console: {flow.HOLD}",
                f"x: the entry's console: {flow.RELEASE}",
                f"x: the entry's console: {flow.HOLD} (89 times)",
            ],
        )
        self.assertIn(f"x: the entry's console: {KEXEC}", said)

    def test_a_session_on_the_serial_line_fails_with_and_without_the_mark(self) -> None:
        for text, count in ((TAKEN, 1), (LOST, 2)):
            for shown in (START, "nails-init: stop 23"):
                with self.subTest(count=count, shown=shown):
                    more = "\n".join(f"line {i}" for i in range(500))
                    leak = text.replace(KEXEC, f"{KEXEC}\n{more}\n{shown}\n{more}")
                    failures, said = self.judged(leak)
                    self.assertEqual(len(failures), count)
                    self.assertIn("reached the serial line", failures[-1])
                    self.assertIn(f"x: the entry's console: {shown}", said)
                    self.assertLess(len(said), 700)

    def test_a_console_without_the_hold_is_not_judged_as_a_leak(self) -> None:
        failures, _ = self.judged(f"{START}\n")
        self.assertEqual(len(failures), 1)
        self.assertIn(f"shows no {flow.HOLD!r}", failures[0])


class HookTest(unittest.TestCase):
    def test_an_answer_is_kept_when_the_hook_s_second_ends_in_it(self) -> None:
        """The hook as the decoy runs it, on a terminal that hands on each byte
        at once, so that the answer can stand on both sides of a second."""
        text = DECOY.read_text(encoding="utf-8")
        found = re.search(r'"kexec-hold" \'\'\n(.*?)\n  \'\';', text, re.DOTALL)
        assert found is not None
        script = re.sub(r"\$\{pkgs\.[\w-]+\}/bin/", "", found[1])
        host, guest = pty.openpty()
        self.addCleanup(os.close, host)
        self.addCleanup(os.close, guest)
        tty.setraw(guest)
        script = script.replace("/dev/ttyS0", os.ttyname(guest))
        script = script.replace("/dev/kmsg", "/dev/null")
        with tempfile.NamedTemporaryFile("w", suffix=".sh") as file:
            file.write(script)
            file.flush()
            hook = subprocess.Popen(
                ["bash", file.name, "kexec"], stderr=subprocess.DEVNULL
            )
            self.addCleanup(hook.wait)
            self.addCleanup(hook.kill)
            shown = self.until(host, "", flow.HOLD)
            os.write(host, flow.RELEASE[:9].encode())
            shown = self.until(host, shown, f"{flow.HOLD}\n" * 2)
            os.write(host, f"{flow.RELEASE[9:]}\n".encode())
            self.until(host, shown, flow.RELEASED)
            self.assertEqual(hook.wait(10), 0)

    def until(self, host: int, shown: str, words: str) -> str:
        """What the hook wrote, once it holds ``words``."""
        end = time.monotonic() + 10
        while words not in shown:
            left = max(0.0, end - time.monotonic())
            if not select.select([host], [], [], left)[0]:
                self.fail(f"no {words!r} within 10 s: {shown!r}")
            shown += os.read(host, 4096).decode()
        return shown


if __name__ == "__main__":
    unittest.main()
