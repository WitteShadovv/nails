"""Checks of the flow cells that pass on something they do not find: each must
fail when nothing was there to look in."""

from __future__ import annotations

import subprocess
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from nails_kexec import atimes, flow

#: What the kernel says of the decoy's root in a cold boot, and before it where
#: the last power-off left the root's journal behind.
MOUNTED = "[    2.6] EXT4-fs (vda2): mounted filesystem 4b455843 r/w\n"
RECOVERED = "[    2.5] EXT4-fs (vda2): recovery complete\n"


class Unscoped(unittest.TestCase):
    def failures(self, pgrep: int) -> list[str]:
        """What :func:`flow._unscoped` finds when ``pgrep`` ends with this."""

        def execute(command: str) -> tuple[int, str]:
            if command.startswith("pgrep"):
                return pgrep, ""
            if "activate" in command:
                return 1, "refused: backdoor.service (unit)\n"
            return 0, ""

        machine = mock.Mock(execute=execute)
        machine.succeed.return_value = "0\n"
        return flow._unscoped(machine)

    def test_only_a_look_that_found_none_says_that_no_guard_runs(self) -> None:
        self.assertEqual(self.failures(1), [])
        for status in (0, 2, 3, 127):
            with self.subTest(status=status):
                [failure] = self.failures(status)
                self.assertIn("started a guard, or pgrep failed", failure)


class PanicRestart(unittest.TestCase):
    def test_a_guest_that_still_runs_may_still_write_its_dump(self) -> None:
        clock = iter(range(1000))
        with (
            mock.patch.object(flow.time, "sleep"),
            mock.patch.object(flow.time, "monotonic", lambda: next(clock)),
        ):
            qmp = mock.Mock()
            running = {"status": "running"}
            qmp.send.side_effect = [running, None, running, {"status": "shutdown"}]
            flow._wait_for_restart(qmp)
            self.assertEqual(qmp.send.call_count, 4)
            qmp = mock.Mock()
            qmp.send.return_value = running
            with self.assertRaisesRegex(flow.FlowError, "still ran 20 s after"):
                flow._wait_for_restart(qmp)

    def test_a_crash_whose_guest_still_runs_fails(self) -> None:
        for status, failed in (("shutdown", 0), ("running", 1)):
            boot = mock.Mock()
            boot.qmp.send.return_value = {"status": status}
            boot.machine.execute.return_value = 0, ""
            judged = mock.Mock(findings=[], errors=[])
            clock = iter(range(1000))
            with (
                self.subTest(status=status),
                mock.patch.multiple(
                    flow,
                    _boot=mock.Mock(return_value=boot),
                    _open=mock.DEFAULT,
                    _quit=mock.DEFAULT,
                    _scan=mock.DEFAULT,
                    _settings=mock.DEFAULT,
                    judge_switch=mock.Mock(return_value=[]),
                ),
                mock.patch.object(flow.time, "sleep"),
                mock.patch.object(flow.time, "monotonic", lambda _c=clock: next(_c)),
                mock.patch.object(flow.verdict, "judge_crash", return_value=judged),
                mock.patch.object(flow.verdict, "report"),
            ):
                made: Any = mock.Mock()
                failures = flow._crash_row(
                    made, made, None, Path(), made, "crash", False
                )
                self.assertEqual(len(failures), failed)
                self.assertEqual("still ran 20 s" in "".join(failures), bool(failed))


class ColdBoot(unittest.TestCase):
    def failures(self, dmesg: str) -> list[str]:
        """What :func:`flow._cold_boot` finds where ``dmesg`` is the command."""

        def succeed(command: str) -> str:
            script = f"set -euo pipefail; dmesg() {{ {dmesg}; }}; {command}"
            done = subprocess.run(
                ["bash", "-c", script], capture_output=True, text=True, check=True
            )
            return done.stdout

        machine = mock.Mock(succeed=succeed)
        made: Any = mock.Mock()
        with (
            mock.patch.object(flow, "start_command"),
            mock.patch.object(flow, "whole", return_value=machine),
            mock.patch.object(flow, "Limit"),
        ):
            return flow._cold_boot(made, made, made, Path())

    def test_a_recovered_journal_fails_and_a_clean_one_does_not(self) -> None:
        self.assertEqual(self.failures(f"printf %s '{MOUNTED}'"), [])
        [failure] = self.failures(f"printf %s '{RECOVERED}{MOUNTED}'")
        self.assertIn("recovered its root's journal", failure)

    def test_a_kernel_log_without_the_root_s_mount_is_no_clean_boot(self) -> None:
        for dmesg in (":", "return 1", "echo dmesg: read failed >&2; return 1"):
            with (
                self.subTest(dmesg=dmesg),
                self.assertRaises(subprocess.CalledProcessError),
            ):
                self.failures(dmesg)
        [failure] = self.failures(f"printf %s '{RECOVERED}'")
        self.assertIn("does not show the root's mount", failure)


class SessionTimes(unittest.TestCase):
    #: What each run of a power-off and of a session stamps: the listener saw
    #: the card go in the session's.
    OFF = {atimes.PROBE, "/a"}
    SESSION = {atimes.PROBE, atimes.GONE}

    def failures(self, *stamps: set[str]) -> list[str]:
        """What :func:`flow._session_times` finds when the first run, an
        ordinary power-off, the session and the later power-offs stamp these."""
        runs = iter(stamps)
        made: Any = mock.Mock(cell="kexec-flow-p1")
        with (
            mock.patch.object(flow, "_times_after", lambda *_: (next(runs), {})),
            mock.patch.object(flow.atimes, "judge_logins", return_value=[]),
        ):
            return flow._session_times(made, made, None, Path(), lambda _: None)

    def test_what_every_power_off_stamps_and_the_session_does_not_fails(self) -> None:
        self.assertEqual(self.failures(self.OFF, self.SESSION | {"/a"}), [])
        [failure] = self.failures(self.OFF, self.SESSION, self.OFF, self.OFF)
        self.assertIn("a whole session leaves out 1 access times: /a", failure)

    def test_a_drive_read_blind_does_not_excuse_the_session(self) -> None:
        [failure] = self.failures(self.OFF, self.SESSION, set())
        self.assertIn("atimes-off-1: the drive does not show the probe", failure)


if __name__ == "__main__":
    unittest.main()
