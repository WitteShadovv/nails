"""Host-side tests for the whole-root session helpers.

A fake machine stands in for the driver's node: its console log is a list the
test appends to, so following a soft-reboot is exercised without a VM.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from nails_e2e import session

#: A line the kernel printed on the console of a passing switch: PID 1 logs
#: through the kernel once the journal stops.
KERNEL_LINE = "[   13.394631] systemd[1]: Stopping Journal Service..."


class FakeMachine:
    """A node whose console prints ``lines`` once the trigger has run."""

    def __init__(self, lines: list[str], outputs: dict[str, str] | None = None) -> None:
        self.connected = True
        self.full_console_log: list[str] = ["boot"]
        self.pending = lines
        self.outputs = outputs or {}
        self.connects = 0
        self.starts = 0
        self.logged: list[str] = []
        self.process: Any = None
        self.qmp_client: Any = None

    def succeed(self, *commands: str, timeout: int | None = None) -> str:
        for prefix, out in self.outputs.items():
            if commands[0].startswith(prefix):
                return out
        if "uptime" in commands[0]:
            return "10.0"
        return ""

    def execute(
        self,
        command: str,
        check_return: bool = True,
        check_output: bool = True,
        timeout: int | None = 900,
    ) -> tuple[int, str]:
        if command.endswith("&"):
            self.full_console_log.extend(self.pending)
        return (0, "")

    def connect(self) -> None:
        self.connects += 1
        self.connected = True

    def log(self, msg: str) -> None:
        self.logged.append(msg)

    def wait_for_unit(
        self, unit: str, user: str | None = None, timeout: int = 900
    ) -> Any:
        return None

    def wait_for_shutdown(self) -> None:
        self.connected = False

    def start(self) -> None:
        self.starts += 1
        self.full_console_log = ["boot"]

    def get_console_log(self) -> str:
        return "\n".join(self.full_console_log)


class ShellMachine(FakeMachine):
    """A node that runs the trigger on this host the way the driver runs a
    command in the guest: through ``bash -c 'set -euo pipefail; ...'``,
    returning once its stdout is closed. A scratch file stands in for the
    serial console and a stand-in ``systemctl`` reports ``state``. The
    console then shows ``then`` (the switch, when one comes)."""

    def __init__(
        self, scratch: Path, state: str, then: list[str] | None = None
    ) -> None:
        super().__init__(then or [])
        self.console = scratch / "console"
        self.console.touch()
        self.asked = scratch / "systemctl-asked"
        bin_dir = scratch / "bin"
        bin_dir.mkdir()
        bash = shutil.which("bash")
        assert bash is not None, "the tests run bash"
        systemctl = bin_dir / "systemctl"
        # An absolute interpreter: the Nix build sandbox has no /usr/bin/env.
        systemctl.write_text(
            f'#!{bash}\necho "$*" >> {self.asked}\necho {state}\nexit 1\n',
            encoding="utf-8",
        )
        systemctl.chmod(0o755)
        self.env = dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}")

    def execute(
        self,
        command: str,
        check_return: bool = True,
        check_output: bool = True,
        timeout: int | None = 900,
    ) -> tuple[int, str]:
        if not command.endswith("&"):
            return (0, "")
        subprocess.run(
            ["bash", "-c", f"set -euo pipefail; {command}"],
            env=self.env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=60,
            check=False,
        )
        report = self.console.read_text(encoding="utf-8").splitlines()
        if not any(session.TRIGGER_EXIT_MARKER in line for line in report):
            raise AssertionError(
                f"the trigger left no report on the console: {command}"
            )
        self.full_console_log.extend(report)
        self.full_console_log.extend(self.pending)
        return (0, "")


class Polled(Exception):
    """The follower waited for another poll instead of deciding."""


class NoPolling:
    """The ``time`` module as the follower sees it: the clock is real, and a
    poll, which only a wait that goes on would make, ends the test."""

    monotonic = staticmethod(time.monotonic)

    @staticmethod
    def sleep(seconds: float) -> None:
        raise Polled(f"the follower polled again after {seconds} s")


class FollowSoftRebootTest(unittest.TestCase):
    def test_the_hold_line_after_the_backdoor_s_is_still_cut(self) -> None:
        # The test backdoor does not wait for the mark unit: on a forced
        # soft-reboot its line comes first, and the hold line after it.
        machine = FakeMachine(["Soft-rebooting.", "backdoor: connecting to host..."])
        polls: list[float] = []

        def poll(seconds: float) -> None:
            polls.append(seconds)
            if len(polls) == 1:
                machine.full_console_log.append("blkstat-mark hold")

        with (
            mock.patch.object(session.blockwrites, "before_switch", return_value=True),
            mock.patch.object(session.blockwrites, "watching", return_value=True),
            mock.patch.object(
                session.blockwrites, "paused_at_shutdown", return_value=False
            ),
            mock.patch.object(
                session.blockwrites, "at_hold", return_value=9
            ) as at_hold,
            mock.patch.object(session.blockwrites, "after_switch") as after_switch,
            mock.patch.object(session.time, "sleep", side_effect=poll),
        ):
            session.follow_soft_reboot(machine, "true", "forced", deadline_s=5)
        at_hold.assert_called_once()
        self.assertEqual(
            after_switch.call_args.args[3], 9, "the cut reaches the oracle"
        )
        self.assertEqual(len(polls), 1, "the wait ends once the hold line is cut")

    def test_reconnects_once_the_new_backdoor_announces_itself(self) -> None:
        machine = FakeMachine(
            ["Soft-rebooting.", "backdoor: connecting to host..."],
            {
                "systemctl show": "ShutdownStartTimestampMonotonic=1000000\n"
                "UserspaceTimestampMonotonic=2000000\nFinishTimestampMonotonic=9000000\n"
            },
        )
        timings = session.follow_soft_reboot(
            machine, "nails activate -y", "enter", deadline_s=5
        )
        self.assertEqual(machine.connects, 1)
        self.assertEqual(timings["shutdown_phase"], 1.0)
        self.assertEqual(timings["startup_phase"], 7.0)
        self.assertEqual(timings["grey_out"], 8.0)

    def test_a_switch_that_never_ends_says_what_pid1_waits_on(self) -> None:
        machine = FakeMachine(["Soft-rebooting."])
        with self.assertRaises(AssertionError) as raised:
            session.follow_soft_reboot(machine, "true", "leave", deadline_s=0)
        # Without QMP the report says so, and the failure stays the stall.
        failure = str(raised.exception)
        self.assertIn("leave: no backdoor 0 s after the soft-reboot (", failure)
        self.assertIn("QMP is not connected", failure)
        self.assertIn("what PID 1 waits on", machine.logged[-1])

    def test_a_userspace_in_emergency_mode_fails_at_once(self) -> None:
        machine = FakeMachine(
            ["Timed out waiting for device", "Reached target Emergency Mode"]
        )
        with self.assertRaises(AssertionError) as raised:
            session.follow_soft_reboot(machine, "true", "leave", deadline_s=5)
        self.assertIn("stuck", str(raised.exception))
        self.assertEqual(machine.connects, 0)

    def test_a_machine_that_stops_ends_the_wait_at_once(self) -> None:
        # An emergency that falls back to a power-off, or a kernel panic: QEMU
        # exits, and no backdoor will ever come.
        class Exited:
            def poll(self) -> int:
                return 0

        machine = FakeMachine(["reboot: Power down"])
        machine.process = Exited()
        with (
            mock.patch.object(session, "time", NoPolling),
            self.assertRaises(AssertionError) as raised,
        ):
            session.follow_soft_reboot(machine, "true", "emergency", deadline_s=600.0)
        self.assertEqual(
            str(raised.exception),
            "emergency: QEMU exited (status 0) before the new userspace came up",
        )
        self.assertIn("reboot: Power down", machine.logged[-1])
        self.assertFalse(machine.connected)
        self.assertEqual(machine.connects, 0)

    def test_a_running_machine_is_followed_into_its_switch(self) -> None:
        class Running:
            def poll(self) -> None:
                return None

        machine = FakeMachine(["Soft-rebooting.", "backdoor: connecting to host..."])
        machine.process = Running()
        session.follow_soft_reboot(machine, "true", "enter", deadline_s=5)
        self.assertEqual(machine.connects, 1)


    def test_an_announcement_cut_by_a_kernel_message_still_reconnects(self) -> None:
        # As a Fedora console showed it: an audit record in the middle of the
        # announcement, and another kernel line before its rest.
        machine = FakeMachine(
            [
                "Soft-rebooting.",
                f"connecting to ho{KERNEL_LINE}",
                "[   13.394700] audit: type=1334 audit(1795599944.300:1613): op=UNLOAD",
                "st...",
            ]
        )
        session.follow_soft_reboot(
            machine, "nails deactivate -y", "leave", deadline_s=5
        )
        self.assertEqual(machine.connects, 1)


class PowerOffTest(unittest.TestCase):
    def test_a_power_off_that_never_ends_says_what_pid1_waits_on(self) -> None:
        class Running:
            def wait(self, timeout: float) -> int:
                raise subprocess.TimeoutExpired("qemu", timeout)

        machine = FakeMachine([])
        machine.process = Running()
        with self.assertRaises(AssertionError) as raised:
            session.wait_for_power_off(machine, timeout=0)
        self.assertIn("did not power off within 0 s (", str(raised.exception))
        self.assertIn("what PID 1 waits on", machine.logged[-1])


class RealPowerOffTest(unittest.TestCase):
    """What a VM's last console says about how QEMU came to exit."""

    @staticmethod
    def stopped(lines: list[str]) -> FakeMachine:
        class Exited:
            def wait(self, timeout: float) -> int:
                return 0

        machine = FakeMachine([])
        machine.full_console_log.extend(lines)
        machine.process = Exited()
        return machine

    def test_the_kernels_power_down_line_proves_a_power_off(self) -> None:
        machine = self.stopped(
            [
                "[   41.2] systemd-shutdown[1]: Powering off.",
                "[   41.3] reboot: Power down",
            ]
        )
        session.wait_for_real_power_off(machine, timeout=5)
        self.assertFalse(machine.connected)

    def test_a_reboot_or_a_panic_is_no_power_off(self) -> None:
        for lines, cause in (
            (["[   12.0] reboot: Restarting system"], "the machine rebooted"),
            (
                ["[    9.1] Kernel panic - not syncing: Attempted to kill init!"],
                "the kernel panicked",
            ),
            # A panic on the way down, after the power-off was asked for.
            (
                [
                    "[   41.3] Kernel panic - not syncing: VFS",
                    "[   41.4] reboot: Power down",
                ],
                "the kernel panicked",
            ),
            (["[   41.2] systemd-shutdown[1]: Powering off."], "never said"),
        ):
            with self.subTest(cause=cause):
                machine = self.stopped(lines)
                with self.assertRaises(AssertionError) as raised:
                    session.wait_for_real_power_off(machine, timeout=5)
                self.assertIn("not from a power-off", str(raised.exception))
                self.assertIn(cause, str(raised.exception))

    def test_the_reader_thread_is_waited_for_bounded(self) -> None:
        machine = self.stopped(["[   41.3] reboot: Power down"])

        class Reader:
            def __init__(self) -> None:
                self.joined: list[float] = []

            def join(self, timeout: float) -> None:
                self.joined.append(timeout)

        reader = Reader()
        machine.serial_thread = reader  # type: ignore[attr-defined]
        session.wait_for_real_power_off(machine, timeout=5)
        self.assertEqual(reader.joined, [30])


class FollowPowerOffTest(unittest.TestCase):
    """A switch that is to power the machine off instead of switching."""

    class Exited:
        def poll(self) -> int:
            return 0

        def wait(self, timeout: float) -> int:
            return 0

    class Running:
        def poll(self) -> None:
            return None

        def wait(self, timeout: float) -> int:
            raise subprocess.TimeoutExpired("qemu", timeout)

    def test_a_switch_that_powers_off_is_followed_to_its_end(self) -> None:
        machine = FakeMachine(
            [
                "  !!  Forcibly powering off: job timed out",
                "[   71.3] reboot: Power down",
            ]
        )
        machine.process = self.Exited()
        with mock.patch.object(session, "time", NoPolling):
            timings = session.follow_power_off(machine, "nails activate -y", "hang-in")
        self.assertFalse(machine.connected)
        self.assertEqual(machine.connects, 0)
        self.assertEqual(timings["label"], "hang-in")
        self.assertGreaterEqual(timings["trigger_to_off"], 0.0)

    def test_an_ending_something_else_starts_is_followed_from_its_index(self) -> None:
        machine = FakeMachine([])
        # The watcher began the ending before the call: its lines are in the
        # log already, and nothing is run.
        index = len(machine.full_console_log)
        machine.full_console_log.extend(
            ["overlay-runtime-monitor: backend gone", "[   71.3] reboot: Power down"]
        )
        machine.process = self.Exited()
        with (
            mock.patch.object(session, "_start_trigger") as started,
            mock.patch.object(session, "time", NoPolling),
        ):
            session.follow_power_off(machine, None, "watcher", console_index=index)
        started.assert_not_called()
        self.assertFalse(machine.connected)

    def test_a_backdoor_before_the_index_is_not_a_switch(self) -> None:
        machine = FakeMachine(["[   71.3] reboot: Power down"])
        machine.full_console_log.append("backdoor: connecting to host...")
        machine.process = self.Exited()
        with mock.patch.object(session, "time", NoPolling):
            session.follow_power_off(machine, "nails deactivate -y", "deactivate")

    def test_a_switch_that_goes_through_fails_at_once(self) -> None:
        machine = FakeMachine(
            [
                "  !!  Forcibly soft-rebooting: job timed out",
                "backdoor: connecting to host...",
            ]
        )
        machine.process = self.Running()
        with (
            mock.patch.object(session, "time", NoPolling),
            self.assertRaises(AssertionError) as raised,
        ):
            session.follow_power_off(machine, "nails activate -y", "hang-in")
        self.assertEqual(
            str(raised.exception),
            "hang-in: the machine did not power off: it switched",
        )
        self.assertEqual(machine.connects, 0)

    def test_a_cut_announcement_fails_at_once(self) -> None:
        machine = FakeMachine([f"connecting to h{KERNEL_LINE}", "ost..."])
        machine.process = self.Running()
        with (
            mock.patch.object(session, "time", NoPolling),
            self.assertRaises(AssertionError) as raised,
        ):
            session.follow_power_off(machine, "nails activate -y", "hang-in")
        self.assertIn("it switched", str(raised.exception))

    def test_a_stuck_userspace_fails_at_once(self) -> None:
        machine = FakeMachine(["Reached target Emergency Mode"])
        machine.process = self.Running()
        with (
            mock.patch.object(session, "time", NoPolling),
            self.assertRaises(AssertionError) as raised,
        ):
            session.follow_power_off(machine, "true", "hang-back")
        self.assertIn("the new userspace is stuck", str(raised.exception))

    def test_a_failed_trigger_fails_at_once(self) -> None:
        machine = FakeMachine(["activation failed", "nails-trigger-exit=4 running"])
        machine.process = self.Running()
        with (
            mock.patch.object(session, "time", NoPolling),
            self.assertRaises(AssertionError) as raised,
        ):
            session.follow_power_off(machine, "nails activate -y", "hang-in")
        self.assertIn("the trigger failed (exit status 4", str(raised.exception))

    def test_a_reboot_instead_is_no_power_off(self) -> None:
        machine = FakeMachine(["[   12.0] reboot: Restarting system"])
        machine.process = self.Exited()
        with (
            mock.patch.object(session, "time", NoPolling),
            self.assertRaises(AssertionError) as raised,
        ):
            session.follow_power_off(machine, "true", "hang-in")
        self.assertIn("the machine rebooted", str(raised.exception))

    def test_a_switch_that_never_ends_says_what_pid1_waits_on(self) -> None:
        machine = FakeMachine(["Stopping hold-switch.service..."])
        machine.process = self.Running()
        with self.assertRaises(AssertionError) as raised:
            session.follow_power_off(machine, "true", "hang-in", deadline_s=0)
        failure = str(raised.exception)
        self.assertIn(
            "hang-in: neither a power-off nor a switch 0 s after the trigger (", failure
        )
        self.assertIn("QMP is not connected", failure)
        self.assertIn("what PID 1 waits on", machine.logged[-1])


class TriggerFailureTest(unittest.TestCase):
    def test_a_failed_trigger_stops_the_wait_at_once(self) -> None:
        machine = FakeMachine(["activation failed", "nails-trigger-exit=1"])
        with self.assertRaises(AssertionError) as raised:
            session.follow_soft_reboot(
                machine, "nails activate -y", "enter", deadline_s=5
            )
        self.assertIn("exit status 1", str(raised.exception))

    def test_a_zero_exit_is_not_a_failure(self) -> None:
        self.assertIsNone(session.trigger_failure(["nails-trigger-exit=0"]))

    def test_a_failure_while_the_system_runs_names_its_state(self) -> None:
        self.assertEqual(
            session.trigger_failure(["nails-trigger-exit=4 degraded"]),
            "exit status 4 while the system was degraded",
        )
        self.assertEqual(
            session.trigger_failure(["nails-trigger-exit=1"]),
            "exit status 1 while the system was in an unknown state",
        )

    def test_a_non_zero_exit_with_the_switch_enqueued_is_not_a_failure(self) -> None:
        # An activation with warnings exits 9, an emergency that left mounts
        # behind 7, both with the switch already under way.
        self.assertIsNone(session.trigger_failure(["nails-trigger-exit=9 stopping"]))
        self.assertIsNone(session.trigger_failure(["nails-trigger-exit=7 stopping"]))

    def test_a_report_cut_by_a_kernel_message_decides_nothing(self) -> None:
        # The kernel writes its lines to the serial port between the pieces
        # of a line that a process sends there, as the console of a passing
        # switch shows.
        for cut in (
            [f"nails-trigger-exit={KERNEL_LINE}", "0"],
            [f"nails-trigger-exit=9 stopp{KERNEL_LINE}", "ing"],
            [f"nails-trigger-exit=1{KERNEL_LINE}", "43 stopping"],
            [f"nails-trigger-exit=4 {KERNEL_LINE}", "stopping"],
        ):
            with self.subTest(cut=cut):
                self.assertIsNone(session.trigger_failure(cut))

    def test_a_whole_state_before_a_kernel_message_still_counts(self) -> None:
        self.assertEqual(
            session.trigger_failure([f"nails-trigger-exit=4 running{KERNEL_LINE}"]),
            "exit status 4 while the system was running",
        )

    def test_the_command_line_of_the_report_is_no_failure(self) -> None:
        self.assertIsNone(
            session.trigger_failure(
                ['echo "nails-trigger-exit=$status $state" > /dev/ttyS0) &']
            )
        )

    def test_a_cut_report_does_not_end_a_passing_switch(self) -> None:
        machine = FakeMachine(
            [
                f"nails-trigger-exit={KERNEL_LINE}",
                "0",
                "backdoor: connecting to host...",
            ]
        )
        session.follow_soft_reboot(
            machine, "nails deactivate -y", "leave", deadline_s=5
        )
        self.assertEqual(machine.connects, 1)


class TriggerReportTest(unittest.TestCase):
    """The report the real shell leaves when the trigger returns, under the
    driver's ``set -euo pipefail``, and what the follower makes of it."""

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        console = mock.patch.object(
            session, "SERIAL_CONSOLE", str(self.scratch / "console")
        )
        console.start()
        self.addCleanup(console.stop)

    def test_a_failed_activation_ends_a_1200_s_wait_at_once(self) -> None:
        # The deadline of the tests that copy a whole NixOS closure.
        machine = ShellMachine(self.scratch, "running")
        started = time.monotonic()
        with (
            mock.patch.object(session, "time", NoPolling),
            self.assertRaises(AssertionError) as raised,
        ):
            session.follow_soft_reboot(machine, "exit 4", "activate", deadline_s=1200.0)
        elapsed = time.monotonic() - started
        self.assertEqual(
            str(raised.exception),
            "activate: the trigger failed (exit status 4 while the system was "
            "running) and never soft-rebooted",
        )
        self.assertIn("nails-trigger-exit=4 running", machine.full_console_log)
        self.assertLess(elapsed, 10.0)
        asked = machine.asked.read_text(encoding="utf-8")
        self.assertEqual(asked, "is-system-running\n")
        self.assertEqual(machine.connects, 0)

    def test_an_activation_with_warnings_is_followed_into_its_switch(self) -> None:
        machine = ShellMachine(
            self.scratch, "stopping", then=["backdoor: connecting to host..."]
        )
        session.follow_soft_reboot(machine, "exit 9", "activate", deadline_s=5)
        self.assertIn("nails-trigger-exit=9 stopping", machine.full_console_log)
        self.assertEqual(machine.connects, 1)

    def test_a_trigger_that_exits_0_does_not_ask_the_service_manager(self) -> None:
        machine = ShellMachine(
            self.scratch, "running", then=["backdoor: connecting to host..."]
        )
        session.follow_soft_reboot(machine, "true", "deactivate", deadline_s=5)
        reports = [
            line.strip()
            for line in machine.full_console_log
            if session.TRIGGER_EXIT_MARKER in line
        ]
        self.assertEqual(reports, ["nails-trigger-exit=0"])
        self.assertFalse(machine.asked.exists())
        self.assertEqual(machine.connects, 1)

    def test_the_trigger_stops_at_its_first_failing_command(self) -> None:
        # As every command the driver runs: the trigger keeps errexit.
        machine = ShellMachine(self.scratch, "running")
        with (
            mock.patch.object(session, "time", NoPolling),
            self.assertRaises(AssertionError) as raised,
        ):
            session.follow_soft_reboot(machine, "false; true", "activate")
        self.assertIn(
            "(exit status 1 while the system was running)", str(raised.exception)
        )


class BootDecoyTest(unittest.TestCase):
    """The cold boot of the decoy after a session's power-off."""

    class Booted(FakeMachine):
        def __init__(self, mapper_open: bool, root: str = "ext4") -> None:
            super().__init__([], {"findmnt -no FSTYPE /": root})
            self.mapper_open = mapper_open
            self.commands: list[str] = []

        def succeed(self, *commands: str, timeout: int | None = None) -> str:
            self.commands.append(commands[0])
            return super().succeed(*commands, timeout=timeout)

        def execute(
            self,
            command: str,
            check_return: bool = True,
            check_output: bool = True,
            timeout: int | None = 900,
        ) -> tuple[int, str]:
            if command.startswith("test -e /dev/mapper/"):
                return (0 if self.mapper_open else 1, "")
            return super().execute(command, check_return, check_output, timeout)

    def test_the_machine_starts_again_on_the_plain_decoy(self) -> None:
        machine = self.Booted(mapper_open=False)
        session.boot_decoy(machine)
        self.assertEqual(machine.starts, 1)
        self.assertIn("test ! -e /run/overlay-runtime", machine.commands)

    def test_an_open_mapping_after_the_boot_fails(self) -> None:
        machine = self.Booted(mapper_open=True)
        with self.assertRaises(AssertionError) as raised:
            session.boot_decoy(machine)
        self.assertIn("hidden mapping is open", str(raised.exception))

    def test_an_overlay_root_after_the_boot_fails(self) -> None:
        machine = self.Booted(mapper_open=False, root="overlay")
        with self.assertRaises(AssertionError):
            session.boot_decoy(machine)


class PureHelpersTest(unittest.TestCase):
    def test_pid1_timestamps_are_read_in_seconds(self) -> None:
        values = session.parse_pid1_timestamps("A=1500000\nB=\nC=x\n")
        self.assertEqual(values, {"A": 1.5})

    def test_uncut_lines_put_a_cut_line_together_and_keep_the_kernels(self) -> None:
        kernel = "[    7.5] audit: type=1130"
        self.assertEqual(
            session.uncut_lines(
                [
                    KERNEL_LINE,
                    f"connecting{KERNEL_LINE}",
                    f" to ho{kernel}",
                    kernel,
                    "st...",
                ]
            ),
            [KERNEL_LINE, KERNEL_LINE, kernel, kernel, "connecting to host..."],
        )
        # A rest that has not arrived yet: the start stays a line of its own.
        self.assertEqual(
            session.uncut_lines([f"connecting to ho{KERNEL_LINE}"]),
            [KERNEL_LINE, "connecting to ho"],
        )
        self.assertFalse(session.backdoor_announced([f"connecting to ho{KERNEL_LINE}"]))
        self.assertEqual(session.uncut_lines(["a", "", "b"]), ["a", "", "b"])

    def test_stuck_lines_name_the_markers_only(self) -> None:
        self.assertEqual(
            session.stuck_lines(["ok", "Freezing execution.", "fine"]),
            ["Freezing execution."],
        )

    def test_carried_residue_is_what_was_not_there_before(self) -> None:
        machine = FakeMachine([], {"find /run": "/run/a\n/run/b\n/run/nextroot\n"})
        residue = session.carried_run_residue(machine, {"/run/a"}, "100")
        # The folder the switch left counts too: a boot never has one.
        self.assertEqual(residue, ["/run/b", "/run/nextroot"])

    def test_the_store_mounted_from_the_initrd_is_no_leftover(self) -> None:
        store = (
            "ro,nosuid,nodev,relatime,lowerdir=/sysroot/nix/.ro-store,"
            "upperdir=/sysroot/nix/.rw-store/upper,"
            "workdir=/sysroot/nix/.rw-store/work,uuid=on"
        )
        self.assertEqual(session.leftover_overlays(f"/nix/store {store}\n"), [])

    def test_the_stacked_vm_store_is_no_leftover_but_a_hidden_overlay_is(self) -> None:
        store = (
            "rw,lowerdir=/nix/.ro-store,upperdir=/nix/.rw-store/upper,"
            "workdir=/nix/.rw-store/work"
        )
        hidden = (
            "/srv/data rw,lowerdir=/run/overlay-runtime/lower-1,"
            "upperdir=/mnt/data/root/mounts/srv-data/upper"
        )
        lines = f"/nix/store {store}\n/nix/store {store}\n{hidden}\n"
        self.assertEqual(
            session.leftover_overlays(lines),
            [hidden],
        )
        self.assertEqual(session.leftover_overlays(""), [])


if __name__ == "__main__":
    unittest.main()
