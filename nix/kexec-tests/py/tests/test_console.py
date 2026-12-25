"""Lines of the guest that kernel messages split on the serial console."""

from __future__ import annotations

import re
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from nails_kexec import attacks, cells, console, expiry, fence, flow, layout, verdict

LANE = cells.load(layout.load())
#: The kernel's last word.
OFF = "[   50.000002] reboot: Power down\n"
#: The end of kexec-fence-w10's console in a run on a hosted runner.
W10 = (
    "[    2.025920] rtc_cmos 00:03: alarms up to one day, y3k, 242 bytes nvram\n"
    "nails-init: stop[    2.032280] ACPI: PM: "
    "Preparing to enter system sleep state S5\n"
    " 23\n"
    "[    2.035958] reboot: Power down"
)
#: The same with two messages in the line.
TWO = (
    "nails-init: st[    2.032280] ACPI: PM: Preparing to enter system sleep state S5\n"
    "[    2.032300] kvm: exiting hardware virtualization\n"
    "op 23\n"
    "[    2.035958] reboot: Power down"
)
#: systemd-shutdown's line once every process has had its SIGTERM.
KILLED = "[   50.0] shutdown[1]: Sending SIGKILL to remaining processes...\n"


class Machine:
    """The driver's machine as far as a stop cell reads it."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.waited: list[str] = []

    def wait_for_console_text(self, text: str, timeout: Any) -> None:
        self.waited.append(text)
        if re.search(text, self.text) is None:
            raise TimeoutError(text)

    def get_console_log(self) -> str:
        return self.text

    def succeed(self, *commands: str) -> str:
        return "masked\n" if "LoadState" in commands[0] else ""

    def execute(self, *_: Any, **__: Any) -> tuple[int, str]:
        return 0, ""

    def log(self, _: str) -> None:
        pass


class Window:
    """A window whose guest powers off, or does not."""

    def __init__(self, off: bool = True) -> None:
        self.off = off
        self.waits: list[float] = []
        self.panic = False

    def cut(self, _qmp: Any, _phase: str) -> None:
        pass

    def wait_for_power_off(self, _qmp: Any, timeout: float) -> None:
        self.waits.append(timeout)
        if not self.off:
            raise TimeoutError(f"QEMU did not pause at a power-off in {timeout} s")

    def stop_at_panic(self, _qmp: Any) -> None:
        self.panic = True


class NoSleep(unittest.TestCase):
    def setUp(self) -> None:
        patch = mock.patch.object(console.time, "sleep")
        patch.start()
        self.addCleanup(patch.stop)


class UnsplicedTest(unittest.TestCase):
    def test_a_split_line_reads_whole_and_the_messages_follow_it(self) -> None:
        self.assertEqual(
            console.unspliced(W10).split("\n")[1:],
            [
                "nails-init: stop 23",
                "[    2.032280] ACPI: PM: Preparing to enter system sleep state S5",
                "[    2.035958] reboot: Power down",
            ],
        )
        self.assertEqual(
            console.unspliced(TWO).split("\n")[0:3],
            [
                "nails-init: stop 23",
                "[    2.032280] ACPI: PM: Preparing to enter system sleep state S5",
                "[    2.032300] kvm: exiting hardware virtualization",
            ],
        )

    def test_a_message_right_after_the_number_is_no_part_of_it(self) -> None:
        # The log's last line has no line end.
        for end in ("", "\n\n", "\n"):
            with self.subTest(end=end):
                text = f"nails-init: stop 23[    2.035958] reboot: Power down{end}"
                self.assertEqual(fence.stop_of(console.unspliced(text)), "23")

    def test_nothing_is_left_out(self) -> None:
        for text in (W10, TWO, "", "a\n", "a[    1.000000] b", "\n\na\nb\n"):
            with self.subTest(text=text):
                self.assertEqual(
                    sorted(console.unspliced(text).replace("\n", "")),
                    sorted(text.replace("\n", "")),
                )
        whole = "[    1.000000] a\nnails-init: stop 23\n[    1.000001] b\n"
        self.assertEqual(console.unspliced(whole), whole)


class LateMachine(Machine):
    """A machine whose last lines reach the driver after ``looks`` looks."""

    def __init__(self, text: str, looks: int) -> None:
        super().__init__(text)
        self.looks = looks

    def get_console_log(self) -> str:
        self.looks -= 1
        return self.text if self.looks < 0 else self.text.split("\n")[0]


class AfterPowerOffTest(NoSleep):
    def test_the_last_lines_are_waited_for(self) -> None:
        for looks in (0, 1, 60):
            with self.subTest(looks=looks):
                text = console.after_power_off(LateMachine(W10, looks))
                self.assertEqual(fence.stop_of(text), "23")

    def test_a_console_without_the_kernels_last_word_is_read_in_the_end(self) -> None:
        text = console.after_power_off(LateMachine("a\nnails-init: stop 23\n", 3))
        self.assertEqual(fence.stop_of(text), "23")
        late = LateMachine(W10, 1000)
        with mock.patch.object(late, "log") as log:
            self.assertIsNone(fence.stop_of(console.after_power_off(late)))
        self.assertIn("no last word of the kernel", log.call_args.args[0])

    def test_a_console_without_its_end_shows_no_absence(self) -> None:
        text = console.after_power_off(LateMachine(W10, 60), whole=True)
        self.assertEqual(fence.stop_of(text), "23")
        with self.assertRaisesRegex(console.CutError, "lacks the kernel's last word"):
            console.after_power_off(LateMachine(W10, 1000), whole=True)
        # An earlier end does not count for what came after ``start``.
        with self.assertRaises(console.CutError):
            console.after_power_off(Machine(W10 + "\nmore"), len(W10), whole=True)


class StopTest(NoSleep):
    def stop(
        self, text: str, name: str = "kexec-fence-w10", off: bool = True
    ) -> tuple[list[str], Machine, Window]:
        machine, window, run = Machine(text), Window(off), fence.Run()
        typed: Any = window
        fence._stop(machine, typed, None, LANE.cells[name], run)
        return run.failures, machine, window

    def test_a_stop_line_that_a_kernel_message_split_is_read(self) -> None:
        for text in (W10, TWO, "nails-init: stop 23\n[    2.0] reboot: Power down"):
            with self.subTest(text=text):
                failures, machine, window = self.stop(text)
                self.assertEqual(failures, [])
                self.assertEqual(machine.waited, [])
                self.assertEqual(window.waits, [600.0])

    def test_another_stop_or_none_fails(self) -> None:
        failures, _, _ = self.stop(W10.replace(" 23", " 22"))
        self.assertEqual(failures, ["nails-init stopped with 22, not stop 23"])
        failures, _, _ = self.stop("[    2.035958] reboot: Power down")
        self.assertEqual(failures, ["nails-init stopped with no stop, not stop 23"])

    def test_a_guest_that_never_stops_fails_and_says_so(self) -> None:
        for text, said in (
            ("[    1.0] Run /init as init process\n", "None"),
            ("nails-init: switch_root\n", "'nails-init: switch_root'"),
        ):
            with (
                self.subTest(said=said),
                self.assertRaisesRegex(
                    fence.CellError,
                    "no power-off within 600 s .* must stop with stop 23: "
                    f"its last line is {said}",
                ),
            ):
                self.stop(text, off=False)

    def test_nails_init_s_split_line_counts_in_a_cell_without_init(self) -> None:
        name = next(n for n, c in LANE.cells.items() if c.end == verdict.PANIC)
        panic = f"[    2.0] {fence.NO_INIT} on unknown-block(0,0)\n"
        failures, _, window = self.stop(panic, name)
        self.assertEqual((failures, window.panic), ([], True))
        # Its line may be lost, but then the kernel panics for another reason.
        [failure] = self.stop(
            "[    2.0] Kernel panic - not syncing: Attempted to kill init!\n", name
        )[0]
        self.assertIn("not the one of a kernel that found no /init", failure)
        split = "nails-init: st[    2.032280] ACPI: a\nop 3\n"
        failures, _, _ = self.stop(split + panic, name)
        self.assertEqual(
            failures, ["nails-init ran, in a cell whose initrd has no /init"]
        )

        # The driver's log may lag behind what the wait has seen.
        with (
            mock.patch.object(Machine, "wait_for_console_text"),
            self.assertRaises(console.CutError),
        ):
            self.stop("[    1.0] Run /init as init process\n", name)

    def test_an_alarm_whose_line_is_lost_is_not_an_alarm_that_did_not_come(
        self,
    ) -> None:
        for name in ("systemd-shutdown", "shutdown"):
            ended = f"[   50.0] {name}[1]: Sending SIGKILL to remaining processes...\n"
            self.assertEqual(fence.no_alarm(Machine(ended + OFF), "a session"), [])
        [failure] = fence.no_alarm(Machine(OFF), "a session")
        self.assertIn("systemd did not end a session, so an alarm", failure)
        alarm = "nails-init: trip[   49.000001] a message\nwire 5\n"
        for direct in (False, True):
            self.assertEqual(
                fence.no_alarm(Machine(alarm + OFF), "a session", direct=direct),
                ["tripwire: alarms ['5'] in a session"],
            )
            with self.assertRaises(console.CutError):
                fence.no_alarm(Machine("a last word\n"), "a session", direct=direct)
        self.assertEqual(fence.no_alarm(Machine(OFF), "a session", direct=True), [])

    def test_a_failed_refence_must_power_off_by_itself(self) -> None:
        def ends(text: str, off: bool = True) -> list[str]:
            window: Any = Window(off)
            run = fence.Run()
            with mock.patch.object(fence.unplug, "run", return_value=True):
                self.assertTrue(fence._unplug(Machine(text), window, None, "fail", run))
            return run.failures

        self.assertEqual(ends(OFF), [])
        for name in ("systemd-shutdown", "shutdown"):
            systemd = f"[   49.0] {name}[1]: Syncing filesystems and block devices.\n"
            self.assertEqual(
                ends(systemd + OFF),
                ["unplug: systemd powered off, not the refence that failed"],
            )
        with self.assertRaises(console.CutError):
            ends("a last word\n")
        [failure] = ends("", off=False)
        self.assertIn("no power-off within 60.0 s of a refence that failed", failure)

    def end(self, cell: cells.Cell, text: str) -> list[str]:
        window: Any = Window()
        run = fence.Run()
        with (
            mock.patch.dict(fence.QUICK, clear=True),
            mock.patch.object(fence, "keyboard", return_value=[]) as keyboard,
        ):
            fence._end(Machine(text), window, mock.Mock(), cell, run)
        self.assertEqual(keyboard.called, cell.end_row == "end-chord")
        return run.failures

    def test_a_driver_that_hangs_must_end_in_the_last_resort(self) -> None:
        def wrong(name: str, text: str, took: float = 31.0) -> int:
            with mock.patch.object(fence.time, "monotonic", side_effect=[0.0, took]):
                return len(self.end(LANE.cells[f"kexec-fence-{name}"], text))

        reset = "[   60.0] sysrq: Resetting\n"
        other = "[   60.0] reboot: Restarting system\n"
        alarm = "nails-init: tripwire 2\n"
        self.assertEqual([wrong("e26", reset), wrong("e26", other)], [0, 1])
        self.assertEqual(wrong("e26", reset, took=29.0), 1)
        self.assertEqual([wrong("e28", alarm + reset), wrong("e28", reset)], [0, 1])
        self.assertEqual(wrong("e28", alarm.replace("2", "5") + reset), 1)
        logind = "[   29.0] systemd-logind[483]: System is powering down.\n"
        self.assertEqual([wrong("e29", logind + reset), wrong("e29", reset)], [0, 1])
        # A passing cell keeps its time and the lines of the end.
        with mock.patch.object(Machine, "log") as log:
            wrong("e26", "[   20.0] another line\n" + KILLED + reset)
        start = "kexec oracle: kexec-fence-e26: "
        said = ["the restart came 31.0 s after the end", KILLED.strip(), reset.strip()]
        self.assertEqual([c.args[0] for c in log.mock_calls], [start + s for s in said])

    def test_every_end_of_a_session_looks_for_an_alarm(self) -> None:
        def end(row: str, text: str) -> list[str]:
            return self.end(
                next(c for c in LANE.cells.values() if c.end_row == row), text
            )

        ends = {a.name for a in attacks.ATTACKS if a.kind == "end"}
        self.assertLess(attacks.DIRECT, ends)
        # A driver that hangs ends otherwise (the test above).
        rows = {c.end_row for c in LANE.cells.values() if not c.stuck_driver}
        for row in sorted(ends & rows):
            with self.subTest(row=row):
                self.assertEqual(end(row, KILLED + OFF), [])
                self.assertEqual(len(end(row, OFF)), row not in attacks.DIRECT)
                self.assertEqual(
                    end(row, "nails-init: tripwire 5\n" + KILLED + OFF),
                    ["tripwire: alarms ['5'] in a session with no breach"],
                )


class FlowTest(NoSleep):
    """The flow lane's lines that stand right before a power-off or a restart."""

    def boot(self, text: str) -> tuple[Any, Any]:
        machine = Machine(text)
        boot = mock.Mock(spec=flow.Boot)
        boot.machine, boot.qmp, boot.window = machine, None, Window()
        return machine, boot

    def test_the_broken_restart_s_mark_is_read_split(self) -> None:
        text = (
            "kexec-flow: bro[   50.000001] kexec: a message\nken\n"
            "[   51.000000] shutdown[1]: Powering off.\n"
        )
        self.assertEqual(flow._enter_to_orderly_off(*self.boot(text)), [])

    def test_an_orderly_power_off_inside_another_line_still_counts(self) -> None:
        text = "kexec-flow: broken\nx[   51.000000] shutdown[1]: Powering off.\n"
        self.assertEqual(flow._enter_to_orderly_off(*self.boot(text)), [])

    def refused(self, said: str) -> list[str]:
        """The failures of the row where logind refuses the power-off and the
        console shows ``said`` after the answer."""
        machine, boot = self.boot(f"{flow.QUESTION}\n")

        def answer(_machine: Any, _line: str) -> None:
            machine.text += said

        with (
            mock.patch.object(flow, "_ask") as ask,
            mock.patch.object(flow, "_answer", answer),
        ):
            failures = flow._refused_after_load(machine, boot)
        # Only the kernel's log is whole once its last word is there.
        ask.assert_called_once_with(machine, "/dev/kmsg")
        return failures

    def test_a_split_word_before_activate_s_own_power_off_is_found(self) -> None:
        words = "logind refused[   50.000001] a message\n the power-off\n"
        self.assertEqual(
            self.refused(words + OFF),
            ["activate wrote 'logind refused the power-off' before its power-off"],
        )
        self.assertEqual(self.refused(OFF), [])
        # The words may be in what did not arrive.
        with self.assertRaises(console.CutError):
            self.refused("")

    def rows(self, text: str) -> tuple[list[str], list[str]]:
        """The failures of a row that ends in the decoy's power-off and of an
        expiry row that boots nothing, both sound but for the console."""
        machine, boot = self.boot(text)
        boot.window = made = mock.Mock()
        machine.wait_for_console_text = made
        judged = mock.Mock(findings=[], errors=[])
        with (
            mock.patch.object(flow, "_boot", return_value=boot),
            mock.patch.object(flow, "_open"),
            mock.patch.object(flow, "_quit"),
            mock.patch.object(flow, "_settings", return_value="''"),
            mock.patch.object(flow, "_scan"),
            mock.patch.object(flow, "_items", return_value={}),
            mock.patch.object(expiry, "marks", return_value=[]),
            mock.patch.object(verdict, "judge_power_off", return_value=judged),
            mock.patch.object(verdict, "report"),
        ):
            late = next(row for row in expiry.Row if not row.boots)
            typed: Any = made
            place = Path()
            return (
                flow._off_row(typed, typed, None, place, made, "a", lambda *_: []),
                flow._expiry_row(typed, typed, None, place, made, late, set()),
            )

    def test_a_row_that_must_not_show_the_hold_needs_the_console_s_end(self) -> None:
        self.assertEqual(self.rows(OFF), ([], []))
        hold, rest = flow.HOLD[:9], flow.HOLD[9:]
        for text in (
            f"{flow.HOLD}\n{OFF}",
            f"{hold}[   50.000001] a message\n{rest}\n{OFF}",
            # The hold's own line may be lost, what the kernel's log holds is not.
            f"[   49.000001] {flow.HELD}\n{OFF}",
        ):
            for [failure] in self.rows(text):
                self.assertIn("shows the hold", failure)
        for [failure] in self.rows("[   50.000001] a message\n"):
            self.assertIn("lacks the kernel's last word", failure)
        decoy = (cells.CELLS.parent / "flow-decoy.nix").read_text(encoding="utf-8")
        self.assertIn(f"echo '{flow.HELD}' > /dev/kmsg\n", decoy)

    def test_a_split_state_after_the_kill_is_not_taken_for_another(self) -> None:
        mark = f"{flow.KILLED} 1 sto[   50.000001] a message\npping\n"
        failures = flow._killed_after_load(*self.boot(mark))
        self.assertEqual(
            failures,
            [
                "the kill came before the load or after the reboot call: "
                f"'{flow.KILLED} 1 stopping'"
            ],
        )

    def test_the_marks_of_the_watch_are_read_split(self) -> None:
        text = f"{expiry.CLOCK} 100 13[   50.000001] a message\n00\n"
        self.assertEqual(expiry.read_marks(console.unspliced(text)).clock, (100, 1300))


if __name__ == "__main__":
    unittest.main()
