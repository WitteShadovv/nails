"""Lines of the guest that kernel messages split on the serial console."""

from __future__ import annotations

import re
import unittest
from typing import Any
from unittest import mock

from nails_kexec import cells, console, expiry, fence, flow, layout, verdict

LANE = cells.load(layout.load())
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
        panic = "[    2.0] Kernel panic - not syncing: No working init found.\n"
        failures, _, window = self.stop(panic, name)
        self.assertEqual((failures, window.panic), ([], True))
        split = "nails-init: st[    2.032280] ACPI: a\nop 3\n"
        failures, _, _ = self.stop(split + panic, name)
        self.assertEqual(
            failures, ["nails-init ran, in a cell whose initrd has no /init"]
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

    def test_a_split_word_before_activate_s_own_power_off_is_found(self) -> None:
        machine, boot = self.boot(f"{flow.QUESTION}\n")

        def answer(_machine: Any, _line: str) -> None:
            machine.text += "logind refused[   50.000001] a message\n the power-off\n"

        with (
            mock.patch.object(flow, "_ask"),
            mock.patch.object(flow, "_answer", answer),
        ):
            failures = flow._refused_after_load(machine, boot)
        self.assertEqual(
            failures,
            ["activate wrote 'logind refused the power-off' before its power-off"],
        )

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
