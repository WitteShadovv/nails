"""Lines of the guest that kernel messages split on the serial console."""

from __future__ import annotations

import re
import unittest
from typing import Any
from unittest import mock

from nails_kexec import cells, console, fence, layout, verdict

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


class Window:
    """A window whose guest powers off, or does not."""

    def __init__(self, off: bool = True) -> None:
        self.off = off
        self.waits: list[float] = []
        self.panic = False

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


if __name__ == "__main__":
    unittest.main()
