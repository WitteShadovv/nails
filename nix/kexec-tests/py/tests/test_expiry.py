"""The expiry cell's watch and the reading of its marks."""

from __future__ import annotations

import re
import unittest

from nails_kexec import expiry
from nails_kexec.expiry import Row

GOOD = (
    "kexec-flow: killed both 1 running 0 0\n"
    "kexec-flow: alive 1\n"
    "kexec-flow: clock 1767225600 1767226801\n"
)


class MarksTest(unittest.TestCase):
    def test_the_marks_read_as_written(self) -> None:
        found = expiry.read_marks(GOOD)
        self.assertEqual(found.killed, ("1", "running", "0", "0"))
        self.assertEqual(found.alive, "1")
        self.assertEqual(found.clock, (1767225600, 1767226801))
        self.assertEqual(expiry.marks(found, Row.EXPIRED), [])

    def test_the_watch_s_own_command_line_is_no_mark(self) -> None:
        # systemd may log the unit's command line, which holds the marks'
        # words with variables where the marks have digits.
        logged = expiry.watch(Row.EXPIRED)
        found = expiry.read_marks(logged)
        self.assertEqual(found, expiry.Marks(None, None, None))
        self.assertEqual(len(expiry.marks(found, Row.EXPIRED)), 3)

    def test_the_last_mark_counts(self) -> None:
        found = expiry.read_marks("kexec-flow: alive 0\n" + GOOD)
        self.assertEqual(found.alive, "1")

    def test_a_kill_out_of_its_window_or_one_that_left_a_process_fails(self) -> None:
        for killed, words in (
            ("0 running 0 0", "before the load or after the reboot call"),
            ("1 stopping 0 0", "before the load or after the reboot call"),
            ("1 running 2 0", "left 2 processes"),
            ("1 running 0 1", "1 programs of the first unit ran"),
        ):
            with self.subTest(killed=killed):
                console = GOOD.replace("1 running 0 0", killed)
                failures = expiry.marks(expiry.read_marks(console), Row.EXPIRED)
                self.assertEqual(len(failures), 1, failures)
                self.assertIn(words, failures[0])
        gone = GOOD.replace("1 running 0 0", "1 degraded gone 0")
        self.assertEqual(expiry.marks(expiry.read_marks(gone), Row.EXPIRED), [])

    def test_the_unit_lives_in_the_rows_that_boot_no_image(self) -> None:
        unmoved = GOOD.replace("kexec-flow: clock 1767225600 1767226801\n", "")
        lives = expiry.read_marks(unmoved.replace("1 running 0 0", "1 running 0 1"))
        self.assertEqual(expiry.marks(lives, Row.RESTARTED), [])
        self.assertEqual(expiry.marks(lives, Row.POWERED_OFF), [])
        self.assertEqual(len(expiry.marks(lives, Row.WITHIN)), 1)
        gone = expiry.read_marks(unmoved)
        self.assertEqual(
            expiry.marks(gone, Row.RESTARTED),
            ["0 programs of the first unit ran after the kill"],
        )
        self.assertEqual([row for row in Row if row.boots], [Row.EXPIRED, Row.WITHIN])

    def test_an_image_gone_after_the_guard_s_time_fails(self) -> None:
        console = GOOD.replace("alive 1", "alive 0")
        failures = expiry.marks(expiry.read_marks(console), Row.EXPIRED)
        self.assertEqual(len(failures), 1)
        self.assertIn("kexec_loaded read 0", failures[0])

    def test_the_clock_moves_past_the_bound_in_the_expired_row_only(self) -> None:
        self.assertGreater(expiry.MOVE, expiry.BOUND)
        short = GOOD.replace("1767226801", "1767226799")
        failures = expiry.marks(expiry.read_marks(short), Row.EXPIRED)
        self.assertEqual(
            failures, ["the hardware clock did not move past the bound: 1199"]
        )
        unmoved = GOOD.replace("kexec-flow: clock 1767225600 1767226801\n", "")
        self.assertEqual(
            expiry.marks(expiry.read_marks(unmoved), Row.EXPIRED),
            ["the hardware clock did not move past the bound: None"],
        )
        self.assertEqual(expiry.marks(expiry.read_marks(unmoved), Row.WITHIN), [])
        failures = expiry.marks(expiry.read_marks(GOOD), Row.WITHIN)
        self.assertEqual(len(failures), 1)
        self.assertIn("the within row moved the hardware clock", failures[0])


class WatchTest(unittest.TestCase):
    def test_a_stale_image_is_stop_23(self) -> None:
        self.assertEqual((expiry.STOP, expiry.STALE), ("nails-init: stop ", "23"))

    def test_the_watch_kills_the_scope_after_the_load_then_restarts(self) -> None:
        for row in Row:
            with self.subTest(row=row):
                script = expiry.watch(row)
                steps = script.split("; ")
                place = {step: at for at, step in enumerate(steps)}
                kill = place['echo 1 > "$group/cgroup.kill"']
                loaded = next(
                    at for at, s in enumerate(steps) if "kexec_loaded &&" in s
                )
                self.assertLess(loaded, kill)
                # The third kill, of the unit's program, comes right after.
                third = [at for at, s in enumerate(steps) if s.startswith("kill ")]
                self.assertEqual(third, [kill + 1] if row.boots else [])
                off = row is Row.POWERED_OFF
                self.assertEqual(
                    steps[-1], f"systemctl {'poweroff' if off else 'reboot'}"
                )
                self.assertIn(f"sleep {expiry.AFTER_KILL}", steps)
                self.assertGreater(expiry.AFTER_KILL, 30)
                moves = [s for s in steps if "hwclock" in s or "date -u -s" in s]
                self.assertEqual(bool(moves), row is Row.EXPIRED)
                if row is Row.EXPIRED:
                    self.assertIn("hwclock --systohc --utc --noadjfile", steps)
                    self.assertLess(
                        place["systemctl stop systemd-timesyncd.service"],
                        place["hwclock --systohc --utc --noadjfile"],
                    )
                    self.assertIn(f"+ {expiry.MOVE}", script)

    def test_the_units_program_is_found_by_its_whole_command_line(self) -> None:
        tools = "/run/current-system/sw/bin"
        line = f"copy let-go 1234 {tools}/systemctl {tools}/busctl"
        self.assertIsNotNone(re.fullmatch(expiry.UNIT, line))
        # Neither the guard nor the watch's own shell is it.
        self.assertIsNone(re.fullmatch(expiry.UNIT, "copy guard"))
        shell = f"sh -c {expiry.watch(Row.EXPIRED)}"
        self.assertIsNone(re.fullmatch(expiry.UNIT, shell))


if __name__ == "__main__":
    unittest.main()
