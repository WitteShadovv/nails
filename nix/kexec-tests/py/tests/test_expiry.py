"""The expiry cell's watch and the reading of its marks."""

from __future__ import annotations

import unittest

from nails_kexec import expiry

GOOD = (
    "kexec-flow: killed both 1 running 0\n"
    "kexec-flow: alive 1\n"
    "kexec-flow: clock 1767225600 1767226801\n"
)


class MarksTest(unittest.TestCase):
    def test_the_marks_read_as_written(self) -> None:
        found = expiry.read_marks(GOOD)
        self.assertEqual(found.killed, ("1", "running", "0"))
        self.assertEqual(found.alive, "1")
        self.assertEqual(found.clock, (1767225600, 1767226801))
        self.assertEqual(expiry.marks(found, expired=True), [])

    def test_the_watch_s_own_command_line_is_no_mark(self) -> None:
        # systemd may log the unit's command line, which holds the marks'
        # words with variables where the marks have digits.
        logged = expiry.watch(expired=True)
        found = expiry.read_marks(logged)
        self.assertEqual(found, expiry.Marks(None, None, None))
        self.assertEqual(len(expiry.marks(found, expired=True)), 3)

    def test_the_last_mark_counts(self) -> None:
        found = expiry.read_marks("kexec-flow: alive 0\n" + GOOD)
        self.assertEqual(found.alive, "1")

    def test_a_kill_out_of_its_window_or_one_that_left_a_process_fails(self) -> None:
        for killed, words in (
            ("0 running 0", "before the load or after the reboot call"),
            ("1 stopping 0", "before the load or after the reboot call"),
            ("1 running 2", "left 2 processes"),
        ):
            with self.subTest(killed=killed):
                console = GOOD.replace("1 running 0", killed)
                failures = expiry.marks(expiry.read_marks(console), expired=True)
                self.assertEqual(len(failures), 1, failures)
                self.assertIn(words, failures[0])
        gone = GOOD.replace("1 running 0", "1 degraded gone")
        self.assertEqual(expiry.marks(expiry.read_marks(gone), expired=True), [])

    def test_an_image_gone_after_the_guard_s_time_fails(self) -> None:
        console = GOOD.replace("alive 1", "alive 0")
        failures = expiry.marks(expiry.read_marks(console), expired=True)
        self.assertEqual(len(failures), 1)
        self.assertIn("kexec_loaded read 0", failures[0])

    def test_the_clock_moves_past_the_bound_in_the_expired_row_only(self) -> None:
        self.assertGreater(expiry.MOVE, expiry.BOUND)
        short = GOOD.replace("1767226801", "1767226799")
        failures = expiry.marks(expiry.read_marks(short), expired=True)
        self.assertEqual(
            failures, ["the hardware clock did not move past the bound: 1199"]
        )
        unmoved = GOOD.replace("kexec-flow: clock 1767225600 1767226801\n", "")
        self.assertEqual(
            expiry.marks(expiry.read_marks(unmoved), expired=True),
            ["the hardware clock did not move past the bound: None"],
        )
        self.assertEqual(expiry.marks(expiry.read_marks(unmoved), expired=False), [])
        failures = expiry.marks(expiry.read_marks(GOOD), expired=False)
        self.assertEqual(len(failures), 1)
        self.assertIn("the control moved the hardware clock", failures[0])


class StopTest(unittest.TestCase):
    def test_the_last_stop_line_counts(self) -> None:
        self.assertIsNone(expiry.stop_of("nails-init: switch_root\n"))
        self.assertEqual(expiry.stop_of("x nails-init: stop 21\r\n"), "21")
        self.assertEqual(
            expiry.stop_of("nails-init: stop 3\nnails-init: stop 22\n"), "22"
        )
        self.assertEqual(expiry.STALE, "23")


class WatchTest(unittest.TestCase):
    def test_the_watch_kills_the_scope_after_the_load_then_restarts(self) -> None:
        for expired in (True, False):
            with self.subTest(expired=expired):
                script = expiry.watch(expired)
                steps = script.split("; ")
                place = {step: at for at, step in enumerate(steps)}
                kill = place['echo 1 > "$group/cgroup.kill"']
                loaded = next(
                    at for at, s in enumerate(steps) if "kexec_loaded &&" in s
                )
                self.assertLess(loaded, kill)
                self.assertEqual(steps[-1], "systemctl reboot")
                self.assertIn(f"sleep {expiry.AFTER_KILL}", steps)
                self.assertGreater(expiry.AFTER_KILL, 10)
                moves = [s for s in steps if "hwclock" in s or "date -u -s" in s]
                self.assertEqual(bool(moves), expired)
                if expired:
                    self.assertIn("hwclock --systohc --utc --noadjfile", steps)
                    self.assertLess(
                        place["systemctl stop systemd-timesyncd.service"],
                        place["hwclock --systohc --utc --noadjfile"],
                    )
                    self.assertIn(f"+ {expiry.MOVE}", script)


class SerialConsoleTest(unittest.TestCase):
    def test_the_command_line_gains_the_serial_console_last_and_is_checked(
        self,
    ) -> None:
        write, bind, check = expiry.SERIAL_CONSOLE
        self.assertIn('"$(cat /proc/cmdline)"', write)
        self.assertIn("%s console=ttyS0", write)
        target = write.rsplit("> ", 1)[1]
        self.assertTrue(target.startswith("/run/"))
        self.assertEqual(bind, f"mount --bind {target} /proc/cmdline")
        self.assertIn("console=ttyS0$", check)


if __name__ == "__main__":
    unittest.main()
