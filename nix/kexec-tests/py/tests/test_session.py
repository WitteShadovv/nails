"""The session cell's reading of the decoy's console."""

from __future__ import annotations

import unittest

from nails_kexec import session

HOLD = "kexec-flow hold"
SCOPE = "systemd[1]: session-3.scope:"


def console(*shutdown: str, stopping: float = 55.0, held: float = 60.1) -> list[str]:
    """A run's console: the login before the cut, the cut's mark,
    ``shutdown``, the hold's dump of the kernel log's marks, then the
    hold."""
    return [
        "[30.00] systemd-logind[612]: New session 3 of user root.",
        "[30.01] systemd[1]: Started session-3.scope - Session 3 of User root.",
        "kexec-flow: down",
        *shutdown,
        f"[{stopping:12.6f}] kexec-flow: stopping",
        f"[{held:12.6f}] kexec-flow: held",
        HOLD,
        "[61.00] systemd-logind[1]: New session 9 of user root.",
    ]


STOCK = (
    "[55.01] systemd-logind[612]: kexec requested from client PID 638 "
    "('systemctl') (unit session-3.scope)...",
    "[55.02] systemd[1]: Stopping Session 3 of User root...",
    f"[55.20] {SCOPE} Deactivated successfully.",
    "[55.21] systemd[1]: Stopped Session 3 of User root.",
    f"[55.22] {SCOPE} Consumed 40ms CPU time, 3.1M memory peak.",
    "[55.30] systemd-logind[612]: Session 3 logged out. Waiting for processes to exit.",
    "[55.31] systemd-logind[612]: Removed session 3.",
)
REQUEST = (
    "[55.01] systemd-logind[612]: \x1b[0;1;39mkexec requested from client PID 757 "
    "('busctl') (unit session-3.scope)...\x1b[0m"
)
ABANDONED = f"[55.02] {SCOPE} Killing process 812 (exe) with signal SIGTERM."
#: An entry's span: its request, the guard's SIGTERM, and the stock stop.
ENTRY = (REQUEST, ABANDONED, *STOCK[1:])
TIMED_OUT = (
    "[145.01] systemd[1]: \x1b[0;1;38:5:185msession-3.scope: Stopping timed out. "
    "Killing.\x1b[0m",
    f"[145.02] {SCOPE} Killing process 812 (exe) with signal SIGKILL.",
    f"[145.03] {SCOPE} Failed with result 'timeout'.",
)


class ReadTest(unittest.TestCase):
    def test_the_time_runs_from_stopping_to_held_and_the_span_ends_at_the_hold(
        self,
    ) -> None:
        shutdown = session.read(console(*STOCK), HOLD)
        self.assertAlmostEqual(shutdown.seconds, 5.1)
        self.assertEqual(shutdown.session, STOCK)

    def test_lines_before_the_cut_do_not_count(self) -> None:
        self.assertEqual(session.read(console(), HOLD).session, ())

    def test_a_missing_mark_or_hold_is_an_error(self) -> None:
        lines = console(*STOCK)
        for name in (session.DOWN, session.STOPPING, session.HELD):
            without = [line for line in lines if session.mark(name) not in line]
            with self.assertRaises(session.SessionError, msg=name):
                session.read(without, HOLD)
        with self.assertRaises(session.SessionError):
            session.read([line for line in lines if line != HOLD], HOLD)

    def test_a_mark_without_its_stamp_or_before_the_cut_is_no_mark(self) -> None:
        lines = console(*STOCK)
        unstamped = [
            "kexec-flow: held" if line.endswith("kexec-flow: held") else line
            for line in lines
        ]
        with self.assertRaises(session.SessionError):
            session.read(unstamped, HOLD)
        early = [line for line in lines if not line.endswith("kexec-flow: stopping")]
        early.insert(0, "[20.000000] kexec-flow: stopping")
        with self.assertRaises(session.SessionError):
            session.read(early, HOLD)
        # A command line that names a mark is not the mark.
        echo = "[9.15] systemd[1]: Started sh -c \"echo 'kexec-flow: stopping'\"."
        named = [line for line in lines if not line.endswith("kexec-flow: stopping")]
        named.insert(3, echo)
        with self.assertRaises(session.SessionError):
            session.read(named, HOLD)

    def test_the_stamp_right_before_a_mark_counts_and_held_before_stopping_fails(
        self,
    ) -> None:
        lines = console(*STOCK)
        lines[-4] = "[55.000000] s[56.500000] kexec-flow: stopping"
        self.assertAlmostEqual(session.read(lines, HOLD).seconds, 3.6)
        with self.assertRaises(session.SessionError):
            session.read(console(*STOCK, stopping=61.0, held=60.0), HOLD)


class PromptTest(unittest.TestCase):
    def test_a_prompt_before_a_journal_line_or_the_down_mark_is_dropped(self) -> None:
        prompted = [
            "-bash-5.3# " + line if line in (STOCK[1], "kexec-flow: down") else line
            for line in console(*STOCK)
        ]
        shutdown = session.read(prompted, HOLD)
        self.assertEqual(shutdown.session, STOCK)
        self.assertEqual(
            session.judge(shutdown, session.read(console(*ENTRY), HOLD)), []
        )

    def test_a_session_line_that_lost_its_stamp_before_another_still_counts(
        self,
    ) -> None:
        glued = "".join(session.STAMP.sub("", line, count=1) for line in TIMED_OUT[:2])
        lines = console(REQUEST, ABANDONED, glued + STOCK[1], *STOCK[2:])
        entry = session.read(lines, HOLD)
        glued = session.COLOUR.sub("", glued)
        self.assertIn(glued, entry.session)
        self.assertIn(STOCK[1], entry.session)
        failures = session.judge(session.read(console(*STOCK), HOLD), entry)
        self.assertIn(f"the entry's journal: {glued}", failures)


class NormalizeTest(unittest.TestCase):
    def test_colours_numbers_stamps_and_the_resource_account_go(self) -> None:
        self.assertEqual(
            session.normalize(f"[55.2] {SCOPE} Consumed 1.2s CPU time."),
            "systemd[#]: session-#.scope: Consumed #",
        )
        self.assertEqual(
            session.normalize("[55.3] systemd-logind[612]: Removed session 13."),
            "systemd-logind[#]: Removed session #.",
        )
        self.assertEqual(
            session.normalize(REQUEST),
            "systemd-logind[#]: kexec requested from client PID # ('busctl') "
            "(unit session-#.scope)...",
        )


class JudgeTest(unittest.TestCase):
    def control(self) -> session.Shutdown:
        return session.read(console(*STOCK), HOLD)

    def test_an_entry_with_its_request_and_the_guards_sigterm_passes(self) -> None:
        entry = session.read(console(*ENTRY), HOLD)
        self.assertEqual(session.judge(self.control(), entry), [])

    def test_the_known_lines_pass_and_nothing_like_them(self) -> None:
        control = session.read(console(*STOCK[:4], *STOCK[5:]), HOLD)
        entry = session.read(console(*ENTRY), HOLD)
        self.assertEqual(session.judge(control, entry), [])
        for comm in ("(3)", "(busctl)", "(systemctl)", "(n/a)"):
            left = ABANDONED.replace("(exe)", comm).replace("812", "813")
            entry = session.read(console(REQUEST, ABANDONED, left, *STOCK[1:]), HOLD)
            self.assertEqual(session.judge(control, entry), [], comm)
        for odd in (
            ABANDONED.replace("(exe)", "(sleep)"),
            ABANDONED.replace("(exe)", "(bash)"),
            ABANDONED.replace("(exe)", "(n/b)"),
            ABANDONED.replace("SIGTERM", "SIGHUP"),
            ABANDONED.replace("(exe)", "(n/a)").replace("SIGTERM", "SIGHUP"),
            ABANDONED.replace("SIGTERM", "SIGINT"),
            REQUEST.replace("busctl", "dbus-send"),
            REQUEST.replace("kexec", "reboot"),
        ):
            entry = session.read(console(odd, *ENTRY), HOLD)
            failures = session.judge(self.control(), entry)
            self.assertEqual(len(failures), 1, odd)
            self.assertIn("the control lacks", failures[0])

    def test_the_entrys_logout_note_passes_where_the_control_has_none(self) -> None:
        control = session.read(console(*STOCK[:5], STOCK[6]), HOLD)
        entry = session.read(console(STOCK[5], *ENTRY), HOLD)
        self.assertEqual(session.judge(control, entry), [])
        other = STOCK[5].replace("logged out", "logged in")
        entry = session.read(console(other, *ENTRY), HOLD)
        self.assertEqual(len(session.judge(control, entry)), 1)

    def test_a_sigkill_is_a_failure_whatever_the_name(self) -> None:
        for comm in ("(exe)", "(n/a)"):
            killed = TIMED_OUT[1].replace("(exe)", comm)
            entry = session.read(console(*ENTRY, killed), HOLD)
            failures = session.judge(self.control(), entry)
            self.assertIn(f"the entry's journal: {killed}", failures, comm)

    def test_an_entry_without_the_guards_sigterm_fails(self) -> None:
        for without in (
            (REQUEST, *STOCK[1:]),
            (REQUEST, ABANDONED.replace("(exe)", "(n/a)"), *STOCK[1:]),
            (REQUEST, ABANDONED.replace("session-3", "session-4"), *STOCK[1:]),
        ):
            entry = session.read(console(*without), HOLD)
            self.assertEqual(
                session.judge(self.control(), entry),
                [
                    "the entry's journal: no SIGTERM to the unload guard (exe) in "
                    "the stop of session-3.scope"
                ],
                without,
            )

    def test_a_run_without_its_request_fails(self) -> None:
        entry = session.read(console(ABANDONED, *STOCK[1:]), HOLD)
        self.assertEqual(
            session.judge(self.control(), entry),
            ["the entry's journal: no note of logind's reboot request by busctl"],
        )
        asked = session.read(console(ABANDONED, *STOCK), HOLD)
        self.assertIn(
            "the entry's journal: no note of logind's reboot request by busctl",
            session.judge(self.control(), asked),
        )
        control = session.read(console(*STOCK[1:]), HOLD)
        self.assertEqual(
            session.judge(control, session.read(console(*ENTRY), HOLD)),
            ["the control's journal: no note of logind's reboot request by systemctl"],
        )

    def test_spans_with_no_session_line_fail_inside_the_bound(self) -> None:
        empty = session.read(console(held=56.0), HOLD)
        self.assertEqual(empty.session, ())
        self.assertEqual(
            session.judge(empty, empty),
            [
                "the control's journal: no note of logind's reboot request by "
                "systemctl",
                "the entry's journal: no note of logind's reboot request by busctl",
            ],
        )

    def test_a_session_held_up_to_its_timeout_fails_on_the_time_and_every_line(
        self,
    ) -> None:
        entry = session.read(
            console(REQUEST, ABANDONED, *TIMED_OUT, *STOCK[1:], held=146.0),
            HOLD,
        )
        self.assertAlmostEqual(entry.seconds, 91.0)
        self.assertEqual(len(entry.timed_out), 3)
        self.assertNotIn("\x1b", "".join(entry.timed_out))
        failures = session.judge(self.control(), entry)
        self.assertTrue(failures[0].startswith("the entry took 91.0 s"), failures)
        for line in entry.timed_out:
            self.assertIn(f"the entry's journal: {line}", failures)
        lacks = [f for f in failures if "the control lacks" in f]
        self.assertEqual(
            lacks,
            [
                "a session line the control lacks: systemd[#]: session-#.scope: " + line
                for line in (
                    "Failed with result 'timeout'.",
                    "Killing process # (exe) with signal SIGKILL.",
                    "Stopping timed out. Killing.",
                )
            ],
        )

    def test_a_line_the_control_lacks_fails(self) -> None:
        odd = f"[55.40] {SCOPE} Unit process 9 (sleep) remains running."
        entry = session.read(console(*ENTRY, odd), HOLD)
        self.assertEqual(
            session.judge(self.control(), entry),
            [
                "a session line the control lacks: systemd[#]: session-#.scope: "
                "Unit process # (sleep) remains running."
            ],
        )

    def test_a_slow_control_fails_the_bound_itself(self) -> None:
        slow = session.read(console(*STOCK, held=75.0), HOLD)
        failures = session.judge(slow, session.read(console(*ENTRY, held=75.0), HOLD))
        self.assertEqual(len(failures), 2, failures)
        self.assertIn("the bound does not hold here", failures[0])

    def test_the_bound_is_inclusive_and_set(self) -> None:
        control = session.read(console(*STOCK, held=70.0), HOLD)
        entry = session.read(console(*ENTRY, held=70.0), HOLD)
        self.assertEqual(entry.seconds, session.BOUND)
        self.assertEqual(session.judge(control, entry), [])
        self.assertEqual(session.BOUND, 15.0)


class StopTest(unittest.TestCase):
    """The time from the reboot call to the hold, which every flow cell's
    entry is held to: a guard that does not leave at the shutdown's SIGTERM
    holds its scope's stop for 90 s."""

    def test_the_time_runs_from_stopping_to_held_over_the_whole_console(
        self,
    ) -> None:
        lines = console(*ENTRY, stopping=55.0, held=60.1)
        self.assertAlmostEqual(session.stopping_to_held(lines), 5.1)
        # No cut mark is needed: a cell that is no session cell writes none.
        uncut = [line for line in lines if line != session.mark(session.DOWN)]
        self.assertAlmostEqual(session.stopping_to_held(uncut), 5.1)

    def test_a_missing_or_unstamped_mark_or_held_first_is_an_error(self) -> None:
        lines = console(*ENTRY)
        for name in (session.STOPPING, session.HELD):
            without = [line for line in lines if session.mark(name) not in line]
            with self.assertRaises(session.SessionError, msg=name):
                session.stopping_to_held(without)
            unstamped = [
                session.mark(name) if line.endswith(session.mark(name)) else line
                for line in lines
            ]
            with self.assertRaises(session.SessionError, msg=name):
                session.stopping_to_held(unstamped)
        with self.assertRaises(session.SessionError):
            session.stopping_to_held(console(*ENTRY, stopping=61.0, held=60.0))

    def test_the_bound_is_the_session_cells_and_inclusive(self) -> None:
        self.assertEqual(session.judge_stop(1.2), [])
        self.assertEqual(session.judge_stop(session.BOUND), [])
        failures = session.judge_stop(91.0)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("91.0 s from the reboot call to the hold", failures[0])
        self.assertIn("over the 15 s bound", failures[0])
        self.assertNotEqual(session.judge_stop(1.0, bound=0.5), [])


def guard(stamp: float, start: int, uptime: str) -> str:
    """The guard's mark as the hold prints it: stamped at ``stamp``, the
    guard's start ``start`` in clock ticks, the uptime ``uptime``."""
    return f"[{stamp:12.6f}] kexec-flow: guard {start} {uptime}"


class GuardTest(unittest.TestCase):
    def test_the_time_runs_from_the_guards_start_to_stopping(self) -> None:
        # Found 0.25 s after its start (54.10 s of uptime against its start
        # at tick 5385), stamped at 54.50: it started at 54.25, 0.75 s before
        # stopping.
        lines = console(guard(54.5, 5385, "54.10"), *ENTRY)
        self.assertAlmostEqual(session.guard_to_reboot(lines), 0.75)
        # The boot clock and the kernel log's may differ: only the time the
        # guard had run counts, not where its start lies on the boot clock.
        lines = console(guard(54.5, 1385, "14.10"), *ENTRY)
        self.assertAlmostEqual(session.guard_to_reboot(lines), 0.75)

    def test_the_first_stamped_mark_counts_wherever_it_stands(self) -> None:
        # A prompt before it, and the hold's dump of the same mark after it.
        lines = [
            "root@decoy:~# " + guard(50.0, 4990, "50.00"),
            *console(*ENTRY, stopping=52.0),
        ]
        lines.insert(-2, guard(50.0, 4990, "50.00"))
        self.assertAlmostEqual(session.guard_to_reboot(lines), 2.1)

    def test_a_missing_partial_or_unstamped_mark_is_an_error(self) -> None:
        for mark in (
            None,
            "[  54.500000] kexec-flow: guard",
            "[  54.500000] kexec-flow: guard 5385",
            "[  54.500000] kexec-flow: guard x 54.10",
            "kexec-flow: guard 5385 54.10",
        ):
            lines = console(*ENTRY) if mark is None else console(mark, *ENTRY)
            with self.assertRaises(session.SessionError, msg=mark):
                session.guard_to_reboot(lines)
        lines = [
            line
            for line in console(guard(54.5, 5385, "54.10"), *ENTRY)
            if session.mark(session.STOPPING) not in line
        ]
        with self.assertRaises(session.SessionError):
            session.guard_to_reboot(lines)

    def test_a_start_after_the_look_or_after_stopping_is_an_error(self) -> None:
        with self.assertRaises(session.SessionError):
            session.guard_to_reboot(console(guard(54.5, 5420, "54.10"), *ENTRY))
        late = console(guard(56.0, 5600, "56.00"), *ENTRY, stopping=55.0)
        with self.assertRaises(session.SessionError):
            session.guard_to_reboot(late)

    def test_the_bound_is_inclusive_and_set(self) -> None:
        self.assertEqual(session.GUARD_BOUND, 5.0)
        self.assertEqual(session.judge_guard(0.4), [])
        self.assertEqual(session.judge_guard(session.GUARD_BOUND), [])
        failures = session.judge_guard(5.01)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn(
            "5.01 s from the unload guard's start to the reboot call", failures[0]
        )
        self.assertNotEqual(session.judge_guard(1.0, bound=0.5), [])


class LoginTest(unittest.TestCase):
    SEEN = (
        "Id=3\nScope=session-3.scope\nService=sshd\nClass=user\nRemote=yes\n"
        "0::/user.slice/user-0.slice/session-3.scope\n"
    )
    LISTED = "      3    0 root -    pts/0 active no -\n"

    def test_an_ssh_login_in_its_own_scope_passes(self) -> None:
        self.assertEqual(session.login_failures(self.SEEN, self.LISTED), [])

    def test_a_login_that_is_not_logind_sshd_in_its_scope_fails(self) -> None:
        cases = {
            "service": self.SEEN.replace("sshd", "login"),
            "class": self.SEEN.replace("Class=user", "Class=background"),
            "scope": self.SEEN.replace("Scope=session-3.scope", "Scope="),
            "cgroup": self.SEEN.replace("user-0.slice/session-3.scope", "x.service"),
        }
        for name, seen in cases.items():
            self.assertNotEqual(session.login_failures(seen, self.LISTED), [], name)
        self.assertNotEqual(session.login_failures(self.SEEN, "  13 0 root\n"), [])
        without_id = self.SEEN.replace("Id=3", "Id=")
        self.assertNotEqual(session.login_failures(without_id, ""), [])


if __name__ == "__main__":
    unittest.main()
