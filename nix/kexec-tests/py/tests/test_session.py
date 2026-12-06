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
            session.judge(shutdown, session.read(console(*STOCK), HOLD)), []
        )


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

    def test_an_entry_like_the_stock_control_passes(self) -> None:
        entry = session.read(console(*STOCK), HOLD)
        self.assertEqual(session.judge(self.control(), entry), [])

    def test_the_known_lines_pass_and_nothing_like_them(self) -> None:
        control = session.read(console(*STOCK[:4], *STOCK[5:]), HOLD)
        entry = session.read(console(REQUEST, ABANDONED, *STOCK[1:]), HOLD)
        self.assertEqual(session.judge(control, entry), [])
        for comm in ("(3)", "(busctl)", "(systemctl)"):
            left = ABANDONED.replace("(exe)", comm)
            entry = session.read(console(REQUEST, left, *STOCK[1:]), HOLD)
            self.assertEqual(session.judge(control, entry), [], comm)
        for odd in (
            ABANDONED.replace("(exe)", "(sleep)"),
            ABANDONED.replace("(exe)", "(bash)"),
            ABANDONED.replace("SIGTERM", "SIGHUP"),
            ABANDONED.replace("SIGTERM", "SIGINT"),
            REQUEST.replace("busctl", "dbus-send"),
            REQUEST.replace("kexec", "reboot"),
        ):
            entry = session.read(console(odd, *STOCK), HOLD)
            failures = session.judge(self.control(), entry)
            self.assertEqual(len(failures), 1, odd)
            self.assertIn("the control lacks", failures[0])

    def test_a_session_held_up_to_its_timeout_fails_on_the_time_and_every_line(
        self,
    ) -> None:
        entry = session.read(
            console(ABANDONED, *TIMED_OUT, *STOCK, held=146.0),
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
        entry = session.read(console(*STOCK, odd), HOLD)
        self.assertEqual(
            session.judge(self.control(), entry),
            [
                "a session line the control lacks: systemd[#]: session-#.scope: "
                "Unit process # (sleep) remains running."
            ],
        )

    def test_a_slow_control_fails_the_bound_itself(self) -> None:
        slow = session.read(console(*STOCK, held=75.0), HOLD)
        failures = session.judge(slow, slow)
        self.assertEqual(len(failures), 2, failures)
        self.assertIn("the bound does not hold here", failures[0])

    def test_the_bound_is_inclusive_and_set(self) -> None:
        at_bound = session.read(console(*STOCK, held=70.0), HOLD)
        self.assertEqual(at_bound.seconds, session.BOUND)
        self.assertEqual(session.judge(at_bound, at_bound), [])
        self.assertEqual(session.BOUND, 15.0)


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
