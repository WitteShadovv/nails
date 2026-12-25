"""The host's own limit of a boot."""

from __future__ import annotations

import socket
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from nails_kexec import flow, limit


class Process:
    """QEMU: killed, it closes its sockets, which ends the driver's waits."""

    def __init__(self) -> None:
        self.gone = threading.Event()

    def kill(self) -> None:
        self.gone.set()

    terminate = kill


class Machine:
    """The driver's machine with a guest that never answers."""

    def __init__(self) -> None:
        self.process: Process | None = Process()
        self.lines: list[str] = []
        self.serial_thread = threading.Thread(target=self.read)
        self.serial_thread.start()

    def read(self) -> None:
        """The driver's reader of the console, which has nothing to read."""

    def log(self, line: str) -> None:
        self.lines.append(line)

    def succeed(self, _: str) -> str:
        assert self.process is not None
        if not self.process.gone.wait(20):
            raise AssertionError("nothing ended the wait")
        raise BrokenPipeError("the guest is gone")

    def send_monitor_command(self, _: str) -> None:
        raise BrokenPipeError("QEMU is gone")

    def wait_for_shutdown(self) -> None:
        pass


class Qmp:
    """QEMU's control socket, which says ``status`` or fails."""

    def __init__(self, status: str | None = "shutdown") -> None:
        self.status = status

    def send(self, _: str) -> Any:
        if self.status is None:
            raise RuntimeError("no QMP client")
        return {"status": self.status}


class Shell(Machine):
    """A guest whose shell never ended the line the driver waits for. It takes
    the next line only when it is ``idle``."""

    def __init__(self, idle: bool) -> None:
        super().__init__()
        self.idle = idle
        self.shell, self.guest = socket.socketpair()
        self.guest.sendall(b"YW4gYW5zd2Vy")
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while line := self.guest.recv(4096):
            if self.idle and line == b"echo\n":
                self.guest.sendall(b"\n")

    def _next_newline_closed_block_from_shell(self) -> str:
        said = b""
        while not said.endswith(b"\n") and (more := self.shell.recv(4096)):
            said += more
        return said.decode()

    def succeed(self, _: str) -> str:
        said = self._next_newline_closed_block_from_shell()
        assert self.process is not None
        self.process.gone.wait(20)
        return said


class LimitTest(unittest.TestCase):
    def test_a_lost_answer_is_told_from_a_guest_that_stands_still(self) -> None:
        idle = (
            "its shell took one more line: the end of its last answer was lost, "
            "or the command ended only now"
        )
        for machine, words in (
            (Shell(idle=True), idle),
            (Shell(idle=False), "its shell did not answer"),
        ):
            with self.subTest(words=words), machine.shell, machine.guest:
                assert machine.process is not None
                kill = machine.process.kill

                def killed(machine: Shell = machine, kill: Any = kill) -> None:
                    kill()
                    machine.guest.shutdown(socket.SHUT_RDWR)

                with (
                    mock.patch.object(limit, "STATE", 0.5),
                    mock.patch.object(machine.process, "kill", killed),
                ):
                    ends = limit.Limit("trace", machine, Qmp("running"), 0.2, "read")
                    machine.succeed("true")
                    with self.assertRaises(limit.LimitPassed) as passed:
                        ends.end()
                said = str(passed.exception)
                self.assertTrue(said.startswith("the trace read took over"), said)
                self.assertTrue(said.endswith(f"was running, {words}"), said)

    def test_a_wait_without_an_end_is_ended_and_named(self) -> None:
        machine = Machine()
        ends = limit.Limit("killed", machine, Qmp(), 0.2)
        with self.assertRaises(BrokenPipeError):
            machine.succeed("true")
        with self.assertRaises(limit.LimitPassed) as passed:
            ends.end()
        said = str(passed.exception)
        for words in ("the killed boot", "succeed (test_limit.py:", "was shutdown"):
            self.assertIn(words, said)
        self.assertEqual(machine.lines, [f"kexec flow: {said}"])

    def test_a_row_that_takes_the_limit_s_end_for_the_guest_s_does_not_pass(
        self,
    ) -> None:
        machine = Machine()
        boot = mock.Mock(spec=flow.Boot)
        boot.machine, boot.qmp, boot.window = machine, Qmp(), mock.Mock()
        boot.limit = limit.Limit("killed", machine, Qmp(), 0.2)

        def row(_machine: Any, _boot: Any) -> list[str]:
            assert machine.process is not None
            self.assertTrue(machine.process.gone.wait(20))
            return []

        made: Any = mock.Mock()
        with (
            mock.patch.object(flow, "_boot", return_value=boot),
            mock.patch.object(flow, "_open"),
            mock.patch.object(flow, "_settings", return_value="''"),
            mock.patch.object(machine, "succeed", return_value=""),
            self.assertRaisesRegex(limit.LimitPassed, "the killed boot took over"),
        ):
            flow._off_row(made, made, None, Path(), made, "killed", row)

    def test_a_boot_that_ends_in_time_is_left_alone(self) -> None:
        machine = Machine()
        limit.Limit("killed", machine, Qmp(), 60).end()
        assert machine.process is not None
        self.assertFalse(machine.process.gone.is_set())
        self.assertEqual(machine.lines, [])

    def test_a_qemu_that_does_not_tell_the_state_ends_too(self) -> None:
        class Silent(Qmp):
            def send(self, _: str) -> Any:
                threading.Event().wait(5)

        for qmp, words in ((Qmp(None), "no QMP client"), (Silent(), "did not answer")):
            machine = Machine()
            with mock.patch.object(limit, "STATE", 0.2):
                ends = limit.Limit("killed", machine, qmp, 0.1)
                with self.assertRaises(BrokenPipeError):
                    machine.succeed("true")
                with self.assertRaisesRegex(limit.LimitPassed, words):
                    ends.end()

    def test_a_machine_that_never_started_has_nothing_to_kill(self) -> None:
        machine = Machine()
        machine.process = None
        ends = limit.Limit("killed", machine, Qmp(), 0.05)
        while not machine.lines:
            threading.Event().wait(0.02)
        self.assertRaises(limit.LimitPassed, ends.end)


class RowsTest(unittest.TestCase):
    def test_the_other_rows_still_run_after_a_limit(self) -> None:
        ran: list[str] = []

        def row(*args: Any) -> list[str]:
            ran.append(args[5])
            if args[5] == "crash-control":
                raise limit.LimitPassed("the crash-control boot took over 900 s")
            return ["the crash-muted row: something"]

        with mock.patch.object(flow, "_crash_row", row):
            failures = flow._crash_rows(*([mock.Mock()] * 5))
        self.assertEqual(ran, ["crash-control", "crash-muted"])
        self.assertEqual(len(failures), 2)
        self.assertIn("took over 900 s", failures[0])

    def test_quit_raises_when_the_limit_ended_the_boot(self) -> None:
        machine = Machine()
        ends = limit.Limit("limit", machine, Qmp("running"), 0.05)
        boot = mock.Mock(machine=machine, limit=ends)
        machine.process = mock.Mock()
        while not machine.lines:
            threading.Event().wait(0.02)
        with self.assertRaisesRegex(limit.LimitPassed, "the guest was running"):
            flow._quit(boot)


class WholeTest(unittest.TestCase):
    def test_an_answer_the_console_may_have_cut_raises(self) -> None:
        class Answers:
            """The driver's machine, whose other calls go through execute."""

            def execute(self, command: str, timeout: int = 900) -> tuple[int, str]:
                return timeout, command

            def succeed(self, command: str) -> str:
                return self.execute(command, timeout=0)[1]

        machine = limit.whole(Answers())
        most = "x" * limit.ANSWER_BYTES
        self.assertEqual(machine.succeed(most), most)
        self.assertEqual(machine.execute("a", timeout=7), (7, "a"))
        # Bytes count, not characters.
        for longer in (most + "x", most[:-1] + "\u00e9"):
            with self.assertRaisesRegex(limit.AnswerTooLong, "49153 bytes"):
                machine.succeed(longer)


class QuitTest(unittest.TestCase):
    def test_the_console_is_read_to_its_end(self) -> None:
        class Late(Machine):
            def read(self) -> None:
                threading.Event().wait(0.3)
                self.lines.append("QEMU's last line")

        machine = Late()
        flow._quit(mock.Mock(machine=machine))
        self.assertEqual(machine.lines, ["QEMU's last line"])

    def test_a_console_without_an_end_is_no_whole_one(self) -> None:
        more = threading.Event()

        class Stuck(Machine):
            def read(self) -> None:
                more.wait(20)

        boot = mock.Mock(machine=Stuck())
        with (
            mock.patch.object(flow, "LAST_WAIT", 0.1),
            self.assertRaisesRegex(flow.FlowError, "console had no end"),
        ):
            flow._quit(boot)
        boot.limit.end.assert_called_once_with()
        more.set()
