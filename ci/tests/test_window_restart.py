"""The Restart cell's reading of the screen and of what a process holds."""

from __future__ import annotations

import contextlib
import importlib.util
import json
import queue
import socket
import sys
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

SOURCE = Path(__file__).resolve().parents[2] / "nix/window-tests/window_restart.py"
sys.path.insert(0, str(SOURCE.parent))
SPEC = importlib.util.spec_from_file_location("window_restart", SOURCE)
assert SPEC is not None and SPEC.loader is not None
window_restart = importlib.util.module_from_spec(SPEC)
sys.modules["window_restart"] = window_restart
SPEC.loader.exec_module(window_restart)
window_screen = window_restart.window_screen

HEAD = (
    "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num"
    "\tleft\ttop\twidth\theight\tconf\ttext\n"
)


def tsv(*words: tuple[int, int, int, str]) -> str:
    """A table of words: their line, left and top, and text, each 60 by 30."""
    return HEAD + "".join(
        f"5\t1\t{line}\t1\t1\t{at}\t{left}\t{top}\t60\t30\t90\t{text}\n"
        for at, (line, left, top, text) in enumerate(words)
    )


class ScreenTest(unittest.TestCase):
    def test_a_label_is_clicked_in_its_middle_on_the_real_screen(self) -> None:
        lines = window_screen.lines_of(
            tsv((1, 300, 600, "Enter"), (1, 390, 600, "by"), (1, 480, 600, "Restart"))
        )
        self.assertEqual(window_screen.place(lines, "Enter by Restart"), (140, 205))
        self.assertIsNone(window_screen.place(lines, "Shut Down"))

    def test_the_button_is_the_lowest_place_that_reads_its_label(self) -> None:
        lines = window_screen.lines_of(
            tsv(
                (1, 300, 900, "Down"),
                (2, 300, 300, "Down?"),
            )
        )
        self.assertEqual(window_screen.place(lines, "Down"), (110, 305))

    def test_enter_is_the_one_beside_check(self) -> None:
        lines = window_screen.lines_of(
            tsv(
                (1, 300, 1200, "Enter"),
                (2, 300, 900, "Enter\u2026"),
                (2, 600, 900, "Check"),
            )
        )
        self.assertEqual(window_screen.place(lines, "Enter", "Check"), (110, 305))

    def test_a_sentence_below_that_names_the_row_is_not_the_row(self) -> None:
        lines = window_screen.lines_of(
            tsv(
                (1, 300, 600, "Verify"),
                (2, 300, 900, "before"),
                (2, 390, 900, "Verify"),
            )
        )
        self.assertEqual(window_screen.place(lines, "Verify"), (110, 205))

    def test_a_questions_heading_is_not_its_button(self) -> None:
        # Its two buttons read as one line.
        lines = window_screen.lines_of(
            tsv(
                (1, 300, 600, "Enter?"),
                (2, 300, 900, "Cancel"),
                (2, 600, 900, "Enter"),
            )
        )
        self.assertEqual(window_screen.place(lines, "Enter"), (210, 305))

    def test_beside_is_the_same_height_not_the_same_line(self) -> None:
        # The two buttons are read from two pictures.
        lines = window_screen.lines_of(
            tsv((1, 300, 1200, "Enter"), (2, 300, 900, "Enter"))
        ) + window_screen.lines_of(tsv((1, 600, 903, "Check")))
        self.assertEqual(window_screen.place(lines, "Enter", "Check"), (110, 305))
        self.assertIsNone(window_screen.place(lines, "Enter", "Cancel"))


class HoldsTest(unittest.TestCase):
    MAPS = "7f00-7f01 r-xp 00000000 fd:0a 12 /mnt/volume/gui/lib/libc.so.6\n"
    MOUNTS = "30 20 253:10 / /mnt/volume rw - ext4 /dev/mapper/volume rw\n"

    def test_a_mapped_file_and_a_mount_of_the_volume_show(self) -> None:
        held = window_restart.holds("253:10", self.MAPS, self.MOUNTS)
        self.assertEqual(held, [self.MAPS.strip(), self.MOUNTS.strip()])

    def test_another_file_system_does_not(self) -> None:
        self.assertEqual(window_restart.holds("253:1", self.MAPS, self.MOUNTS), [])


class Qemu:
    """QEMU's answers for a decoy and a volume drive, paused at a power-off."""

    def __init__(self, counts: dict[str, int]) -> None:
        self.counts = counts
        self.recorded: list[str] = []
        self.pending_events: queue.Queue[dict[str, Any]] = queue.Queue()
        self.pending_events.put({"event": "RTC_CHANGE", "data": {}})
        self.pending_events.put(
            {"event": "SHUTDOWN", "data": {"reason": "guest-shutdown"}}
        )

    def _drive(self, node: str, image: dict[str, Any]) -> dict[str, Any]:
        bitmaps = [{"name": window_restart.WRITES, "count": self.counts[node]}]
        return {
            "inserted": {
                "ro": False,
                "node-name": node,
                "image": image,
                "dirty-bitmaps": bitmaps if node in self.recorded else [],
            }
        }

    def send(self, command: str, args: dict[str, Any]) -> dict[str, Any]:
        if command == "query-status":
            return {"return": {"status": "shutdown"}}
        if command == "block-dirty-bitmap-add":
            self.recorded.append(args["node"])
            return {"return": {}}
        below = {"filename": "/nix/store/x-kexec-disk-whole-luks2-lts/disk.qcow2"}
        return {
            "return": [
                {"device": "cd"},
                self._drive("#root", {"filename": "/tmp/vm-state/machine.qcow2"}),
                self._drive(
                    "#volume", {"filename": "/var/tmp/vl.x", "backing-image": below}
                ),
            ]
        }


class SessionEndTest(unittest.TestCase):
    def restart(self, counts: dict[str, int]) -> Any:
        machine = mock.Mock(qmp_client=Qemu(counts))
        return window_restart.Restart(
            mock.Mock(machine=machine), "gui", "hold", "/dev/volume", "shot"
        )

    def test_the_writes_of_the_session_are_counted_for_each_drive(self) -> None:
        restart = self.restart({"#root": 512, "#volume": 4096})
        restart._record_writes()
        self.assertEqual(restart._written(), {"decoy": 512, "volume": 4096})

    def test_the_stick_step_puts_the_windows_entry_back(self) -> None:
        said: list[str] = []
        opened = {"ok": True, "data": {"window_pid": 7, "helper_pid": 8}}

        def succeed(*commands: str) -> str:
            said.extend(commands)
            if commands[0].startswith("readlink"):
                return commands[0]
            return json.dumps(opened)

        machine = mock.Mock()
        machine.succeed = succeed
        machine.execute.side_effect = [(1, "busy"), (0, "")]
        restart = window_restart.Restart(
            mock.Mock(machine=machine), "gui", "hold", "/dev/volume", "shot"
        )
        with mock.patch.object(restart, "sleeper", return_value=9):
            restart.unplug()
        self.assertIn("grep -q ' /run/stick ' /proc/9/mountinfo", said)
        entry, kept = "/gui/bin/session", window_restart.KEPT_ENTRY
        self.assertIn(f"mv {entry} {kept} && mv /gui/hold {entry}", said)
        self.assertEqual(said[-1], f"mv {kept} {entry}")

    def test_a_long_page_is_read_to_its_end_and_back(self) -> None:
        restart = self.restart({"#root": 0, "#volume": 0})
        pressed: list[str] = []
        moved: list[tuple[int, int]] = []
        with (
            mock.patch.object(restart, "size", return_value=(1280, 800)),
            mock.patch.object(
                restart, "move", side_effect=lambda *at: moved.append(at)
            ),
            mock.patch.object(restart, "button", side_effect=pressed.append),
            mock.patch.object(window_restart.time, "sleep"),
        ):
            for _ in range(2 * window_restart.SCROLLS + 1):
                restart.scroll()
        half = 3 * window_restart.SCROLLS
        self.assertEqual(
            pressed, ["wheel-down"] * half + ["wheel-up"] * half + ["wheel-down"] * 3
        )
        self.assertEqual(set(moved), {(640, 400)})

    def sleeping(
        self, state: str, lines: list[list[str]], fd: str
    ) -> tuple[Any, list[str]]:
        """A Restart whose service is in ``state`` with the command ``lines``
        one after the other and a file of the device ``fd`` open, and the
        commands it ran. The kernel's name for it is NixOS's for a sleep."""
        left = list(lines)
        ran: list[str] = []

        def succeed(command: str) -> str:
            ran.append(command)
            if command.startswith("command -v "):
                return f"/run/bin/{command.split()[-1]}\n"
            if command.startswith("systemctl show"):
                return f"MainPID=7\nActiveState={state}\n"
            if "kexec_loaded" in command:
                return "0\n"
            return f"{fd}\n" if command.startswith("stat") else ""

        machine = mock.Mock(succeed=succeed)

        def execute(command: str) -> tuple[int, str]:
            if "/cmdline" in command:
                line = left.pop(0) if len(left) > 1 else left[0]
                return 0, "".join(f"{word}\n" for word in line)
            return 0, "/run/current-sy\n" if "/comm" in command else "status=127/n/a"

        machine.execute.side_effect = execute
        restart = window_restart.Restart(
            mock.Mock(machine=machine), "gui", "hold", "/dev/volume", "shot"
        )
        restart.device = "253:10"
        return restart, ran

    def test_the_program_that_keeps_the_volume_busy_has_to_run_and_hold_it(
        self,
    ) -> None:
        sleep = ["/run/bin/sleep", "infinity"]
        ended: list[str] = []
        for state, lines, fd, why in (
            ("active", [sleep], "253:10", None),
            ("failed", [ended], "253:10", "does not run .failed.:\nstatus=127"),
            ("active", [sleep], "0:5", "holds 0:5, not 253:10"),
        ):
            restart, ran = self.sleeping(state, lines, fd)
            steps = ("click", "answer", "holds_nothing", "wait_for")
            with contextlib.ExitStack() as patched, self.subTest(why):
                for step in steps:
                    patched.enter_context(mock.patch.object(restart, step))
                if why is not None:
                    with self.assertRaisesRegex(AssertionError, why):
                        restart.refused_late()
                    continue
                restart.refused_late()
                start = next(c for c in ran if c.startswith("systemd-run"))
                self.assertIn("/run/bin/sh -c 'exec /run/bin/sleep infinity", start)

    def test_a_service_counts_only_once_it_is_the_sleep_itself(self) -> None:
        sleep = ["/run/bin/sleep", "infinity"]
        for before in (
            ["/run/bin/sh", "-c", "exec /run/bin/sleep infinity < /x"],
            ["/run/bin/unshare", "--mount", "--", *sleep],
        ):
            restart, _ = self.sleeping("active", [before, before, sleep], "253:10")
            with (
                self.subTest(before[0]),
                mock.patch.object(window_restart.time, "sleep") as waited,
            ):
                self.assertEqual(restart.sleeper("unit", "{sleep} infinity"), 7)
                self.assertEqual(waited.call_count, 2)

    def test_another_system_that_comes_up_ends_the_wait_by_its_root(self) -> None:
        for root, why in (
            ("nails-root", "the hidden system came up, no refusal: .*'Programs'"),
            ("", "a system with the root '' came up"),
        ):
            ours, theirs = socket.socketpair()
            with ours, theirs, self.subTest(root):
                machine = mock.Mock(shell=ours)
                machine.succeed.return_value = f"{root}\n"
                restart = window_restart.Restart(
                    mock.Mock(machine=machine), "gui", "hold", "/dev/volume", "shot"
                )
                restart.still_the_same_system("Programs")
                machine.connect.assert_not_called()
                theirs.sendall(b"Spawning backdoor root shell...\n")
                with self.assertRaisesRegex(AssertionError, why):
                    restart.wait_for("Programs")
                machine.connect.assert_called_once_with()

    def test_only_the_hidden_root_with_the_decoys_name_is_an_arrival(self) -> None:
        for roots, names, why in (
            (["", "nails-root"], ["machine", "machine"], ""),
            (["", ""], ["machine", "machine"], "arrived on a system with the root ''"),
            (["", "nails-root"], ["machine", "volume"], "hidden system is 'volume'"),
            (["nails-root", "nails-root"], ["machine", "machine"], "'nails-root' too"),
        ):
            said = {window_restart.ROOT_NAME: iter(roots), "hostname": iter(names)}

            def succeed(command: str, said: Any = said) -> str:
                part = next((part for part in said if command.endswith(part)), "")
                return f"{next(said[part])}\n" if part else ""

            machine = mock.Mock(succeed=succeed)
            restart = window_restart.Restart(
                mock.Mock(machine=machine), "gui", "hold", "/dev/volume", "shot"
            )
            failure = self.assertRaisesRegex(AssertionError, why)
            with (
                self.subTest(why),
                mock.patch.object(restart, "answer"),
                mock.patch.object(restart, "click"),
                failure if why else contextlib.nullcontext(),
            ):
                restart.arrive()
                self.assertEqual(restart.report["arrived"]["root"], "nails-root")

    def test_a_refusal_fails_with_the_id_and_text_of_every_row(self) -> None:
        said = {
            "activate": "Reads the volume.\nrefused: a program uses it (volume-busy)\n",
            "--scope --quiet /mnt": "ready    unit: a scope\n",
            "check": "ready    unit: ok\nrefused  volume-busy: a program uses it\n",
        }
        machine = mock.Mock()
        machine.execute = lambda command, timeout=0: (
            0,
            next((text for part, text in said.items() if part in command), ""),
        )
        trace = mock.Mock(machine=machine)
        trace.operator = lambda command: f"operator: {command}"
        restart = window_restart.Restart(trace, "gui", "hold", "/dev/volume", "shot")
        page = [[("Refused", 416, 255, 80, 20)]]
        with (
            mock.patch.object(restart, "still_the_same_system"),
            mock.patch.object(restart, "screen", return_value=page),
            mock.patch.object(restart, "scroll"),
            self.assertRaises(AssertionError) as failed,
        ):
            restart.wait_for("Shut Down and Enter", fail=window_restart.REFUSED)
        text = str(failed.exception)
        for row in (
            "activate: refused: a program uses it (volume-busy)",
            "check: refused  volume-busy: a program uses it",
            "check outside the desktop: refuses nothing",
        ):
            self.assertIn(row, text)

    def test_the_check_asks_as_the_operator_and_fails_at_a_refusal(self) -> None:
        asked: list[str] = []
        said = "ready    unit: a scope\n"

        def execute(command: str, timeout: int) -> tuple[int, str]:
            asked.append(command)
            return 0, said

        machine = mock.Mock(execute=execute)
        trace = mock.Mock(machine=machine)
        trace.operator = lambda command: f"operator: {command}"
        restart = window_restart.Restart(trace, "gui", "hold", "/dev/volume", "shot")
        restart.check("with the window open")
        self.assertRegex(asked[0], r"^operator: systemd-run --user --scope .* sudo ")
        said += "refused  volume-busy: a program uses it\n"
        with self.assertRaisesRegex(AssertionError, "with the window open"):
            restart.check("with the window open")

    def test_the_reason_of_the_power_off_is_qemus(self) -> None:
        restart = self.restart({"#root": 0, "#volume": 0})
        self.assertEqual(restart._wait_for_power_off(1), "guest-shutdown")
        self.assertEqual(restart._wait_for_power_off(1), "no SHUTDOWN event")

    def test_what_a_failed_status_reads_like_is_an_error(self) -> None:
        for text in ("The session's status could not be read", "nails: Error: x"):
            self.assertRegex(text, window_restart.ERRORS)
        self.assertNotRegex(
            "This session started from the volume by restart. End Session",
            window_restart.ERRORS,
        )


if __name__ == "__main__":
    unittest.main()
