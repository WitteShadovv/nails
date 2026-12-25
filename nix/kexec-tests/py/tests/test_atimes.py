"""The access-time comparison around ``check`` and ``activate``."""

from __future__ import annotations

import base64
import contextlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from nails_kexec import atimes, limit
from nails_kexec.bitmaps import MARK

CONTROL = {atimes.PROBE, "/nix/store/x/bin/nsenter"}


#: A record as the kernel prints it: systemd reads the link before and after the
#: times are set back, the harness reads it on its ``noatime`` mounts, a program
#: that ended looks a name up, and the driver's shell reads the probe.
TRACED = """# tracer: nop
   systemd-1  [000] d..2.  1.0: read: (touch_atime+0x0/0x2) name="static" parent="etc" flags=0x20
   systemd-1  [000] .....  1.1: sched_process_fork: comm=systemd pid=1 child_comm=systemd child_pid=7
        sh-7  [001] .....  1.2: sched_process_exec: filename=/bin/sh pid=7 old_pid=7
      find-8  [001] .....  2.0: sched_process_exec: filename=/bin/find pid=8 old_pid=8
      find-8  [001] d..2.  2.1: read: (touch_atime+0x0/0x2) name="static" parent="etc" flags=0x28
      find-8  [001] .....  2.5: sched_process_exec: filename=/bin/find pid=8 old_pid=8
   systemd-1  [000] d..2.  3.0: read: (touch_atime+0x0/0x2) name="static" parent="etc" flags=0x20
   systemd-1  [000] d..2.  3.1: read: (touch_atime+0x0/0x2) name="static" parent="etc" flags=0x20
        sh-7  [001] .....  3.9: sched_process_fork: comm=sh pid=7 child_comm=sh child_pid=9
       a b-9  [001] d..2.  4.0: name: (a+0x1/0x2 <- getname_flags) name="/etc/group"
      bash-20 [001] d..2.  5.0: read: (touch_atime+0x0/0x2) name="kexec-atimes-probe" parent="etc" flags=0x20
"""  # noqa: E501


class FakeMachine:
    """A decoy whose scans answer ``scans`` in turn, the first of them, the
    control's, for each of its runs."""

    def __init__(
        self, scans: list[set[str]], options: str = "rw,relatime", said: str = "ok"
    ) -> None:
        self.scans = scans[:1] * atimes.TRIES + scans[1:]
        self.options = options
        self.trace = TRACED
        self.read = 0
        self.logged: list[str] = []
        self.said = said
        self.ran: list[str] = []

    def succeed(self, *commands: str, timeout: int | None = None) -> str:
        self.ran += commands
        if commands[0].startswith("findmnt"):
            return self.options + "\n"
        if "awk" in commands[0]:
            # The last scan is the idle stretch's.
            return "\n".join(sorted(self.scans.pop(0) if self.scans else ()))
        return ""

    def execute(self, command: str, timeout: int | None = None) -> tuple[int, str]:
        if atimes.READERS in command.replace("'\"'\"'", "'"):
            self.ran.append(command)
            return self.read, "" if self.read else f"/run/r {len(self.trace)}\n"
        if piece := re.search(r"dd if=/run/r bs=(\d+) skip=(\d+) ", command):
            size, at = int(piece[1]), int(piece[2])
            return 0, self.trace[at * size :][:size]
        return 0, self.said

    def wait_until_succeeds(self, command: str, timeout: int) -> None:
        self.ran.append(command)

    def log(self, text: str) -> None:
        self.logged.append(text)


class Console:
    """A decoy whose shell runs here, with its files in ``tmp``. An answer takes
    the way of a real one: the kernel writes 2 kB at a time and QEMU drops what the
    driver's socket does not take. This driver is as slow as one can be: it reads
    once all is said."""

    def __init__(self, tmp: str) -> None:
        self.tmp = tmp
        base = Path(tmp, "instances/kexec-atimes")
        base.mkdir(parents=True)
        self.trace, self.on = base / "trace", base / "tracing_on"
        self.trace.write_text("# a header\nan event\n")
        self.on.write_text("1\n")
        self.swaps = {
            atimes.TRACING: tmp,
            "/run/kexec-atimes/": f"{tmp}/",
            f"-k 5 {atimes.READ_LIMIT} ": "-k 5 1 ",
            f"-lt {atimes.READ_WAIT} ": "-lt 5 ",
        }
        self.logged: list[str] = []

    def execute(self, command: str, timeout: int | None = None) -> tuple[int, str]:
        for old, new in self.swaps.items():
            command = command.replace(old, new)
        # The pipe closes only once nothing holds it, as the driver's.
        done = subprocess.run(
            ["sh", "-c", command], capture_output=True, check=False, timeout=30
        )
        answer = base64.b64encode(done.stdout)
        parts = [answer[at : at + 2048] for at in range(0, len(answer), 2048)]
        qemu, driver = socket.socketpair()
        with qemu, driver:
            qemu.setblocking(False)
            for part in [*parts, b"\n"]:
                with contextlib.suppress(BlockingIOError):
                    qemu.send(part)
            driver.settimeout(1)
            said = b""
            while not said.endswith(b"\n"):
                said += driver.recv(4096)
        return done.returncode, base64.b64decode(said).decode()

    def log(self, text: str) -> None:
        self.logged.append(text)


class Dead(FakeMachine):
    """A decoy that answers nothing until QEMU is killed."""

    def __init__(self) -> None:
        super().__init__([])
        self.process = mock.Mock()
        self.gone = threading.Event()
        self.process.kill = self.gone.set
        self.qmp_client = None

    def succeed(self, *commands: str, timeout: int | None = None) -> str:
        if not self.gone.wait(20):
            raise AssertionError("nothing ended the wait")
        raise BrokenPipeError("the guest is gone")

    def execute(self, command: str, timeout: int | None = None) -> tuple[int, str]:
        return 0, self.succeed(command)


def scan(machine: FakeMachine) -> list[str]:
    def detached(_machine: Any, _unit: str, _command: str) -> None:
        pass

    return atimes.scan(machine, detached, {"check": ("check", "ok")}, "/mnt/v")


class AtimesTest(unittest.TestCase):
    def test_a_command_that_stamps_nothing_of_its_own_passes(self) -> None:
        self.assertEqual(scan(FakeMachine([CONTROL, CONTROL])), [])

    def test_the_decoy_is_at_rest_before_the_times_are_set_back(self) -> None:
        machine = FakeMachine([CONTROL, CONTROL])
        scan(machine)
        order = [
            next(i for i, ran in enumerate(machine.ran) if wanted in ran)
            for wanted in (
                "> /etc/modprobe.d/kexec-atimes.conf",
                atimes.AT_REST,
                atimes.DEVICE_EVENT,
                atimes.aged("true"),
            )
        ]
        self.assertEqual(order, sorted(order))

    def test_a_decoy_is_at_rest_only_when_nothing_is_under_way(self) -> None:
        rest = {
            "jobs": "",
            "comm": "agetty",
            "global": "4",
            "tentative": "",
            "mon": "",
            "events": "KERNEL - the kernel uevent",
        }
        busy = {
            "jobs": "1",
            "comm": "login",
            "global": "",
            "tentative": "6",
            "mon": "x",
            "events": "KERNEL[22.536318] change /devices/platform/regulatory.0",
        }
        script = (
            'set -euo pipefail; systemctl() { printf %s "$jobs"; }; '
            'timeout() { case "$2" in ip) printf %s "$mon";; '
            '*) printf %s "$events"; return 124;; esac; }; '
            'ip() { case "$*" in *global) printf %s "$global";; '
            '*tentative) printf %s "$tentative";; esac; }; '
        )
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "1").mkdir()
            script += atimes.AT_REST.replace("/proc/", f"{tmp}/")
            for change in ({}, *({key: value} for key, value in busy.items())):
                now = {**rest, **change}
                Path(tmp, "1", "comm").write_text(now["comm"] + "\n")
                with self.subTest(change=change):
                    env = {"PATH": os.environ["PATH"], **now}
                    done = subprocess.run(["bash", "-c", script], env=env, check=False)
                    self.assertEqual(done.returncode == 0, not change)

    def test_a_path_stamped_every_time_fails(self) -> None:
        runs = [CONTROL | {"/etc/x"}] * atimes.TRIES
        found = scan(FakeMachine([CONTROL, *runs]))
        self.assertEqual(found, ["check changed 1 access times: /etc/x"])

    def test_another_programs_read_does_not_count(self) -> None:
        runs = [CONTROL | {"/a"}, CONTROL | {"/b"}]
        self.assertEqual(scan(FakeMachine([CONTROL, *runs])), [])

    def test_a_scan_that_is_blind_after_a_command_fails(self) -> None:
        machine = FakeMachine([CONTROL, CONTROL])
        self.assertEqual(scan(machine), [])
        reads = machine.ran.count(f"read -r _ < {atimes.PROBE}")
        self.assertEqual(reads, atimes.TRIES + 1)
        found = scan(FakeMachine([CONTROL, set()]))
        self.assertEqual(
            found, [f"check 1: the scan does not show the read of {atimes.PROBE}"]
        )
        found = scan(FakeMachine([CONTROL, CONTROL | {"/a"}, set()]))
        self.assertEqual(
            found, [f"check 2: the scan does not show the read of {atimes.PROBE}"]
        )

    def test_a_blind_or_hiding_control_fails(self) -> None:
        self.assertIn("does not show", scan(FakeMachine([set(), set()]))[0])
        hiding = CONTROL | {"/etc/systemd/system.conf"}
        self.assertIn("system.conf", scan(FakeMachine([hiding, set()]))[0])

    def test_a_read_only_one_control_saw_hides_nothing(self) -> None:
        machine = FakeMachine([CONTROL])
        machine.scans = [CONTROL | {"/a"}, CONTROL, CONTROL, *[CONTROL | {"/a"}] * 3]
        self.assertIn("/a", scan(machine)[0])

    def _explained(self, machine: FakeMachine) -> list[str]:
        """The runs whose readers the log names."""
        named = [line.split("atimes: ")[1:] for line in machine.logged]
        runs = [said[0].split(":")[0] for said in named if "3.0 after: " in said[-1]]
        reads = [ran for ran in machine.ran if atimes.ENDED in ran]
        self.assertEqual(len(reads), len(runs))
        return runs

    def test_a_green_run_reads_the_record_once(self) -> None:
        machine = FakeMachine([CONTROL, CONTROL])
        self.assertEqual(scan(machine), [])
        for run in ("control 1", "control 2", "control 3", "check 1", "idle for 1 s"):
            said = f"{MARK}: atimes: {run} stamped"
            self.assertTrue(any(line.startswith(said) for line in machine.logged), run)
        self.assertEqual(self._explained(machine), ["control 1"])

    def test_the_log_names_who_read_what_the_control_did_not_stamp(self) -> None:
        machine = FakeMachine([CONTROL, *[CONTROL | {"/etc/x"}] * atimes.TRIES])
        self.assertEqual(len(scan(machine)), 1)
        runs = ["control 1", "check 1", "check 2", "check 3"]
        self.assertEqual(self._explained(machine), runs)
        # A path that is missing needs no reader, one of a later control does.
        machine = FakeMachine([CONTROL])
        machine.scans = [CONTROL, {atimes.PROBE}, CONTROL | {"/a"}, {atimes.PROBE}]
        self.assertEqual(scan(machine), [])
        self.assertEqual(self._explained(machine), ["control 1", "control 3"])

    def test_a_trace_that_records_nothing_breaks_off(self) -> None:
        machine = FakeMachine([CONTROL, CONTROL])
        machine.trace = ""
        with self.assertRaisesRegex(atimes.AtimeError, "recorded no read"):
            scan(machine)

    def test_a_trace_that_cannot_be_read_is_said_and_fails_nothing(self) -> None:
        for read, trace, said in (
            (124, "", "was not read (124)"),
            (0, f"{TRACED}{atimes.ENDED} 124\n", f"(0): {atimes.ENDED} 124"),
            (0, "x" * atimes.READ_BYTES, "was cut at"),
        ):
            with self.subTest(said=said):
                machine = FakeMachine([CONTROL, CONTROL])
                machine.read, machine.trace = read, trace
                self.assertEqual(scan(machine), [])
                self.assertTrue(any(said in line for line in machine.logged))

    def test_a_cut_line_and_a_fault_are_shown_as_they_are(self) -> None:
        at = "systemd-1 [000] d..2. 3.5: read: (touch_atime+0x0/0x2) "
        shown = "3.5 after: systemd-1 (in /init.scope) left a broken read: "
        probe = "(touch_atime+0x0/0x2) "
        for what in (
            'name="static"',
            'name="static" parent="e',
            'name="static" parent=(fault) flags=0x20',
            'name="static" parent="etc" flags=0x',
            'name="static" parent="etc" flags=(fault)',
        ):
            with self.subTest(what=what):
                lines = atimes.readers(f"{TRACED}{at}{what}\n", "1 /init.scope\n")
                self.assertEqual(lines[-1], f"{shown}{probe}{what}")
                self.assertEqual(lines[:-1], atimes.readers(TRACED, "1 /init.scope\n"))
        name = "systemd-1 [000] d..2. 3.5: name: (a+0x1/0x2 <- b) name=(fault)\n"
        self.assertIn("left a broken name", atimes.readers(TRACED + name, "")[-1])
        # A start that lost its file name is no find and breaks nothing off.
        cut = "find-8 [001] ..... 2.7: sched_process_exec: filena\n"
        self.assertEqual(atimes.events(TRACED + cut), atimes.events(TRACED))

    def test_a_line_that_is_no_event_is_shown_and_only_so_many(self) -> None:
        lost = "CPU:1 [LOST 7 EVENTS]\n"
        self.assertEqual(
            atimes.readers(lost, ""), ["not a whole line: CPU:1 [LOST 7 EVENTS]"]
        )
        lines = atimes.readers(lost * (atimes.SHOWN + 2), "")
        self.assertEqual(len(lines), atimes.SHOWN + 1)
        self.assertEqual(lines[-1], "2 more lines that are not whole")

    def test_the_record_stops_for_its_read_and_runs_again_after(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(atimes, "quiet", str),
        ):
            console = Console(tmp)
            self.assertEqual(atimes.record(console), ("an event\n", True))
            self.assertEqual(console.on.read_text(), "0\n")
            console.execute(atimes.FORGET)
            left = console.trace.read_text(), console.on.read_text()
            self.assertEqual(left, ("\n", "1\n"))
            self.assertEqual(console.logged, [])
            # Longer than what is kept, and one that never comes to its end.
            console.trace.write_text("an event\n" * 10_000)
            console.swaps[f"head -c {atimes.READ_BYTES} "] = "head -c 80000 "
            with mock.patch.object(atimes, "READ_BYTES", 80_000):
                trace, whole = atimes.record(console)
            self.assertEqual((len(trace), whole), (80_000, False))
            console.trace.unlink()
            os.mkfifo(console.trace)
            ended = f"{atimes.ENDED} 124\n", False
            self.assertEqual(atimes.record(console), ended)
            self.assertEqual(sorted(os.listdir(tmp)), ["instances"])

    def test_a_driver_that_reads_late_loses_nothing_of_a_long_record(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(atimes, "quiet", str),
        ):
            console = Console(tmp)
            events = "".join(f"event {n}\n" for n in range(80_000))
            console.trace.write_text(events)
            self.assertEqual(atimes.record(console), (events, True))
            self.assertEqual(console.logged, [])

    def test_a_record_that_arrives_in_part_is_said(self) -> None:
        machine = FakeMachine([])
        answers = [(0, f"/run/r {atimes.PIECE + 9}\n"), (0, "ab"), (1, ""), (0, "")]
        with mock.patch.object(machine, "execute", side_effect=answers):
            self.assertEqual(atimes.record(machine), ("ab", False))
        size = atimes.PIECE + 9
        self.assertIn(f"{size - 2} of the trace's {size} bytes", machine.logged[-1])

    def test_what_no_signal_ends_holds_nothing_up_and_is_named(self) -> None:
        # Each stands for a call that never returns from the kernel.
        read = f"timeout -k 5 {atimes.READ_LIMIT} sed", "sh -c 'sleep 60; :' sed"
        stop = f"echo 0 > {atimes.TRACE}/tracing_on", "sleep 60"
        for old, new in (read, stop):
            with (
                self.subTest(old=old),
                tempfile.TemporaryDirectory() as tmp,
                mock.patch.object(atimes, "quiet", str),
            ):
                console = Console(tmp)
                console.swaps = {old: new, **console.swaps}
                console.swaps[f"-lt {atimes.READ_WAIT} "] = "-lt 2 "
                began = time.monotonic()
                self.assertEqual(atimes.record(console), ("", False))
                said = console.logged[-1]
                for pid in re.findall(r"-(\d+) State:", said):
                    os.kill(int(pid), signal.SIGKILL)
                self.assertLess(time.monotonic() - began, 30)
                self.assertRegex(said, rf"{atimes.ENDED} nothing: .*sleep-\d+ State: S")
                # The record is left alone from then on.
                on = console.on.read_text()
                self.assertEqual(atimes.record(console), ("", False))
                self.assertIn(f"{atimes.ENDED} nothing before", console.logged[-1])
                console.execute(atimes.FORGET)
                self.assertIn("an event", console.trace.read_text())
                self.assertEqual(console.on.read_text(), on)

    def test_a_guest_that_answers_nothing_is_ended_and_the_step_named(self) -> None:
        with mock.patch.object(atimes, "HOST_WAIT", 0.1):
            said = "the access-time trace read took over 0 s and was ended"
            with self.assertRaisesRegex(limit.LimitPassed, said):
                atimes.record(Dead())
            with self.assertRaisesRegex(
                limit.LimitPassed, "the access-time trace reset"
            ):
                atimes.stamped(Dead(), "control 1", lambda: None)

    def test_a_reader_is_named_by_its_unit_or_by_who_started_it(self) -> None:
        self.assertEqual(
            atimes.readers(TRACED, "1 /init.scope\n"),
            [
                "1.0 before: systemd-1 (in /init.scope) read etc/static",
                "3.0 after: systemd-1 (in /init.scope) read etc/static",
                "4.0 after: a b-9 (from /bin/sh-7 < systemd-1 in /init.scope) "
                "asked for /etc/group",
                "5.0 after: bash-20 (ended) read etc/kexec-atimes-probe",
            ],
        )

    def test_a_read_on_a_read_only_mount_says_so(self) -> None:
        read = TRACED.replace("flags=0x20", "flags=0x60")
        self.assertIn(
            "3.0 after: systemd-1 (in /init.scope) read etc/static "
            "on a read-only mount",
            atimes.readers(read, "1 /init.scope\n"),
        )

    def test_a_scope_ends_only_after_its_times_and_reads_are_listed(self) -> None:
        machine = FakeMachine([CONTROL, CONTROL])
        scan(machine)
        steps = [
            step
            for ran in machine.ran
            for step in ("awk", "/^#/d", "kill", "sleep infinity")
            if step in ran
        ]
        first = steps.index("sleep infinity")
        self.assertEqual(
            steps[first : first + 5],
            ["sleep infinity", "awk", "/^#/d", "kill", "sleep infinity"],
        )

    def test_a_refused_probe_leaves_the_others(self) -> None:
        # Each group stands on its own, and a refusal is said.
        with tempfile.TemporaryDirectory() as tmp:
            events = Path(tmp, "instances/kexec-atimes/events")
            for event in ("kexec_atimes/name", "sched/sched_process_exec"):
                (events / event).mkdir(parents=True)
            script = atimes.WATCH.replace(atimes.TRACING, tmp)
            out = subprocess.run(
                ["sh", "-c", f"mountpoint() {{ :; }}; {script}"],
                capture_output=True,
                text=True,
                check=False,
            ).stdout
            on = sorted(
                str(p.relative_to(events).parent) for p in events.rglob("enable")
            )
        self.assertEqual(on, ["kexec_atimes/name", "sched/sched_process_exec"])
        self.assertIn("no probe read", out)
        self.assertIn("no event fork", out)

    def test_a_control_that_reads_the_static_link_fails(self) -> None:
        hiding = CONTROL | {"/etc/static"}
        self.assertIn("/etc/static", scan(FakeMachine([hiding, hiding]))[0])

    def test_the_times_are_set_back_once_the_scope_is_up(self) -> None:
        # The tools that need a decoy are stood in for: the scope's start
        # reads the link, the command reads the file.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "root").mkdir()
            for name in ("link", "file"):
                (base / "root" / name).write_text("x")
            for name, body in (
                ("nsenter", 'shift 3; exec "$@"'),
                ("systemd-run", f'cat {tmp}/root/link >/dev/null; shift 3; exec "$@"'),
            ):
                (base / name).write_text(f"#!/bin/sh\n{body}\n")
                (base / name).chmod(0o755)
            (base / "pid").write_text("1\n")
            command = atimes.aged("sh -c 'cat; stat -c %X " + f"{tmp}/root/link'")
            command = command.replace("/run/kexec-atimes", tmp)
            out = subprocess.run(
                ["sh", "-c", f"printf 'no\\n' | {command}"],
                check=True,
                capture_output=True,
                text=True,
                env={**os.environ, "PATH": f"{tmp}:{os.environ['PATH']}"},
            ).stdout.split()
            begun = int((base / "begun").read_text())
            # The scope outlives the command, whose output is closed all the
            # same, and ends when it is let go of.
            kept = Path("/proc", (base / "kept").read_text().strip())
            up = (kept / "comm").read_text().strip()
            release = atimes.RELEASE.replace("/run/kexec-atimes", tmp)
            for _ in range(2):
                subprocess.run(["sh", "-c", release], check=True)
            self.assertFalse((base / "kept").exists())
            gone = not kept.exists() or ") Z " in (kept / "stat").read_text()
        self.assertEqual((up, gone), ("sleep", True))
        self.assertEqual(out[0], "no", "the command gets its standard input")
        self.assertLess(int(out[1]), begun - 200000, "set back after the start")

    def test_a_command_that_ended_early_fails(self) -> None:
        found = scan(FakeMachine([CONTROL, CONTROL], said="refused"))
        self.assertIn("did not say 'ok'", found[0])

    def test_a_root_without_relatime_breaks_off(self) -> None:
        with self.assertRaises(atimes.AtimeError):
            scan(FakeMachine([], options="rw,noatime"))

    def test_the_comparison_names_the_changed_paths_alone(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            before, after = Path(tmp, "before"), Path(tmp, "after")
            begun = Path(tmp, "begun")
            begun.write_text("100\n")
            # /d was read before the first listing: no later read moves it.
            before.write_text("1.0 /\n1.0 /a b\n1.0 /c\n100.5 /d\n")
            after.write_text("1.0 /\n101.5 /a b\n1.0 /c\n100.5 /d\n102.0 /new\n")
            compare = atimes.CHANGED.split("; ", 1)[1]
            compare = compare.replace(atimes.BEFORE, str(before))
            compare = compare.replace(atimes.AFTER, str(after))
            compare = compare.replace(atimes.BEGUN, str(begun))
            out = subprocess.run(
                ["sh", "-c", compare], check=True, capture_output=True, text=True
            )
        self.assertEqual(out.stdout.splitlines(), ["/a b", "/d"])

    def test_the_namespace_lets_go_of_the_volume(self) -> None:
        self.assertIn("umount /mnt/v", atimes.hold("/mnt/v"))
        self.assertNotIn("{volume}", atimes.hold("/mnt/v"))

    def test_the_init_cell_keeps_its_own_etc_nixos(self) -> None:
        self.assertNotIn("/etc/nixos", "\n".join(atimes.plant(nixos=False)))
        self.assertIn("/etc/nixos/flake.nix", "\n".join(atimes.plant()))

    def test_a_power_off_must_show_the_probe_and_not_the_entrys_tools(self) -> None:
        self.assertEqual(atimes.judge_off({atimes.PROBE}), [])
        self.assertIn("do not show", atimes.judge_off(set())[0])
        hiding = {atimes.PROBE, "/nix/store/x-path/bin/busctl"}
        self.assertIn("busctl", atimes.judge_off(hiding)[0])

    @unittest.skipUnless(
        all(shutil.which(t) for t in ("mkfs.ext4", "debugfs", "sfdisk")),
        "needs e2fsprogs and sfdisk",
    )
    def test_a_drive_shows_what_was_stamped_since(self) -> None:
        tools = {t: str(shutil.which(t)) for t in ("debugfs", "sfdisk")}
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp, "disk.raw")
            subprocess.run(
                ["mkfs.ext4", "-q", "-F", "-I", "256", str(raw), "16M"], check=True
            )
            script = Path(tmp, "script")
            # Three files made at 1000: one read later, one not, and one made
            # after the start.
            lines = []
            for name, made, read in (("a", 1000, 3000), ("b", 1000, 1000)):
                lines += [
                    f"write {script} {name}",
                    f"set_inode_field {name} crtime @{made}",
                    f"set_inode_field {name} atime @{read}",
                ]
            lines += [
                f"write {script} c",
                "set_inode_field c crtime @3000",
                "set_inode_field c atime @3000",
            ]
            script.write_text("\n".join(lines) + "\n")
            subprocess.run(
                ["debugfs", "-w", "-f", str(script), str(raw)],
                check=True,
                capture_output=True,
            )
            found = atimes.offline(raw, tools, 2000)
        self.assertIn("/a", found)
        self.assertFalse({"/b", "/c"} & found, found)

    def test_a_card_goes_only_in_an_entry_and_after_the_prompts(self) -> None:
        self.assertEqual(atimes.judge_link("s", {atimes.GONE}, True), [])
        self.assertEqual(atimes.judge_link("s", set(), False), [])
        waited = {atimes.GONE, atimes.GETTY}
        self.assertIn("still waited", atimes.judge_link("s", waited, True)[0])
        self.assertIn("saw no", atimes.judge_link("s", set(), True)[0])
        self.assertIn("went away", atimes.judge_link("s", {atimes.GONE}, False)[0])

    def test_the_listener_tells_a_waiting_prompt_from_none(self) -> None:
        events = "2: eth0: <BROADCAST>\\nDeleted 2: eth0: <BROADCAST>\\n"
        names = {"agetty": True, ".agetty-wrapped": True, "login": False}
        for name, wanted in names.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                comm = Path(tmp, "1", "comm")
                comm.parent.mkdir()
                comm.write_text(f"{name}\n")
                script = atimes.LISTEN.replace("/proc/", f"{tmp}/")
                script = script.replace("ip -o monitor link", f"printf '{events}'")
                for path, read in ((atimes.GONE, "G"), (atimes.GETTY, "P")):
                    script = script.replace(f"read -r _ < {path}", f"echo {read}")
                    script = script.replace(path, f"{tmp}/{read}")
                out = subprocess.run(
                    ["sh", "-c", script], check=True, capture_output=True, text=True
                )
                self.assertEqual(out.stdout.split(), ["P", "G"] if wanted else ["G"])

    def test_what_the_decoy_logs_before_the_request_is_told(self) -> None:
        mark = f"[   12.900000] {atimes.ORDER_FROM}"
        ask = "[   14.03] systemd-logind[466]: \x1b[0;1;39mkexec requested from client"
        lines = [
            "[   10.000000] systemd[1]: before the mark",
            mark,
            "no time, no line of the log",
            "[   14.475509] e1000e 0000:00:02.0 eth0: NIC Link is Down",
            "[   14.009615] systemd-networkd[327]: eth0: Link DOWN\x1b[0m",
            ask,
            "[   14.106842] systemd[1]: Stopping Getty on tty1...",
        ]
        wanted = [
            "e1000e 0000:00:02.0 eth0: NIC Link is Down",
            "systemd-networkd: eth0: Link DOWN",
        ]
        self.assertEqual(atimes.before_request(lines), wanted)
        self.assertEqual(atimes.before_request([mark, ask]), [])
        for broken in ([mark], [ask]):
            with self.assertRaises(ValueError):
                atimes.before_request(broken)

    def test_a_stamp_every_power_off_sets_must_not_be_missing(self) -> None:
        controls = [{"/a", "/b"}, {"/a"}]
        self.assertEqual(atimes.missing("s", [{"/a"}], controls), [])
        found = atimes.missing("s", [{"/b"}, set()], controls)
        self.assertEqual(found, ["s leaves out 1 access times: /a"])

    @staticmethod
    def _record(kind: int, line: str = "", ended: tuple[int, int] = (0, 0)) -> bytes:
        name = line[-4:].encode()
        packed = atimes.RECORD.pack(kind, line.encode(), name, b"", *ended)
        return packed.ljust(atimes.UTMP, b"\0")

    def test_the_login_records_of_the_last_start_are_compared(self) -> None:
        start, end = self._record(2), self._record(1)
        one, two = (self._record(8, tty, (2, 15)) for tty in ("tty1", "tty2"))
        old = start + self._record(8, "tty9", (2, 9))
        control = {atimes.WTMP: atimes.last_boot(old + start + one + two + end)}
        self.assertEqual(
            control[atimes.WTMP][1], (8, "tty1", "tty1", "", 2, 15), control
        )
        same = {atimes.WTMP: atimes.last_boot(start + two + one + end)}
        self.assertEqual(atimes.judge_logins("s", control, same), [])
        killed = self._record(8, "tty2", (2, 9))
        for data in (start + one + end, start + one + killed + end):
            run = {atimes.WTMP: atimes.last_boot(data)}
            self.assertIn("/var/log/wtmp", atimes.judge_logins("s", control, run)[0])
        failed = {**control, "/var/log/btmp": b"x"}
        self.assertIn("btmp", atimes.judge_logins("s", control, failed)[0])
        self.assertIn("no end", atimes.judge_logins("s", {}, {})[0])

    def test_the_namespace_is_entered_in_a_form_every_sh_knows(self) -> None:
        # Debian's sh is dash: `$(< file)` is empty there, and nsenter got no
        # pid.
        for command in (atimes.quiet("true"), atimes.watched("true")):
            self.assertNotIn("$(<", command)
            self.assertIn(f"read -r at < {atimes.PID} && nsenter -t ", command)

    def test_the_volume_closes_from_the_namespace_without_access_times(self) -> None:
        for nixos in (True, False):
            command = atimes.close("/v", "shut it", nixos)
            self.assertTrue(command.startswith(atimes.quiet("sleep 4")[:-9]), command)
            self.assertIn("&& shut it", command)
        # The store keeps its times; elsewhere the tool itself would be dated.
        self.assertNotIn("umount /v", atimes.close("/v", "true", nixos=False))
        compile(atimes.UNMOUNT, "unmount", "exec")

    def _bash_only(self, line: str) -> list[str]:
        """What a POSIX ``sh`` does not know in ``line`` (shellcheck's SC3xxx)."""
        out = subprocess.run(
            ["shellcheck", "--shell=sh", "--format=json", "-"],
            input=line,
            capture_output=True,
            text=True,
        ).stdout
        return [n["message"] for n in json.loads(out) if 3000 <= n["code"] < 4000]

    def test_every_line_is_one_a_posix_sh_runs(self) -> None:
        # Debian's sh is dash. shellcheck reads no script inside quotes, so
        # the inner ones are asked for on their own too.
        lines = [
            atimes.AGE,
            atimes.CHANGED,
            atimes.SINCE,
            atimes.HOLD.replace("{volume}", "/v"),
            atimes.hold("/v"),
            atimes.quiet("true"),
            atimes.watched("true"),
            atimes.AT_REST,
            atimes.DEVICE_EVENT,
            atimes.WATCH,
            atimes.FORGET,
            atimes.RELEASE,
            atimes.READERS,
            atimes.UNITS.replace("PIDS", "1 2"),
            atimes.close("/v", "true"),
            atimes.close("/v", "true", nixos=False),
            atimes.aged("true"),
            atimes.LISTEN,
            *atimes.plant(),
        ]
        for line in lines:
            with self.subTest(line=line):
                self.assertEqual(self._bash_only(line), [])
        self.assertTrue(self._bash_only("nsenter -t $(< /run/pid) -m true"))


if __name__ == "__main__":
    unittest.main()
