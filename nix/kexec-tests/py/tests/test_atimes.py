"""The access-time comparison around ``check`` and ``activate``."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from nails_kexec import atimes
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
        if atimes.READERS in commands[0].replace("'\"'\"'", "'"):
            return self.trace
        return ""

    def execute(self, command: str, timeout: int | None = None) -> tuple[int, str]:
        return 0, self.said

    def wait_until_succeeds(self, command: str, timeout: int) -> None:
        self.ran.append(command)

    def log(self, text: str) -> None:
        self.logged.append(text)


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
        self.assertEqual(scan(FakeMachine([CONTROL, CONTROL | {"/a"}, {"/b"}])), [])

    def test_a_blind_or_hiding_control_fails(self) -> None:
        self.assertIn("does not show", scan(FakeMachine([set(), set()]))[0])
        hiding = CONTROL | {"/etc/systemd/system.conf"}
        self.assertIn("system.conf", scan(FakeMachine([hiding, set()]))[0])

    def test_a_read_only_one_control_saw_hides_nothing(self) -> None:
        machine = FakeMachine([CONTROL])
        machine.scans = [CONTROL | {"/a"}, CONTROL, CONTROL, *[CONTROL | {"/a"}] * 3]
        self.assertIn("/a", scan(machine)[0])

    def test_the_log_names_who_read_what_a_run_stamped(self) -> None:
        machine = FakeMachine([CONTROL, CONTROL])
        self.assertEqual(scan(machine), [])
        kept = [line for line in machine.logged if line.startswith(MARK)]
        # A green cell keeps these lines alone.
        runs = ["control 1", "control 2", "control 3", "check 1", "idle for 1 s"]
        for run in runs:
            with self.subTest(run=run):
                self.assertTrue(any(f"atimes: {run} stamped" in k for k in kept))
                self.assertTrue(
                    any(f"atimes: {run}: 3.0 after: systemd-1" in k for k in kept)
                )

    def test_a_trace_that_records_nothing_breaks_off(self) -> None:
        machine = FakeMachine([CONTROL, CONTROL])
        machine.trace = ""
        with self.assertRaisesRegex(atimes.AtimeError, "recorded no read"):
            scan(machine)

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
            for step in ("awk", "grep -v", "kill", "sleep infinity")
            if step in ran
        ]
        first = steps.index("sleep infinity")
        self.assertEqual(
            steps[first : first + 5],
            ["sleep infinity", "awk", "grep -v", "kill", "sleep infinity"],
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
            *atimes.plant(),
        ]
        for line in lines:
            with self.subTest(line=line):
                self.assertEqual(self._bash_only(line), [])
        self.assertTrue(self._bash_only("nsenter -t $(< /run/pid) -m true"))


if __name__ == "__main__":
    unittest.main()
