"""Tests for nix/window-tests/window_trace.py, the window's trace test.

The trace test's phases run in a VM that only a GitHub runner with KVM has,
behind a queue. These tests run the whole test against a stub machine, so a
command the harness builds that no shell can parse, or a phase that breaks
on what a guest answers, fails here and not after the queue: every command
it sends is checked with ``bash -n``, and so is every script a command hands
to a shell with ``-c``, at any depth.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import itertools
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Iterable
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest import mock

MODULE = (
    Path(__file__).resolve().parents[2] / "nix" / "window-tests" / "window_trace.py"
)

WINDOW_PID = 201
HELPER_PID = 202
NEUTRAL_PID = 301
LISTING = {
    "mounts": ["/"],
    "walked": 1000,
    "entries": [
        {
            "path": "/var/lib/window-trace-canary/read",
            "kind": "f",
            "read": True,
            "read_at": 1.0,
            "changed": False,
            "modified": False,
        },
        {
            "path": "/var/lib/window-trace-canary/written",
            "kind": "f",
            "read": False,
            "changed": True,
            "modified": True,
        },
    ],
}
MOUNTINFO = (
    "1051 1050 0:34 / / rw,noatime - ext4 /dev/vda rw\n"
    "1052 1051 0:6 / /proc rw,relatime - proc proc rw\n"
)
BUS = (
    "method call time=0.5 sender=:1.4 -> destination=org.freedesktop.DBus serial=2 "
    "path=/org/freedesktop/DBus; interface=org.freedesktop.DBus; member=GetId\n"
    "signal time=1.0 sender=org.freedesktop.DBus -> destination=:1.5 serial=2 "
    "path=/org/freedesktop/DBus; interface=org.freedesktop.DBus; member=NameAcquired\n"
    "method call time=1.1 sender=:1.5 -> destination=org.freedesktop.DBus serial=1 "
    "path=/org/freedesktop/DBus; interface=org.freedesktop.DBus; member=Hello\n"
    "method call time=1.2 sender=:1.5 -> destination=org.a11y.Bus serial=2 "
    "path=/org/a11y/bus; interface=org.a11y.Bus; member=GetAddress\n"
)
JOURNAL = (
    '{"SYSLOG_IDENTIFIER": "x", "MESSAGE": "a line 1"}\n'
    '{"SYSLOG_IDENTIFIER": "sudo", "MESSAGE": "testuser : COMMAND=/mnt/data/nails"}\n'
)
CANARY_WRITE = "/var/lib/window-trace-canary/written"
FATRACE = f"0.5 sh(77): CW {CANARY_WRITE}\n"


sys.path.insert(0, str(MODULE.parent))


def screen_of(text: str) -> Any:
    """window_screen.screen, reading ``text``."""
    return lambda machine: [[(word, 0, 0, 0, 0) for word in text.split()]]


def load(path: Path = MODULE) -> ModuleType:
    spec = importlib.util.spec_from_file_location(path.stem, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # A dataclass looks its module up by name.
    sys.modules[path.stem] = module
    spec.loader.exec_module(module)
    return module


#: The programs whose ``-c`` takes a script.
SHELLS = frozenset({"sh", "bash", "dash", "su"})
#: What a shell runs behind it in a ``&``, up to the ``&`` alone.
BACKGROUND = re.compile(r"([^;\n(){}]*[^;\n(){}&|>])&(?![&>])")


def shell_problems(script: str, depth: int = 0) -> list[str]:
    """Why ``script`` does not parse as bash, and the same for every script
    it passes to a shell with ``-c``."""
    checked = subprocess.run(
        ["bash", "-n", "-c", script], capture_output=True, text=True, check=False
    )
    problems = [f"{script!r}: {checked.stderr.strip()}"] if checked.returncode else []
    # `a && b > /dev/null &` runs in a shell of its own, which keeps the
    # driver's output open as long as b runs: the driver then waits for it.
    problems += [
        f"{script!r}: a shell stays behind {job.strip()!r}"
        for job in BACKGROUND.findall(re.sub(r"'[^']*'", "''", script))
        if re.search(r"&&|\|", job) or ">" not in job
    ]
    # The driver runs a command under `set -e`, where a failing step ends it
    # before the `true` that was to pass it over. A shell of its own does not.
    if depth == 0 and re.search(r";\s*(true|:)\s*$", script):
        problems.append(f"{script!r}: the driver stops before its last step")
    if depth > 4:
        return problems
    try:
        words = shlex.split(script)
    except ValueError as error:
        return problems + [f"{script!r}: {error}"]
    for at, word in enumerate(words[:-1]):
        shells = {earlier.rsplit("/", 1)[-1] for earlier in words[:at]} & SHELLS
        if word == "-c" and shells:
            problems += shell_problems(words[at + 1], depth + 1)
    return problems


class StubMachine:
    """The slice of the NixOS test driver's machine the trace test uses,
    answering as a guest with a desktop, the gate and the window would."""

    def __init__(self, out_dir: str) -> None:
        self.out_dir = out_dir
        self.desktop = "KDE"
        self.commands: list[str] = []
        self.files: dict[str, bytes] = {}
        self.aged: dict[str, Any] = {"aged": 1000, "failed": []}
        #: How often the exit race is won, by whether it is the window's group.
        self.taken = {False: 3, True: 0}
        self.saved = "[0]\nappId=org.kde.konsole\n"
        #: Plasma's setting: it saves the windows with this value alone.
        self.login_mode = "restorePreviousLogout"
        #: What Plasma saves with another value.
        self.saved_anyway = ""
        self.kept = ""
        #: From which look at the files open for writing on one is found.
        self.held_from: int | None = None
        self.looks = 0
        self.cores = {"control": "/var/lib/systemd/coredump/core.x\n"}
        #: What a phase's journal holds beside JOURNAL, by the phase, and what
        #: the disk service's holds, as "disk-service".
        self.says: dict[str, str] = {}
        #: What changed in a phase beside LISTING, by the phase.
        self.changes: dict[str, str] = {}
        self.timers = {"system": ["fwupd-refresh.timer"], "session": ["clean.timer"]}
        #: GNOME Shell's file of the programs in use, before and after the phases.
        self.in_use = {False: "", True: ""}
        #: The access time of what Konsole's name has read once one opened.
        self.konsole_read = 5

    def _file(self, path: str) -> bytes:
        if path.endswith("-listing.json"):
            of = path.rsplit("/", 1)[-1].removesuffix("-listing.json")
            found: dict[str, Any] = copy.deepcopy(LISTING)
            if of in self.changes:
                entry = {**found["entries"][1], "path": self.changes[of]}
                found["entries"].append(entry)
            return json.dumps(found).encode()
        if path.endswith("-journal.jsonl"):
            of = path.rsplit("/", 1)[-1].removesuffix("-journal.jsonl")
            return (JOURNAL + self.says.get(of, "")).encode()
        if path.endswith("-aged.json"):
            return json.dumps(self.aged).encode()
        if path.endswith("-fatrace.txt"):
            return FATRACE.encode()
        return BUS.encode()

    def _answer(self, command: str) -> tuple[int, str]:
        self.commands.append(command)
        if "%.9Z %n" in command:
            return 0, f"9999999999.500000000 {CANARY_WRITE}\n"
        if command.startswith("stat -c %.Y "):
            return 0, "1700000009.25\n"
        if "find /proc/[0-9]*/fd" in command:
            self.looks += 1
            held = self.held_from is not None and self.looks >= self.held_from
            return 0, "/proc/7/fd /home/testuser/lock\n" if held else ""
        if "/etc/os-release" in command:
            return 0, "nixos 26.11\n"
        if command.startswith("id -u"):
            return 0, "1000\n"
        if "kwriteconfig6" in command and "HOME=/home/" not in command:
            return 2, ""
        if "kwriteconfig6" in command:
            self.login_mode = shlex.split(command)[-1].split()[-1]
            return 0, ""
        if "kreadconfig6" in command:
            return 0, f"{self.login_mode}\n"
        if "show-environment" in command:
            said = f"XDG_CURRENT_DESKTOP={self.desktop}\nWAYLAND_DISPLAY=wayland-0"
            return 0, f"{said}\nLANG=C\n"
        if "sudo env" in command:
            return 0, "XDG_CURRENT_DESKTOP=KDE\nPATH=/bin\n"
        if "--json gui" in command:
            chmods = [c for c in self.commands if c.startswith("chmod ")]
            if "UNJUDGED" not in command and chmods and "0555" in chmods[-1]:
                loosened = chmods[-1].split()[-1]
                return 1, f'{{"code": "untrusted_file": "sudo chmod go-r {loosened}"}}'
            if "NAILS_TEST_ADMIT_WINDOW" in command:
                opened = {
                    "ok": True,
                    "data": {"window_pid": WINDOW_PID, "helper_pid": HELPER_PID},
                }
                return 0, json.dumps(opened) + "\n"
            refused = {
                "ok": False,
                "error": {
                    "code": "desktop_unsupported",
                    "message": "this desktop yet (KDE in a wayland session on x 1)",
                },
            }
            return 8, json.dumps(refused) + "\n"
        if "/proc/sys/kernel/core_pattern" in command:
            return 0, "|/lib/systemd/systemd-coredump %P\n"
        if "/var/lib/systemd/coredump" in command:
            who = command.split("window-trace-crash-")[1].split()[0]
            return 0, self.cores.get(who, "")
        if "^(Gid|Groups):" in command:
            return 0, "Gid:\t65534\t65534\t65534\t65534\nGroups:\t \n"
        if "plasmasessionrestorestaterc" in command:
            saves = self.login_mode == "restorePreviousLogout"
            return 0, self.saved if saves else self.saved_anyway
        if "xargs -0r grep -aHioE" in command:
            return 0, self.kept
        if "cat /home/testuser/.local/share/gnome-shell/" in command:
            over = any("control2-aged.json" in c for c in self.commands)
            return 0, self.in_use[over]
        if command.startswith("grep tried"):
            readable = int(any("chmod 0755" in c for c in self.commands))
            return 0, f"tried 9 attached {readable} pipes {readable}\n"
        if "exit-race" in command:
            return 0, f"starts 9 refused 9 taken {self.taken[' 65534 ' in command]}\n"
        if "pgrep -u testuser -f" in command and "|| true" in command:
            konsoles = sum("setsid konsole" in c for c in self.commands)
            return 0, "\n".join(str(7000 + n) for n in range(konsoles))
        if "/.cache -type f -newermt" in command:
            return 0, "/home/testuser/.cache/plasma_theme_default.kcache\n"
        if "pgrep -u testuser -x" in command:
            return 0, f"{NEUTRAL_PID}\n"
        if "journalctl -n 1" in command:
            return 0, "s=1;i=2\n"
        if "--system list --unique" in command:
            return 0, f":1.6 {HELPER_PID} nails root\n"
        if "list --unique" in command:
            return (
                0,
                f":1.5 {WINDOW_PID} session testuser\n:1.6 {HELPER_PID} nails root\n",
            )
        if "list --acquired" in command:
            return 0, "org.example\n"
        if "is-active --quiet packagekit" in command:
            return 3, ""
        if "-xdev -gid 65534" in command:
            return 0, "/var/lib/window-trace-canary/grouped\n"
        if "--type=timer" in command or ".timer" in command:
            timers = self.timers["session" if "--user" in command else "system"]
            if " stop " in command and "stuck" not in command:
                timers.remove(command.split()[-1])
            if "show -P Unit" in command:
                return 0, command.split()[-1].replace(".timer", ".service") + "\n"
            return 0, "\n".join(timers)
        if "stat -c %X" in command:
            return 0, f"{self.konsole_read}\n" * command.count(".desktop")
        if "ps -eo user" in command:
            return 0, "root systemd\ntestuser plasmashell\n"
        if "pgrep -f" in command and "[g]one" in command:
            return 1, ""
        if "readlink /proc/1/ns/mnt" in command:
            return 0, "mnt:[4026531841]\n"
        if "readlink /proc/" in command:
            return 0, "mnt:[4026532999]\n"
        if command.startswith("findmnt -no OPTIONS"):
            return 0, "rw,relatime\n"
        if f"/proc/{HELPER_PID}/comm" in command:
            return 0, "nails\n"
        if "/mountinfo" in command:
            return 0, MOUNTINFO
        if "org.gnome.Shell.Eval" in command:
            return 0, f"(true, '{WINDOW_PID}')\n"
        if "loadScript" in command:
            return (
                0,
                "method return time=1 sender=:1.2 -> destination=:1.9\n   int32 4\n",
            )
        if command.startswith("findmnt -rno TARGET"):
            return 0, "/\n/mnt/data\n/run\n"
        if "date +%s%N" in command:
            return 0, "1000\n"
        stat = re.search(r"stat -c %s (\S+) && sha256sum", command)
        if stat:
            data = self._file(stat.group(1))
            return 0, f"{len(data)}\n{hashlib.sha256(data).hexdigest()}\n"
        piece = re.search(r"tail -c \+(\d+) (\S+) \| head -c (\d+) \| base64", command)
        if piece:
            start, path, length = (
                int(piece.group(1)) - 1,
                piece.group(2),
                int(piece.group(3)),
            )
            return 0, base64.b64encode(
                self._file(path)[start : start + length]
            ).decode()
        return 0, ""

    def succeed(self, command: str, timeout: int | None = None) -> str:
        status, out = self._answer(command)
        assert status == 0, f"{command}: {status}"
        return out

    def execute(self, command: str, **_: Any) -> tuple[int, str]:
        return self._answer(command)

    def wait_until_succeeds(self, command: str, timeout: int = 900) -> str:
        return self.succeed(command)

    def wait_until_fails(self, command: str, timeout: int = 900) -> str:
        self.commands.append(command)
        return ""

    def send_key(self, key: str) -> None:
        pass

    def send_chars(self, chars: str) -> None:
        pass

    def screenshot(self, name: str) -> None:
        pass


class TraceTest(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load()
        page = screen_of("No hidden session runs. Enter one.")
        patch = mock.patch.object(self.module.window_screen, "screen", page)
        patch.start()
        self.addCleanup(patch.stop)
        self.out = tempfile.TemporaryDirectory()
        self.addCleanup(self.out.cleanup)
        self.machine = StubMachine(self.out.name)
        self.trace = self.module.Trace(
            machine=self.machine,
            desktop="KDE",
            distribution="nixos",
            release="26.11",
            shell="[p]lasmashell",
            admitted=False,
            quiet_bin="/nix/store/x-noatime-run/bin/noatime-run",
            walk="/nix/store/x-python3/bin/python3 -I /w.py /a.py",
            engine="/mnt/data/nails",
            config="/mnt/data/config/nails.toml",
            load="/nix/store/x-load/bin/load",
            shot="window-on-test",
            neutral="/nix/store/x-weston/bin/weston-presentation-shm",
        )
        sleep = mock.patch.object(self.module.time, "sleep", lambda _seconds: None)
        sleep.start()
        self.addCleanup(sleep.stop)

    def run_all(self) -> None:
        self.trace.login()
        self.trace.gate()
        self.trace.refresh_packages()
        self.trace.run_timers()
        self.trace.run_phases()
        self.trace.analyse()
        self.assertEqual(self.trace.crash(), [])
        self.assertEqual(self.trace.kept_at_logout(), [])
        self.assertEqual(self.trace.files_holding_the_clip_canary(), [])

    def test_the_session_names_the_desktop_whole_as_the_gate_reads_it(self) -> None:
        self.machine.desktop = "ubuntu:KDE"
        with self.assertRaisesRegex(AssertionError, "ubuntu:KDE"):
            self.trace.login()
        self.trace.desktop = "ubuntu:KDE"
        self.trace.login()

    def test_a_crash_reports_what_the_window_or_its_helper_left(self) -> None:
        self.trace.login()
        self.trace.gate()
        self.machine.cores["helper"] = "/var/lib/systemd/coredump/core.y\n"
        self.assertEqual(
            self.trace.crash(), ["helper: /var/lib/systemd/coredump/core.y"]
        )
        # A control that leaves nothing shows nothing about the window.
        self.machine.cores = {}
        with self.assertRaisesRegex(AssertionError, "left nothing"):
            self.trace.crash()

    def test_the_crashes_meet_the_crash_handler_of_the_distribution(self) -> None:
        self.trace.login()
        self.trace.gate()
        self.trace.crash_handler = "coredump"
        self.assertEqual(self.trace.crash(), [])
        looked = [c for c in self.machine.commands if "apport.log" in c]
        self.assertEqual([p for c in looked for p in shell_problems(c)], [])
        self.assertTrue(looked)
        self.machine.cores = {"control": "/home/testuser/core\n"}
        with self.assertRaisesRegex(AssertionError, "coredump left nothing"):
            self.trace.crash()
        self.trace.crash_handler = "apport"
        with self.assertRaisesRegex(AssertionError, "not to apport"):
            self.trace.crash()

    def test_the_window_against_a_konsole_dates_nothing_more(self) -> None:
        self.trace.focus = "kde"
        self.trace.login()
        self.trace.run_phases(("control", "control2"))
        self.assertEqual(set(self.trace.report["phases"]), {"control", "control2"})
        for mine, first, second, why in (
            (["/x"], ["/x"], ["/x"], None),
            (["/x"], ["/x", "/y"], ["/y"], None),
            ([], ["/x"], ["/x"], None),
            (["/x"], [], ["/x"], "read nothing"),
            (["/x"], ["/x"], [], "read nothing"),
            (["/x"], ["/y"], ["/y"], "reads no Konsole has"),
        ):
            reads = {
                "konsole_before": first,
                "window_without_konsole": mine,
                "konsole": second,
            }
            with (
                self.subTest(why),
                mock.patch.object(
                    self.trace,
                    "phase",
                    lambda label, _, reads=reads: {
                        "ref": 0,
                        "reads": reads[label],
                        "read_at": dict.fromkeys(reads[label], 1.0),
                        "changes": [],
                    },
                ),
            ):
                if why is None:
                    self.trace.judge(self.trace.against_konsole())
                    continue
                with self.assertRaisesRegex(AssertionError, why):
                    self.trace.judge(self.trace.against_konsole())

    def test_konsoles_name_explains_two_reads_on_plasma_that_a_konsole_has_too(
        self,
    ) -> None:
        names = sorted(self.module.KONSOLE_READS)
        for focus, extra, read_by_konsole, why in (
            ("kde", names, 5, None),
            ("kde", names, -1, "a real Konsole does not make"),
            ("kde", ["/usr/share/applications/x.desktop"], 5, "x.desktop"),
            ("", names, 5, "org.kde.konsole"),
        ):
            with self.subTest(focus=focus, extra=extra, konsole=read_by_konsole):
                self.setUp()
                self.trace.focus = focus
                self.machine.konsole_read = read_by_konsole
                self.trace.login()
                self.trace.gate()
                self.trace.run_phases()
                self.trace.phases["window"]["reads"] += extra
                self.trace.analyse()
                judged = {
                    "reads a real Konsole does not make": self.trace.konsole_reads_too()
                }
                if why is None:
                    self.trace.verdict(judged)
                    continue
                with self.assertRaisesRegex(AssertionError, why):
                    self.trace.verdict(judged)
        # A change of the same files is never explained.
        self.setUp()
        self.trace.focus = "kde"
        self.trace.login()
        self.trace.gate()
        self.trace.run_phases()
        self.trace.phases["window"]["changes"] += names
        self.trace.analyse()
        with self.assertRaisesRegex(AssertionError, "decoy disk changes"):
            self.trace.verdict()

    def test_files_without_a_name_compare_without_their_inode(self) -> None:
        def phase(*numbers: int) -> dict[str, Any]:
            line = "1.0 kalendarac(7): W /home/u/#{} (deleted)\n"
            return {"ref": 0, "fatrace": "".join(map(line.format, numbers))}

        events = self.module.fatrace_events
        self.assertEqual(events(phase(1936, 1938)), events(phase(7, 8)))
        self.assertEqual(list(events(phase(7))), ["/home/u/#N (deleted)"])
        self.assertNotEqual(events(phase(7)), events(phase(7, 8)))
        self.assertEqual(
            list(events({"ref": 0, "fatrace": "1.0 x(7): W /home/u/#7\n"})),
            ["/home/u/#7"],
        )

    def test_every_timer_does_its_work_before_the_phases_and_stops(self) -> None:
        self.trace.login()
        self.trace.run_timers()
        self.assertEqual(
            self.trace.report["timers"],
            {"system": ["fwupd-refresh.timer"], "session": ["clean.timer"]},
        )
        sent = "\n".join(self.machine.commands)
        self.assertIn("systemctl start fwupd-refresh.service", sent)
        self.assertIn("systemctl --user start clean.service", sent)
        # One that a stop does not end would fall into a phase.
        self.setUp()
        self.trace.login()
        self.machine.timers["system"] = ["stuck.timer"]
        with self.assertRaisesRegex(AssertionError, "still run"):
            self.trace.run_timers()

    def test_what_a_crash_left_is_kept_before_the_control_starts(self) -> None:
        self.trace.login()
        operator = self.trace.operator

        def hangs(command: str) -> str:
            assert "ulimit -c" not in command, "the control hangs"
            return str(operator(command))

        with (
            mock.patch.object(self.trace, "operator", hangs),
            self.assertRaisesRegex(AssertionError, "the control hangs"),
        ):
            self.trace.crash()
        kept = json.loads((Path(self.out.name) / "window-trace.json").read_text())
        self.assertEqual(set(kept["crash"]), {"core_pattern", "window", "helper"})

    def test_the_logout_reports_what_the_desktop_kept_of_the_window(self) -> None:
        self.trace.login()
        self.trace.gate()
        self.machine.kept = "/home/testuser/.local/state/x:appId=session\n"
        self.assertEqual(self.trace.kept_at_logout(), [self.machine.kept.strip()])
        # A Plasma that saved no window at all proves nothing.
        self.machine.saved = ""
        self.trace.focus = "kde"
        with self.assertRaisesRegex(AssertionError, "saved no Konsole"):
            self.trace.kept_at_logout()

    def test_plasma_saves_windows_where_its_setting_says_so_alone(self) -> None:
        self.trace.login()
        self.trace.focus = "kde"
        self.assertEqual(self.trace.kept_at_logout(), [])
        self.assertEqual(self.trace.report["login_modes"], ["restorePreviousLogout"])
        self.assertEqual(len(self.trace.report["saved_windows"]), 2)
        # Off by the distribution: nothing is saved, then it is turned on.
        for mode in ("emptySession", "default"):
            with self.subTest(mode):
                self.trace.report = {}
                self.machine.login_mode = mode
                self.assertEqual(self.trace.kept_at_logout(), [])
                saved = self.trace.report["saved_windows"]
                self.assertEqual(
                    [len(words) for words in saved.values()], [0, 2, 2], saved
                )
        # Off, and saved all the same.
        self.machine.login_mode = "emptySession"
        self.machine.saved_anyway = self.machine.saved
        with self.assertRaisesRegex(AssertionError, "with loginMode emptySession"):
            self.trace.kept_at_logout()
        # Turned on, and still nothing.
        self.machine.saved = self.machine.saved_anyway = ""
        with self.assertRaisesRegex(AssertionError, "saved no Konsole"):
            self.trace.kept_at_logout()
        problems = [
            p for command in self.machine.commands for p in shell_problems(command)
        ]
        self.assertEqual(problems, [])

    def test_a_new_login_starts_the_machine_again_where_the_cell_says_how(self) -> None:
        self.trace.login()
        self.trace.focus = "kde"
        restart = "systemctl restart display-manager.service"
        self.trace.kept_at_logout()
        self.assertEqual(self.machine.commands.count(restart), 1)
        self.machine.commands.clear()
        self.trace.start_again = lambda: self.machine.commands.append("REBOOT")
        self.trace.kept_at_logout()
        commands = self.machine.commands
        self.assertNotIn(restart, commands)
        # The mark comes back with its time: the search for what the first
        # logout wrote starts there.
        at = commands.index("REBOOT")
        self.assertEqual(commands[at - 1], "stat -c %.Y /run/window-trace-logout")
        self.assertEqual(
            commands[at + 1], "touch -d @1700000009.25 /run/window-trace-logout"
        )

    def test_a_desktop_that_does_not_come_up_shows_the_journal(self) -> None:
        def execute(command: str, **_: object) -> tuple[int, str]:
            return 0, f"ran {command}"

        failed = mock.Mock(side_effect=RuntimeError("timed out"))
        with (
            mock.patch.object(self.machine, "wait_until_succeeds", failed),
            mock.patch.object(self.machine, "execute", execute),
            mock.patch("builtins.print") as said,
            self.assertRaisesRegex(RuntimeError, "timed out"),
        ):
            self.trace.login()
        self.assertIn("journalctl -b", said.call_args.args[0])

    def test_a_file_deleted_before_it_is_named_counts_by_its_name(self) -> None:
        events = self.module.fatrace_events
        seen = {
            "ref": 0,
            "fatrace": "1.0 su(7): W /var/l.db-journal\n"
            "2.0 su(7): CW /var/l.db-journal (deleted)\n",
        }
        self.assertEqual(events(seen), {"/var/l.db-journal": [1.0, 2.0]})

    def test_the_first_control_is_a_rehearsal_that_counts_for_nothing(self) -> None:
        shader = "/home/testuser/.cache/mesa_shader_cache_db/part0/mesa_cache.db"
        for label, why in (("rehearsal", None), ("control", "a control compiled")):
            with self.subTest(label):
                self.machine.changes = {label: shader}
                self.trace.login()
                self.trace.run_phases()
                self.assertNotIn("rehearsal", self.trace.phases)
                self.assertNotIn("rehearsal", self.trace.report["phases"])
                kept = self.trace.report["rehearsal"]
                self.assertEqual(shader in kept["changes"], why is None)
                found = [shader] if why is None else []
                self.assertEqual(self.trace.report["rehearsal_shaders"], found)
                self.trace.analyse()
                if why is None:
                    self.assertEqual(self.trace.report["shaders_of_controls"], [])
                    continue
                with self.assertRaisesRegex(AssertionError, why):
                    self.trace.verdict()

    def test_only_the_change_time_tells_a_close_from_a_write(self) -> None:
        ref = 1_700_000_000 * 10**9
        said = "".join(
            f"1700000004.5 indexer(7): {what} /home/u/{name}\n"
            for what, name in (
                *(("CW", "idle"), ("RCWO", "read as well"), ("CW", "written")),
                *(("CW", "at the start"), ("CW", "gone")),
                # What the kernel itself calls more than an end.
                *(("W", "stored"), ("CW", "stored"), ("CW", "moved"), (">", "moved")),
                *(("CW", "replaced"), ("CW", "replaced (deleted)")),
                *(("CW", "#7 (deleted)"), ("+", "made"), ("CW", "made")),
            )
        )
        told = (
            f"1700000000.500000000 {CANARY_WRITE}\n"
            "1699999990.123456789 /home/u/idle\n"
            "1699999990.123456789 /home/u/read as well\n"
            "1700000004.500000000 /home/u/written\n"
            "1699999999.990000000 /home/u/at the start\n"
        )
        asked: list[str] = []

        def succeed(command: str) -> str:
            asked.append(command)
            return told

        with mock.patch.object(self.machine, "succeed", succeed):
            closed = self.trace._only_closed("window", said, ref)
        self.assertEqual(closed, ["/home/u/idle", "/home/u/read as well"])
        (command,) = asked
        for name, wanted in (
            *(("idle", True), ("gone", True), ("written", True), ("stored", False)),
            *(("moved", False), ("replaced", False), ("made", False), ("#7", False)),
        ):
            self.assertEqual(f"/home/u/{name}" in command, wanted, name)
        events = self.module.fatrace_events
        phase = {"ref": ref, "fatrace": said}
        self.assertEqual(
            set(events(phase)) - set(events({**phase, "closed": closed})), set(closed)
        )

    def test_a_change_time_that_can_not_be_judged_ends_the_phase(self) -> None:
        ref = 1_700_000_000 * 10**9
        for told, why in (
            ("", "the write canary counts as closed alone"),
            (f"1699999990.500000000 {CANARY_WRITE}\n", "counts as closed alone"),
            (f"1700000004 {CANARY_WRITE}\n", "no nanoseconds"),
        ):
            with (
                self.subTest(told),
                mock.patch.object(self.machine, "succeed", lambda _, told=told: told),
                self.assertRaisesRegex(AssertionError, why),
            ):
                self.trace._only_closed("window", FATRACE, ref)

    def test_a_close_with_the_window_alone_is_reported(self) -> None:
        self.trace.login()
        self.trace.run_phases()
        self.trace.phases["control2"]["closed"] = ["/home/u/both"]
        self.trace.phases["window"]["closed"] = ["/home/u/both", "/home/u/one"]
        self.trace.analyse()
        self.assertEqual(
            self.trace.report["closed_with_the_window_alone"], ["/home/u/one"]
        )

    def test_a_close_in_the_window_phase_alone_is_no_trace_and_a_write_is(self) -> None:
        for closed, why in ((["/home/u/db-wal"], None), ([], "writes more or later")):
            with self.subTest(why):
                self.trace.login()
                self.trace.run_phases()
                window = self.trace.phases["window"]
                window["fatrace"] += "1700000004.5 indexer(7): CW /home/u/db-wal\n"
                window["closed"] = closed
                self.trace.analyse()
                if why is None:
                    self.assertEqual(self.trace.report["window_more_writes"], [])
                    continue
                with self.assertRaisesRegex(AssertionError, why):
                    self.trace.verdict()

    def test_every_command_the_harness_sends_parses_at_every_depth(self) -> None:
        self.run_all()
        problems = [
            p for command in self.machine.commands for p in shell_problems(command)
        ]
        self.assertEqual(problems, [])
        # The neutral window, the window and the CLI's commands were all sent.
        sent = "\n".join(self.machine.commands)
        for needle in ("weston-presentation-shm", "--json gui", " --version"):
            self.assertIn(needle, sent)

    def test_a_dry_run_of_the_phases_reaches_a_clean_verdict_on_a_quiet_guest(
        self,
    ) -> None:
        self.run_all()
        self.trace.verdict()
        report = json.loads((Path(self.out.name) / "window-trace.json").read_text())
        self.assertEqual(
            set(report["phases"]), {"control", "window", "control2", "unfocused"}
        )
        self.assertTrue(
            all(count == 0 for count in report["verdict"].values()), report["verdict"]
        )
        self.assertIn(
            ["method call", "org.freedesktop.DBus", "org.freedesktop.DBus", "Hello"],
            report["window_session_bus"],
        )

    def test_the_attach_test_needs_a_refusal_and_a_control_that_attaches(self) -> None:
        self.trace.login()
        self.trace.attach("/nix/store/x-attach/bin/attach")
        self.assertEqual(
            [p for c in self.machine.commands for p in shell_problems(c)], []
        )
        self.assertEqual(self.trace.report["attach"]["window"]["attached"], 0)
        for counted, why in (
            ({"tried": 3, "attached": 1, "pipes": 1}, "attached to the window"),
            ({"tried": 0, "attached": 0, "pipes": 0}, "no try met"),
            ({"tried": 3, "attached": 0, "pipes": 0}, "the control attached to no"),
        ):
            self.machine.commands.clear()
            with (
                mock.patch.object(
                    self.trace, "_attach_while_starting", lambda *_, c=counted: c
                ),
                self.assertRaisesRegex(AssertionError, why),
            ):
                self.trace.attach("/nix/store/x-attach/bin/attach")

    def test_the_exit_race_is_lost_in_the_windows_group_alone(self) -> None:
        race = "/nix/store/x-exit-race/bin/exit-race"
        self.trace.exit_race(race, open_kernel=True)
        for taken, why in (
            ({False: 0, True: 0}, "never won in the operator's group"),
            ({False: 3, True: 1}, "the window's input was taken"),
        ):
            self.machine.taken = taken
            with self.assertRaisesRegex(AssertionError, why):
                self.trace.exit_race(race, open_kernel=True)
        self.machine.taken = {False: 0, True: 0}
        self.trace.exit_race(race)

    def test_a_scope_line_with_other_words_or_amounts_is_a_finding(self) -> None:
        def line(text: str) -> dict[str, str]:
            message = f"session-c6.scope: Consumed {text}."
            return {"SYSLOG_IDENTIFIER": "systemd", "MESSAGE": message}

        key = self.module.journal_key
        plain = line("392ms CPU time over 43.653s wall clock time, 222.7M memory peak")
        longer = line(
            "1min 1.5s CPU time over 2min 1s wall clock time, 57M memory peak"
        )
        more = line("392ms CPU time, 222.7M memory peak, 3M read from disk")
        self.assertEqual(key(plain), key(longer))
        self.assertNotEqual(key(plain), key(more))
        self.assertEqual(
            self.module.scope_use([plain, longer]),
            {"cpu": 61.5, "memory": 222.7 * 2**20},
        )

    def test_an_error_is_told_by_the_call_it_answers(self) -> None:
        log = (
            "method call time=1 sender=:1.5 -> destination=org.x serial=4 path=/; "
            "interface=org.x; member=Ask\n"
            "error time=1 sender=:1.2 -> destination=:1.5 error_name=org.x.No "
            "reply_serial=4\n"
            "error time=1 sender=:1.2 -> destination=:1.9 error_name=org.x.No "
            "reply_serial=4\n"
        )
        self.assertEqual(
            self.module.bus_errors(log, {":1.5"}), [["org.x", "Ask", "org.x.No"]]
        )

    def test_an_admitted_desktop_opens_through_the_gate_with_no_hook(self) -> None:
        self.trace.admitted = True
        self.trace.login()
        self.trace.gate()
        self.assertFalse(any("--json gui" in c for c in self.machine.commands))
        with self.assertRaises(AssertionError):
            # The stub's gate refuses a start without the hook.
            self.trace.window_action(None)
        self.assertFalse(
            any("NAILS_TEST_ADMIT_WINDOW" in c for c in self.machine.commands)
        )

    def test_a_guest_of_another_release_is_not_the_cells(self) -> None:
        self.trace.release = "26.05"
        with self.assertRaisesRegex(AssertionError, "stands for nixos 26.05"):
            self.trace.login()

    def test_a_dead_fanotify_or_journal_reader_fails_the_phase(self) -> None:
        self.trace.login()
        for name, dead, why in (
            ("FATRACE", "", "fanotify missed the write canary"),
            ("JOURNAL", '{"_COMM": "x"}\n', "no entry of the phase's sudo"),
            ("BUS", BUS.split("\n", 1)[1], "monitor missed the bus canary"),
        ):
            with (
                self.subTest(name),
                mock.patch.dict(globals(), {name: dead}),
                self.assertRaisesRegex(AssertionError, why),
            ):
                self.trace.phase("control", self.trace.control_action)

    def warm(self, caches: Iterable[str]) -> tuple[int, list[float]]:
        """How many ordinary windows open before the shader cache, as each
        leaves it, counts as settled, and how long each is held open."""
        listed = iter(caches)
        asked: list[str] = []

        def succeed(command: str) -> str:
            asked.append(command)
            return "" if " age " in command else next(listed)

        with (
            mock.patch.object(self.trace, "_open_neutral", return_value="7") as opened,
            mock.patch.object(self.trace, "_close_neutral") as closed,
            mock.patch.object(self.trace, "_focus") as focused,
            mock.patch.object(self.trace, "now_ns", return_value=1798185073 * 10**9),
            mock.patch.object(self.machine, "succeed", succeed),
            mock.patch.object(self.module.time, "sleep") as slept,
        ):
            steps = mock.Mock()
            for name, of in (
                ("open", opened),
                ("focus", focused),
                ("close", closed),
                ("sleep", slept),
            ):
                steps.attach_mock(of, name)
            self.trace.warm_shaders()
        # Once, before the cache is looked at first: the aging changes what the
        # desktop draws.
        self.assertEqual([" age " in c for c in asked].index(True), 0)
        self.assertEqual(sum(" age " in c for c in asked), 1)
        self.focused = focused.mock_calls
        # A window that gets the focus only after the minute would show nothing.
        held = [
            after.args[0]
            for step, after in itertools.pairwise(steps.mock_calls)
            if step[0] in ("open", "focus") and after[0] == "sleep"
        ]
        return int(opened.call_count), held

    def test_ordinary_windows_open_until_the_shader_cache_stays(self) -> None:
        # 47 s to the full minute, and 4 s for what the bar's clock draws.
        self.assertEqual(self.warm(["a"] * 40), (2 + 2 + 6, [51] * 4))
        self.assertEqual(self.focused, [mock.call(7)] * 2)
        # The closing effect came with the sixth quick window only.
        self.assertEqual(self.warm(["a"] * 10 + ["a b"] * 15), (2 + 2 + 7, [51] * 4))
        # The second full minute still changed it.
        self.assertEqual(self.warm(["a"] * 2 + ["a b"] * 20), (3 + 2 + 6, [51] * 5))
        self.assertEqual(self.focused, [mock.call(7)] * 2)
        # And here the second one with the focus.
        self.assertEqual(self.warm(["a"] * 4 + ["a b"] * 20), (2 + 3 + 6, [51] * 5))
        self.assertEqual(self.focused, [mock.call(7)] * 3)
        self.assertEqual(
            self.trace.report["shader_rounds"],
            {
                "windows over a full minute": [],
                "windows with the focus over a full minute": [2],
                "windows": [],
            },
        )

    def test_a_shader_a_control_compiles_fails_the_verdict(self) -> None:
        cache = "/home/testuser/.cache/mesa_shader_cache_db/part0/mesa_cache.db"
        for phase, path, clean in (
            ("control", cache, False),
            ("control2", cache, False),
            ("control", "/home/testuser/.cache/other", True),
        ):
            with self.subTest(phase=phase, path=path):
                self.setUp()
                # The window's own is hidden behind it: the paths are the same.
                self.machine.changes = {phase: path, "window": path}
                self.run_all()
                self.assertEqual(self.trace.report["window_only_changes"], [])
                if clean:
                    self.trace.verdict()
                    continue
                with self.assertRaisesRegex(AssertionError, "a control compiled"):
                    self.trace.verdict()

    def test_a_second_konsole_opens_and_closes_beside_the_first(self) -> None:
        with self.assertRaisesRegex(AssertionError, "no second Konsole"):
            self.trace.second_konsole()
        # The one that failed counts as the first now.
        self.assertEqual(
            self.trace.second_konsole(),
            ["/home/testuser/.cache/plasma_theme_default.kcache"],
        )
        self.assertIn("kill 7001", self.machine.commands)

    def test_a_shader_cache_that_never_settles_fails(self) -> None:
        for first, said in (
            (0, "20 windows over a full minute"),
            (3, "20 windows with the focus over a full minute"),
            (5, "20 windows$"),
        ):
            with (
                self.subTest(said=said),
                self.assertRaisesRegex(AssertionError, f"after {said}"),
            ):
                self.warm(["a"] * first + [str(n) for n in range(30)])

    def test_every_phase_reads_its_own_programs_before_the_reference(self) -> None:
        self.trace.login()
        self.trace.phase("control", self.trace.control_action)
        commands = self.machine.commands
        aged = next(n for n, c in enumerate(commands) if " age " in c)
        cursor = next(n for n, c in enumerate(commands) if "journalctl -n 1" in c)
        # Under noatime-run the second would date nothing.
        for own in ("sudo true; sleep 0", "for own in setsid pgrep pkill; do"):
            with self.subTest(own):
                read = next(n for n, c in enumerate(commands) if own in c)
                self.assertTrue(aged < read < cursor, (aged, read, cursor))
        self.assertTrue(any(c.startswith("for own in ") for c in commands))

    def _gnome_phases(self) -> None:
        self.trace.focus = "gnome"
        self.trace.login()
        self.trace.gate()
        with mock.patch.object(self.trace, "_focus"):
            self.trace.run_phases()

    def test_the_shell_saves_what_the_warm_up_closed_before_the_phases(self) -> None:
        self._gnome_phases()
        commands = self.machine.commands
        waits = [n for n, c in enumerate(commands) if "application_state -nt" in c]
        self.assertEqual(len(waits), 1)
        self.assertIn("seq 305", commands[waits[0]])
        self.assertEqual(shell_problems(commands[waits[0]]), [])
        rehearsed = next(n for n, c in enumerate(commands) if "rehearsal-aged" in c)
        warmed = [n for n, c in enumerate(commands[:rehearsed]) if c[:5] == "kill "]
        self.assertTrue(warmed[-1] < waits[0] < rehearsed)

    def test_a_program_the_shell_saved_a_use_of_in_the_phases_fails(self) -> None:
        line = '<application id="{}.desktop" score="1" last-seen="2"/>\n'
        old, new = line.format("org.old"), line.format("session")
        for after, clean in ((old, True), (old + new, False)):
            with self.subTest(clean=clean):
                self.setUp()
                self.machine.in_use = {False: old, True: after}
                self._gnome_phases()
                self.trace.analyse()
                if clean:
                    self.trace.verdict()
                    continue
                with self.assertRaisesRegex(AssertionError, "session.desktop"):
                    self.trace.verdict()

    def test_the_clock_is_read_without_dating_a_file(self) -> None:
        self.trace.now_ns()
        self.assertEqual(
            self.machine.commands, [self.trace.quiet("date +%s%N && sleep 0.1")]
        )

    def test_the_desktops_periodic_work_starts_anew_before_each_aging(self) -> None:
        self.trace.before_phase = "systemctl restart own.service"
        self.trace.login()
        self.trace.run_phases()
        steps = [
            "aged" if " age " in c else "anew"
            for c in self.machine.commands
            if " age " in c or c == self.trace.before_phase
        ]
        # The first aging is the shader warm-up's.
        self.assertEqual(steps, ["aged", *["anew", "aged"] * 5])

    def test_a_full_minute_passes_between_the_aging_and_the_reference(self) -> None:
        self.trace.login()
        with (
            mock.patch.object(self.module.time, "sleep") as slept,
            mock.patch.object(self.module.time, "monotonic", return_value=0.0),
        ):
            self.trace.phase("control", lambda _: {})
        # Wherever in the minute it begins, 5 s are left after the full one.
        # gvfs's metadata daemon writes 60 s after the aging.
        self.assertEqual(slept.mock_calls[0].args[0], 65)

    def test_every_window_stays_open_over_a_full_minute(self) -> None:
        def at(second: int) -> Any:
            now = (28_333_333 * 60 + second) * 10**9
            return mock.patch.object(self.trace, "now_ns", return_value=now)

        for second, stays in ((0, 65), (10, 55), (35, 30), (50, 30), (59, 30)):
            with self.subTest(second=second), at(second):
                self.assertEqual(self.trace._stay(), stays)
        self.trace.login()
        with at(10), mock.patch.object(self.module.time, "sleep") as slept:
            self.trace.control_action("7")
            self.assertRegex(self.machine.commands[-1], r" 200 1500 55\b")
            slept.reset_mock()
            self.trace.window_action(None)
            polls = [c for c in slept.mock_calls if c == mock.call(3)]
            self.assertGreaterEqual(3 * len(polls), 55)
            slept.reset_mock()
            self.trace._konsole_action(None)
            self.assertIn(mock.call(55), slept.mock_calls)

    def test_only_the_kernels_word_on_a_late_timer_is_passed_over(self) -> None:
        late = "hrtimer: interrupt took 3225271 ns"
        for message, transport, by, clean in (
            (late, "kernel", "kernel", True),
            (late, "syslog", "kernel", False),
            (late, None, "kernel", False),
            # What a program writes to /dev/kmsg.
            (late, "kernel", "nails", False),
            (late + " in nails", "kernel", "kernel", False),
            ("nails: " + late, "kernel", "kernel", False),
            ("perf: interrupt took too long", "kernel", "kernel", False),
        ):
            with self.subTest(message=message, transport=transport, by=by):
                self.setUp()
                said = {"SYSLOG_IDENTIFIER": by, "MESSAGE": message}
                if transport:
                    said["_TRANSPORT"] = transport
                self.machine.says = {"window": json.dumps(said) + "\n"}
                self.run_all()
                if clean:
                    self.assertEqual(self.trace.report["late_timers"]["window"], [late])
                    self.trace.verdict()
                    continue
                with self.assertRaisesRegex(AssertionError, "journal entries"):
                    self.trace.verdict()

    def test_only_a_disk_check_said_before_the_phases_is_passed_over(self) -> None:
        def line(message: str, unit: str = "udisks2.service") -> str:
            said = {
                "SYSLOG_IDENTIFIER": "udisksd",
                "MESSAGE": message,
                "_SYSTEMD_UNIT": unit,
            }
            return json.dumps(said) + "\n"

        check = "Error performing housekeeping for drive /org/x/QM0000"
        for before, now, clean in (
            (line(check + "1"), line(check + "2"), True),
            ("", line(check + "1"), False),
            (line(check + "1"), line(check + "1: gone"), False),
            (line(check + "1"), line(check + "1", "other.service"), False),
            (line("Mounted /dev/sdb1"), line("Mounted /dev/sdb1"), False),
        ):
            with self.subTest(before=before, now=now):
                self.setUp()
                self.machine.says = {"disk-service": before, "window": now}
                self.run_all()
                commands = self.machine.commands
                asked = next(
                    n
                    for n, c in enumerate(commands)
                    if "_SYSTEMD_UNIT=udisks2.service" in c
                )
                aged = next(n for n, c in enumerate(commands) if " age " in c)
                self.assertLess(asked, aged)
                if clean:
                    self.trace.verdict()
                    continue
                with self.assertRaisesRegex(AssertionError, "journal entries"):
                    self.trace.verdict()

    def test_what_the_helper_says_on_a_bus_fails_the_verdict(self) -> None:
        said = BUS + (
            "method call time=1.3 sender=:1.6 -> destination=org.example serial=3 "
            "path=/; interface=org.example; member=Ask\n"
        )
        with mock.patch.dict(globals(), {"BUS": said}):
            self.run_all()
        with self.assertRaisesRegex(AssertionError, "messages from the helper"):
            self.trace.verdict()

    def test_an_entry_that_could_not_be_aged_fails_the_verdict(self) -> None:
        self.machine.aged = {"aged": 1000, "failed": ["/etc/immutable"]}
        self.run_all()
        with self.assertRaisesRegex(AssertionError, "/etc/immutable"):
            self.trace.verdict()

    def test_a_file_left_open_since_the_window_fails_the_verdict(self) -> None:
        # Two looks a phase; the window's phase is the third.
        for first, clean in ((6, False), (5, True), (4, True)):
            with self.subTest(first=first):
                self.setUp()
                self.machine.held_from = first
                self.run_all()
                if clean:
                    self.trace.verdict()
                    continue
                with self.assertRaisesRegex(AssertionError, "/home/testuser/lock"):
                    self.trace.verdict()

    def test_a_default_program_that_did_not_run_fails_the_verdict(self) -> None:
        self.trace.background = ["[p]resent", "[g]one"]
        self.run_all()
        with self.assertRaisesRegex(AssertionError, r"window: \[g\]one"):
            self.trace.verdict()

    def test_a_write_on_the_volume_is_not_the_decoys(self) -> None:
        self.trace.login()
        self.trace.run_phases()
        self.assertEqual(self.trace._mount_of("/mnt/data/gui/x"), "/mnt/data")
        self.assertEqual(self.trace._mount_of("/mnt/other"), "/")

    def test_the_phases_need_the_volume_mounted(self) -> None:
        self.trace.engine = "/elsewhere/nails"
        with self.assertRaisesRegex(AssertionError, "not mounted"):
            self.trace.run_phases()

    def test_a_page_that_never_shows_fails_with_the_screens_text(self) -> None:
        clock = iter(range(0, 10_000, 100))
        with (
            mock.patch.object(
                self.module.window_screen, "screen", screen_of("a desktop")
            ),
            mock.patch.object(self.module.time, "monotonic", lambda: next(clock)),
            self.assertRaisesRegex(AssertionError, "a desktop"),
        ):
            self.trace._wait_for_page()

    def test_the_focus_commands_of_both_compositors_parse(self) -> None:
        self.trace.login()
        for focus in ("gnome", "kde"):
            self.trace.focus = focus
            self.machine.commands.clear()
            self.trace._focus(WINDOW_PID)
            problems = [p for c in self.machine.commands for p in shell_problems(c)]
            self.assertEqual(problems, [], focus)

    def test_an_idle_packagekit_is_ended_each_time_it_starts(self) -> None:
        plain = self.machine.execute
        runs = iter([True, True, False, True] + 6 * [False])
        busy = iter(['ao 1 "/1_a"', "ao 0", "ao 0"])

        def execute(command: str, **_: Any) -> tuple[int, str]:
            if "is-active --quiet packagekit" in command:
                return (0 if next(runs) else 3), ""
            if "GetTransactionList" in command:
                return 0, next(busy)
            return plain(command)

        with mock.patch.object(self.machine, "execute", execute):
            self.trace.refresh_packages()
        stops = [c for c in self.machine.commands if "stop packagekit" in c]
        self.assertEqual(len(stops), 2)
        self.assertEqual([*runs, *busy], [])

    def test_a_read_names_who_opened_the_file(self) -> None:
        opens = (
            "1700000003.250000 kded6(41): O /etc/machine-id\n"
            "1700000004.000000 bash(42): O /etc/machine-id.bak/etc/machine-id2\n"
            "1700000005.500000 konsole(43): O /usr/share/x y\n"
        )

        def succeed(command: str, timeout: int | None = None) -> str:
            self.assertEqual(shell_problems(command), [])
            if "readlink -f" in command:
                return "/etc/machine-id\n/usr/share/x y\n"
            self.assertIn("/window-opens.txt", command)
            return opens

        self.trace.as_user = "as-user"
        with mock.patch.object(self.machine, "succeed", succeed):
            said = self.trace._openers(
                "window",
                1_700_000_003 * 10**9,
                ["/var/lib/dbus/machine-id", "/usr/share/x y"],
            )
            self.assertEqual(self.trace._openers("window", 0, []), [])
        self.assertEqual(
            said,
            [
                "0.2 s kded6(41): O /etc/machine-id",
                "2.5 s konsole(43): O /usr/share/x y",
            ],
        )

    def test_the_login_leaves_the_overview_gnome_opens(self) -> None:
        for focus, asked in (("gnome", 1), ("kde", 0)):
            self.machine.commands.clear()
            self.trace.focus = focus
            self.trace.login()
            asks = [
                "started" if self.module.SHELL_STARTED in c else "leaves"
                for c in self.machine.commands
                if self.module.SHELL_STARTED in c or "OverviewActive b false" in c
            ]
            # Closed before the shell has started, the overview keeps it from
            # ever finishing that, and no click reaches a window.
            self.assertEqual(asks, ["started", "leaves"] * asked, focus)
            problems = [p for c in self.machine.commands for p in shell_problems(c)]
            self.assertEqual(problems, [], focus)

    def test_the_operators_shell_ends_on_a_line_of_its_own(self) -> None:
        command = self.trace.operator("setsid x < /dev/null > /dev/null 2>&1 &")
        self.assertEqual(shell_problems(command), [])

    def test_a_walk_that_misses_its_canary_fails_the_phase(self) -> None:
        self.trace.login()
        with mock.patch.dict(LISTING, {"entries": []}):
            with self.assertRaisesRegex(AssertionError, "read canary"):
                self.trace.phase("control", self.trace.control_action)

    def test_a_window_outside_its_noatime_namespace_fails(self) -> None:
        with self.assertRaisesRegex(AssertionError, "shares PID 1"):
            with mock.patch.object(
                StubMachine, "succeed", lambda _self, c, timeout=None: "mnt:[1]\n"
            ):
                self.trace._assert_noatime_namespace(WINDOW_PID, MOUNTINFO)
        with self.assertRaisesRegex(AssertionError, "keeps access times"):
            self.trace._assert_noatime_namespace(
                WINDOW_PID, "1 0 0:1 / / rw,relatime - ext4 /dev/vda rw\n"
            )

    def test_the_checker_finds_a_nested_script_that_does_not_parse(self) -> None:
        broken = "su u -c " + shlex.quote("cd; sh -c " + shlex.quote("x &; exit $?"))
        self.assertNotEqual(shell_problems(broken), [])

    def test_the_checker_finds_a_step_that_is_not_passed_over(self) -> None:
        self.assertNotEqual(shell_problems("pkill x; true"), [])
        for script in ("pkill x || true", "sh -c 'pkill x; true'"):
            self.assertEqual(shell_problems(script), [], script)

    def test_the_checker_finds_a_shell_that_keeps_the_drivers_output(self) -> None:
        quiet = "setsid x < /dev/null > /dev/null 2>&1 &"
        for script, held in (
            (quiet, False),
            (f"cd /x && {{ {quiet} }}", False),
            (f"rm -f y; {quiet}", False),
            (f"cd /x && {quiet}", True),
            ("setsid x &", True),
        ):
            with self.subTest(script):
                nested = self.trace.operator(script)
                self.assertEqual(shell_problems(nested) != [], held)


class WalkTest(unittest.TestCase):
    """The aging of the decoy's disk (window_trace_walk.py)."""

    def test_an_immutable_entry_is_aged_and_locked_again(self) -> None:
        walk = load(MODULE.with_name("window_trace_walk.py"))
        utime = os.utime
        for flags, failed in ((walk.LOCKED | 0x80000, False), (0x80000, True)):
            now = [flags]

            def ioctl(_: int, call: int, arg: bytes, now: list[int] = now) -> bytes:
                if call == walk.SETFLAGS:
                    now[0] = int.from_bytes(arg[:4], sys.byteorder)
                return now[0].to_bytes(8, sys.byteorder)

            def locked(
                path: Any,
                *,
                ns: tuple[int, int],
                now: list[int] = now,
                failed: bool = failed,
                **more: Any,
            ) -> None:
                if failed or now[0] & walk.LOCKED:
                    raise PermissionError(path)
                utime(path, ns=ns, **more)

            with tempfile.TemporaryDirectory() as top, self.subTest(flags=flags):
                entry = os.path.join(top, "empty")
                os.mkdir(entry)
                listed = [(entry, os.stat(entry))]
                with (
                    mock.patch.object(walk.fcntl, "ioctl", ioctl),
                    mock.patch.object(walk.os, "utime", locked),
                    mock.patch.object(walk, "entries_of", return_value=listed),
                ):
                    aged = walk.age(86400, [top])
                self.assertEqual(aged["failed"], [entry] if failed else [])
                self.assertEqual(now, [flags])
                self.assertEqual(os.stat(entry).st_atime_ns == aged["to"], not failed)


class ScriptTest(unittest.TestCase):
    """What a distribution's test script needs before the guest boots."""

    def test_a_script_whose_helper_is_gone_is_told_by_its_line(self) -> None:
        missing = load(MODULE.with_name("script_imports.py")).missing
        path = f"import sys\nsys.path.insert(0, {str(MODULE.parent)!r})\n"
        whole = path + "import window_trace\nwindow_trace.Trace\nvm.start()\n"
        self.assertEqual(missing(whole), [])
        gone = path + "import window_trace\nfrom json import session\n"
        self.assertRegex(missing(gone)[0], "line 4: cannot import name 'session'")
        lost = path + "import window_trace\nwhile window_trace.gone():\n    pass\n"
        self.assertEqual(missing(lost), ["line 4: no window_trace.gone"])

    def test_the_root_shells_line_counts_also_where_the_kernel_cut_it(self) -> None:
        announced = load().backdoor_announced
        self.assertTrue(announced(["x", "backdoor: connecting to host..."]))
        cut = ["connecting [    2.5] usb 1-1: new", "[    2.6] more", "to host..."]
        self.assertTrue(announced(cut))
        self.assertFalse(announced(["connecting", "to host"]))


class AdmissionTest(unittest.TestCase):
    """What the launcher's gate admits is what cells.json says."""

    def test_the_admitted_cells_are_the_gates_table(self) -> None:
        root = Path(__file__).resolve().parents[2]
        gate = (root / "nails-cli/src/cli/gui/gate.rs").read_text(encoding="utf-8")
        table = re.search(r"ADMITTED_DESKTOPS: &\[Admitted\] = &\[(.*?)\];", gate, re.S)
        assert table is not None
        admitted = re.findall(
            r'desktop: "([^"]+)",\s*distribution: "([^"]+)",\s*release: "([^"]+)"',
            table.group(1),
        )
        self.assertEqual(len(admitted), table.group(1).count("Admitted {"))
        cells = json.loads(
            (root / "nix/window-tests/cells.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            sorted(admitted),
            sorted(
                (cell["desktop"], cell["distribution"], cell["release"])
                for cell in cells.values()
                if cell.get("admitted")
            ),
        )

    def test_the_nixos_cells_stand_for_the_stable_release_they_boot(self) -> None:
        root = Path(__file__).resolve().parents[2]
        flake = (root / "flake.nix").read_text(encoding="utf-8")
        branch = re.search(r'nixpkgs-stable\.url = "[^"]*/nixos-([0-9.]+)";', flake)
        assert branch is not None
        cells = json.loads(
            (root / "nix/window-tests/cells.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            {c["release"] for c in cells.values() if c.get("distribution") == "nixos"},
            {branch.group(1)},
        )

    def test_every_desktop_has_all_of_its_cells(self) -> None:
        root = Path(__file__).resolve().parents[2]
        cells = json.loads(
            (root / "nix/window-tests/cells.json").read_text(encoding="utf-8")
        )
        for name, cell in cells.items():
            if "desktop" not in cell:
                continue
            # Plasma shows the window with Konsole's name.
            wanted = {"attach", "konsole"} if cell["desktop"] == "KDE" else {"attach"}
            parts = {
                part: c["part"] for part, c in cells.items() if c.get("of") == name
            }
            self.assertEqual(parts, {f"{name}-{part}": part for part in wanted})

    def test_a_restart_cell_names_the_cell_whose_desktop_it_has(self) -> None:
        root = Path(__file__).resolve().parents[2]
        cells = json.loads(
            (root / "nix/window-tests/cells.json").read_text(encoding="utf-8")
        )
        restarts = {name: c for name, c in cells.items() if "restart" in c}
        self.assertTrue(restarts)
        for name, cell in restarts.items():
            kinds = {None: "restart", "end": "session", "stopped": "emergency"}
            self.assertEqual(name, f"{cell['restart']}-{kinds[cell.get('end')]}")
            self.assertIn("desktop", cells[cell["restart"]])


if __name__ == "__main__":
    unittest.main()
