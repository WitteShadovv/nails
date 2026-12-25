"""The distribution cells' reading of the probe's lines."""

from __future__ import annotations

import contextlib
import io
import os
import re
import socket
import struct
import subprocess
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from ci import kexec_calamares, kexec_distro

GOOD = [
    "PROBE begin",
    "PROBE state=running",
    "PROBE failed=0",
    "PROBE root=252:1",
    "PROBE root-dm=yes",
    "PROBE opt=0",
    "PROBE hook=yes",
    "PROBE foreign-homes=0",
    "PROBE rtc=LOCAL",
    "PROBE zone=../usr/share/zoneinfo/Asia/Tokyo",
    "PROBE decoy-password=no",
    "PROBE hidden-password=yes",
    "PROBE status-exit=0",
    "PROBE status-start=1",
    "PROBE end",
]


class ProbeTest(unittest.TestCase):
    def test_a_kernel_booting_after_the_probe_is_a_restart(self) -> None:
        boot = "[    0.000000] Linux version 7.3.8-arch1-1 (linux@archlinux)"
        self.assertFalse(kexec_distro.restarted([boot, *GOOD]))
        self.assertTrue(kexec_distro.restarted([*GOOD, "reboot: Restarting", boot]))
        self.assertFalse(kexec_distro.restarted([boot]))

    def test_a_good_session_passes(self) -> None:
        lines = ["boot noise", "PROBE begin", "PROBE state=starting", *GOOD]
        # A getty prompt may share a line with a probe line.
        lines = [
            x if x != "PROBE failed=0" else "decoy login: PROBE failed=0" for x in lines
        ]
        self.assertEqual(kexec_distro.verdict(kexec_distro.probe_results(lines)), [])

    def test_each_wrong_result_is_named(self) -> None:
        for line, word in [
            ("PROBE state=degraded", "state"),
            ("PROBE failed=1", "failed"),
            ("PROBE root-dm=no", "root-dm"),
            ("PROBE opt=1", "opt"),
            ("PROBE hook=no", "hook"),
            ("PROBE rtc=UTC", "rtc"),
            ("PROBE zone=../usr/share/zoneinfo/Etc/UTC", "zone"),
            ("PROBE decoy-password=yes", "decoy-password"),
            ("PROBE hidden-password=no", "hidden-password"),
            ("PROBE status-exit=1", "status-exit"),
            ("PROBE status-start=0", "status-start"),
            ("PROBE end-exit=1", "the session's end failed"),
            ("PROBE end-missed", "the session's end ended nothing"),
            ("PROBE foreign-homes=1", "foreign-homes"),
        ]:
            key = line.split()[1].split("=")[0]
            lines = [x for x in GOOD if not x.startswith(f"PROBE {key}=")] + [line]
            wrong = kexec_distro.verdict(kexec_distro.probe_results(lines))
            self.assertTrue(any(w.startswith(word) for w in wrong), (line, wrong))

    def test_no_probe_or_no_end_fails(self) -> None:
        self.assertTrue(kexec_distro.verdict(kexec_distro.probe_results(["x"])))
        wrong = kexec_distro.verdict(kexec_distro.probe_results(GOOD[:-1]))
        self.assertIn("no PROBE end", wrong)

    def test_a_failed_unit_is_named(self) -> None:
        lines = [*GOOD, "PROBE failed-unit=foo.service"]
        wrong = kexec_distro.verdict(kexec_distro.probe_results(lines))
        self.assertIn("failed unit foo.service", wrong)

    def test_an_entry_of_another_owner_in_a_home_is_named(self) -> None:
        lines = [x for x in GOOD if not x.startswith("PROBE foreign-homes=")]
        lines += ["PROBE foreign-homes=1", "PROBE foreign-home=0:0 /home/op/.config"]
        wrong = kexec_distro.verdict(kexec_distro.probe_results(lines))
        self.assertEqual(
            wrong,
            [
                "foreign-homes=['1'] (want 0)",
                "not the account's: 0:0 /home/op/.config",
            ],
        )

    def test_the_shell_a_cell_runs_parses(self) -> None:
        for script in (
            kexec_distro.PROBE,
            kexec_distro.IDENTITY,
            kexec_distro.MOVE,
        ):
            done = subprocess.run(["sh", "-n"], input=script, text=True)
            self.assertEqual(done.returncode, 0, script)

    def test_the_clone_must_show_the_decoys_identity(self) -> None:
        names = "hostname static machine mac link-local routed client"
        keys = names.split()
        output = "".join(f"id-{key}=v {key}\n" for key in keys)
        rows = kexec_distro.decoy_identity(output, False)
        self.assertEqual(rows["id-link-local"], "v link-local")
        for key in keys:
            self.assertIn(f"id-{key}=", kexec_distro.IDENTITY)
            with self.assertRaises(kexec_distro.CellFailed):
                kexec_distro.decoy_identity(output.replace(f"v {key}\n", "\n"), False)
        # A decoy that kept its old name or address tests nothing.
        with self.assertRaises(kexec_distro.CellFailed):
            kexec_distro.decoy_identity(output, True)
        moved = output.replace("v static", kexec_distro.MOVED_NAME).replace(
            "v mac", kexec_distro.MOVED_MAC
        )
        kexec_distro.decoy_identity(moved, True)
        decoy = {"hostkey": "h", "release": "r", **rows}
        want = kexec_distro.wants({}, decoy)
        self.assertEqual({k: v for k, v in want.items() if k in rows}, rows)

    def test_the_moved_decoys_are_moved(self) -> None:
        # One of each family. A merge once lost Debian's flag, and its cell
        # would have passed without testing the move.
        cells = {name for name, spec in kexec_distro.DISTROS.items() if "moved" in spec}
        self.assertEqual(
            cells, {"kexec-clone-d13", "kexec-clone-arch", "kexec-clone-f44"}
        )
        for name in cells:
            self.assertIs(kexec_distro.DISTROS[name]["moved"], True)

    def test_no_decoy_moves_in_a_run_that_keeps_images(self) -> None:
        spec = kexec_distro.DISTROS["kexec-clone-f44"]
        self.assertTrue(kexec_distro.moves(spec, None))
        self.assertFalse(kexec_distro.moves(spec, Path("images")))
        self.assertFalse(kexec_distro.moves({}, None))
        # The step and the judgement of the decoy's name follow the same answer.
        source = Path(kexec_distro.__file__).read_text()
        self.assertEqual(source.count("moves(spec, images)"), 1)
        self.assertIn('    if move:\n        vm.must("cat > /run/cell-move"', source)
        self.assertIn("decoy_identity(vm.must(IDENTITY, 300), move)", source)

    def test_a_cell_adds_its_own_wants(self) -> None:
        extra = {"hostkey": "abc", "lockdown": "integrity"}
        lines = [*GOOD, "PROBE hostkey=abc", "PROBE lockdown=none"]
        wrong = kexec_distro.verdict(kexec_distro.probe_results(lines), extra)
        self.assertEqual(wrong, ["lockdown=['none'] (want integrity)"])

    def test_a_person_ends_the_session_on_every_distribution(self) -> None:
        ends = {}
        for name, spec in kexec_distro.DISTROS.items():
            script = kexec_distro.probe(spec)
            self.assertNotIn("ENDCOMMAND", script)
            (line,) = re.findall(r"^(.*) > /run/cell-end 2>&1$", script, re.M)
            ends[name] = line
        for name in ("d13", "arch-deactivate", "f44-deactivate", "u2404", "u2604"):
            self.assertEqual(ends[f"kexec-clone-{name}"], "person deactivate")
        self.assertEqual(ends["kexec-clone-u2604-sb"], "person emergency")
        self.assertEqual(ends["kexec-clone-arch"], "systemctl reboot -f")

    def test_an_end_the_power_off_cut_short_is_no_failure(self) -> None:
        for line in ("PROBE end-exit=0", "PROBE end-exit=143"):
            found = kexec_distro.probe_results([*GOOD, line])
            self.assertEqual(kexec_distro.verdict(found), [])

    def test_the_wants_follow_the_cell(self) -> None:
        decoy = {"hostkey": "k", "release": "7.0.0-44-generic"}
        plain = kexec_distro.wants(kexec_distro.DISTROS["kexec-clone-d13"], decoy)
        # Every clone boots with lockdown=integrity.
        # And the Debian cell with QEMU's pvpanic devices wants both unbound.
        owner = "root:root:755 root:root:755"
        self.assertEqual(
            plain,
            {
                "hostkey": "k",
                "lockdown": "integrity",
                "endings": "active",
                "pvpanic": "unbound,unbound,",
                "local-owner": owner,
                "config-exit": "0",
                "verify": "ran",
                "status-finished": "1",
            },
        )
        for key in ("config-exit", "verify", "status-finished"):
            # A line that never came fails the cell like a wrong one.
            wrong = kexec_distro.verdict(kexec_distro.probe_results(GOOD), plain)
            self.assertTrue(any(w.startswith(f"{key}=None") for w in wrong), wrong)
        for key in ("pvpanic", "local-owner", "config-exit", "verify"):
            del plain[key]
        del plain["status-finished"]
        arch = kexec_distro.wants(kexec_distro.DISTROS["kexec-clone-arch"], decoy)
        self.assertEqual(arch, plain)
        ubuntu = kexec_distro.wants(kexec_distro.DISTROS["kexec-clone-u2604"], decoy)
        self.assertEqual(
            ubuntu,
            {
                "hostkey": "k",
                "lockdown": "integrity",
                "endings": "active",
                "apparmor": "Y",
                "network": "yes",
            },
        )
        sb = kexec_distro.wants(kexec_distro.DISTROS["kexec-clone-u2604-sb"], decoy)
        self.assertEqual(sb["lockdown"], "integrity")
        self.assertEqual(sb["release"], "7.0.0-44-generic")

    def test_the_posture_cell_wants_the_masks_tmpfs_and_alarm(self) -> None:
        decoy = {"hostkey": "k", "release": "6.12.0"}
        spec = kexec_distro.DISTROS["kexec-clone-d13-posture"]
        want = kexec_distro.wants(spec, decoy)
        self.assertEqual(
            {k: want[k] for k in ("unmasked", "untmpfs", "kept-alarm", "alarm-set")},
            {"unmasked": "", "untmpfs": "", "kept-alarm": "yes", "alarm-set": "yes"},
        )
        self.assertIn("power-profiles-daemon", str(spec["packages"]))
        good = [*GOOD, "PROBE unmasked=", "PROBE untmpfs=", "PROBE kept-alarm=yes"]
        good += ["PROBE alarm-set=yes", "PROBE hostkey=k", "PROBE lockdown=integrity"]
        good += ["PROBE endings=active"]
        good += ["PROBE local-owner=root:root:755 root:root:755 "]
        found = kexec_distro.probe_results(good)
        self.assertEqual(kexec_distro.verdict(found, want), [])
        bad = [*good, "PROBE unmasked=power-profiles-daemon.service,"]
        wrong = kexec_distro.verdict(kexec_distro.probe_results(bad), want)
        self.assertTrue(any(w.startswith("unmasked=") for w in wrong), wrong)
        # The probe checks every masked unit and every tmpfs directory.
        self.assertIn("power-profiles-daemon.service tlp.service", kexec_distro.PROBE)
        self.assertIn("/var/lib/upower", kexec_distro.PROBE)
        self.assertNotIn("MASKED", kexec_distro.PROBE)
        # A plain cell wants none of it.
        plain = kexec_distro.wants(kexec_distro.DISTROS["kexec-clone-d13"], decoy)
        self.assertNotIn("unmasked", plain)

    def test_the_hook_must_say_on_the_screen_that_it_cleared_the_alarm(self) -> None:
        cleared = kexec_distro.ALARM_CLEARED.encode()
        shown = b"".join(bytes((c, 7)) for c in b"[ 9.1] " + cleared)
        with tempfile.TemporaryDirectory() as tmp:
            memory = Path(tmp, "memory")
            memory.write_bytes(b"\0" * 99 + cleared + shown)
            self.assertEqual(
                kexec_distro.alarm_wrong(kexec_distro.screen_words(memory)), []
            )
            # The program's own text is no proof that it wrote it.
            memory.write_bytes(b"\0" * 99 + cleared)
            self.assertTrue(kexec_distro.alarm_wrong(kexec_distro.screen_words(memory)))

    def test_only_the_guest_s_own_power_off_counts(self) -> None:
        # As QEMU sends them: the guest's power-off, and the harness's quit.
        at = {"seconds": 1798209098, "microseconds": 500000}
        event = {"event": "SHUTDOWN", "timestamp": at}
        own = event | {"data": {"guest": True, "reason": "guest-shutdown"}}
        self.assertEqual(kexec_distro.guest_off(own), 1798209098.5)
        ours = event | {"data": {"guest": False, "reason": "host-qmp-quit"}}
        self.assertIsNone(kexec_distro.guest_off(ours))
        self.assertIsNone(kexec_distro.guest_off({"return": {}}))
        self.assertIsNone(kexec_distro.guest_off(own | {"event": "STOP"}))

    def test_the_ending_s_times_are_read_from_the_screen(self) -> None:
        rows = [
            "[   30.250000] cell-lid: closing",
            f"[   30.260000] {kexec_distro.KEXEC_ALARM_CLEARED}",
            "[   31.300000] reboot: Power down",
        ]
        screen = "".join(row.ljust(80) for row in rows).encode()
        shown = b"".join(bytes((c, 7)) for c in screen)
        with tempfile.TemporaryDirectory() as tmp:
            memory = Path(tmp, "memory")
            for before in (b"", b"\0" * 99, b"\xff" * 40000):
                memory.write_bytes(before + shown + b"\0" * 9)
                self.assertEqual(kexec_distro.screen_lines(memory), rows)
            memory.write_bytes(screen)
            self.assertEqual(kexec_distro.screen_lines(memory), [])

    def test_a_driver_that_hangs_ends_the_session_at_the_hooks_limit(self) -> None:
        ends = {n for n, spec in kexec_distro.DISTROS.items() if spec.get("stuck")}
        self.assertEqual(ends, {"kexec-clone-f44-stuck"})
        script = kexec_distro.probe(kexec_distro.DISTROS["kexec-clone-f44-stuck"])
        self.assertRegex(
            script, r"every_nth\) && \(out stuck-ready\) && person deactivate; \} >"
        )
        screen = {kexec_distro.ORDERLY, kexec_distro.LAST_RESORT}
        wrong = kexec_distro.stuck_wrong
        self.assertEqual(wrong(screen, 100.0, 140.0), [])
        for seen, ready, off in (
            ({kexec_distro.ORDERLY}, 100.0, 140.0),
            ({kexec_distro.LAST_RESORT}, 100.0, 140.0),
            (screen, 100.0, 110.0),
            (screen, 100.0, 300.0),
            (screen, None, 140.0),
            (screen, 100.0, None),
        ):
            self.assertEqual(len(wrong(seen, ready, off)), 1, (seen, ready, off))

    def test_every_clone_wants_the_listener_running(self) -> None:
        decoy = {"hostkey": "k", "release": "6.12.0"}
        for name, spec in kexec_distro.DISTROS.items():
            self.assertEqual(kexec_distro.wants(spec, decoy)["endings"], "active", name)
        self.assertIn("systemctl is-active nails-endings.service", kexec_distro.PROBE)
        lines = [*GOOD, "PROBE endings=inactive"]
        wrong = kexec_distro.verdict(
            kexec_distro.probe_results(lines), {"endings": "active"}
        )
        self.assertEqual(wrong, ["endings=['inactive'] (want active)"])

    def test_the_ending_cells_want_their_ending(self) -> None:
        decoy = {"hostkey": "k", "release": "6.12.0"}
        chord = kexec_distro.wants(kexec_distro.DISTROS["kexec-clone-d13-chord"], decoy)
        self.assertEqual(
            {k: chord[k] for k in ("ending-alarm", "keyboard", "ready-ending")},
            {"ending-alarm": "yes", "keyboard": "USB", "ready-ending": ""},
        )
        lid_spec = kexec_distro.DISTROS["kexec-clone-f44-plasma-lid"]
        self.assertEqual(lid_spec["desktop"], "fedora-44-kde")
        lid = kexec_distro.wants(lid_spec, decoy)
        self.assertEqual(lid["powerdevil-lock"], "yes")
        self.assertNotIn("powerdevil-lock", chord)
        # A desktop's console takes no kernel line, so they go to one of their
        # own, and the cell fails when they do not arrive there.
        self.assertEqual(lid["kernel-console"], "yes")
        self.assertNotIn("kernel-console", chord)
        compile(kexec_distro.LID, "cell-lid", "exec")
        self.assertIn('log.write(f"<5>{LINE}\\n")', kexec_distro.LID)
        # The probe waits for the helper before it says whether they did.
        wait = (
            "for i in $(seq 50); do\n      if [ -e /run/cell-lid-console ]; then break"
        )
        probe = kexec_distro.PROBE
        self.assertIn(wait, probe)
        self.assertLess(probe.index(wait), probe.index("out kernel-console=yes"))
        self.assertNotIn(
            "ending-alarm",
            kexec_distro.wants(kexec_distro.DISTROS["kexec-clone-d13"], decoy),
        )
        # The lid closes from its open start, a few seconds on.
        self.assertIn("emit(0)\nwhile not os.path.exists", kexec_distro.LID)
        self.assertIn("touch /run/cell-lid-close", kexec_distro.PROBE)

    def test_the_chord_cell_needs_a_usb_keyboard(self) -> None:
        found = re.search(r"awk -v RS= '([^']*)'", kexec_distro.PROBE)
        assert found is not None
        row = "Vendor=0001\nH: Handlers=kbd event1 \nB: KEY={}\nB: MSC=10\n\n"
        keys = row.format("ff9f207ac14057ff febeffdfffefffff fffffffffffffffe")
        button = "I: Bus=0019 " + row.format("8000 10000000000000 0")
        for devices, there in (
            (button + "I: Bus=0003 " + keys, True),
            (button + "I: Bus=0011 " + keys, False),
            (button + "I: Bus=0003 " + row.format("8000 10000000000000 0"), False),
            (button, False),
        ):
            command = ["awk", "-v", "RS=", found[1]]
            done = subprocess.run(command, input=devices, text=True, check=False)
            self.assertEqual(done.returncode == 0, there, devices)

    def test_an_ending_must_be_the_listeners_power_off(self) -> None:
        lines = ["PROBE end", "PROBE ready-ending"]
        cleared = {kexec_distro.KEXEC_ALARM_CLEARED}
        wrong = kexec_distro.ending_wrong
        self.assertEqual(wrong(lines, cleared, 100.0, 104.0), [])
        self.assertTrue(wrong(lines, cleared, None, None))
        self.assertTrue(wrong(["PROBE end"], cleared, 100.0, 104.0))
        late = wrong(lines, cleared, 100.0, 101.0 + kexec_distro.ENDING_WITHIN)
        self.assertTrue(any("after the ending was ready" in w for w in late), late)
        self.assertTrue(wrong(lines, cleared, 100.0, None))
        missed = wrong([*lines, "PROBE ending-missed"], cleared, 100.0, 104.0)
        self.assertTrue(any("fallback" in w for w in missed), missed)
        orderly = wrong(lines, cleared | {kexec_distro.ORDERLY}, 100.0, 104.0)
        self.assertTrue(any("orderly" in w for w in orderly), orderly)
        # The hook's own line is no proof of the listener's clear.
        for screen in (set(), {kexec_distro.ALARM_CLEARED}):
            uncleared = wrong(lines, screen, 100.0, 104.0)
            self.assertTrue(any("wake alarm" in w for w in uncleared), uncleared)

    def test_the_clocks_alarm_must_be_on_before_and_off_after(self) -> None:
        wrong = kexec_distro.clock_wrong
        self.assertEqual(wrong([True, False], True), [])
        self.assertEqual(wrong([False], False), [])
        for alarm, ending in (
            ([True, True], True),
            ([False, False], True),
            ([False], True),
            ([True], False),
        ):
            self.assertTrue(wrong(alarm, ending), (alarm, ending))

    def test_the_clocks_alarm_is_bit_5_of_register_b(self) -> None:
        class Monitor:
            def __init__(self, said: str) -> None:
                self.said = said
                self.sent: list[object] = []

            def call(self, command: str, **arguments: object) -> object:
                self.sent.append(arguments["command-line"])
                return self.said if str(self.sent[-1]).startswith("i ") else ""

        for said, on in (("0x22", True), ("0x02", False)):
            monitor = Monitor(f"portb[0x0071] = {said}\r\n")
            self.assertEqual(kexec_distro.alarm_on(monitor), on)  # type: ignore[arg-type]
            self.assertEqual(monitor.sent, ["o /b 0x70 0x0b", "i /b 0x71"])
        with self.assertRaises(kexec_distro.CellFailed):
            kexec_distro.alarm_on(Monitor("unknown command"))  # type: ignore[arg-type]

    def test_the_checks_cell_takes_the_programs_from_the_archive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp, "nails-1.tar.gz")
            with tarfile.open(archive, "w:gz") as tar:
                for name in ("nails", "nails-init"):
                    held = tarfile.TarInfo(f"nails-1/{name}")
                    held.size = len(name)
                    tar.addfile(held, io.BytesIO(name.encode()))
            want = {"nails": b"nails", "nails-init": b"nails-init"}
            self.assertEqual(kexec_distro.programs(archive), want)

    def test_the_power_off_time_is_qemus_event(self) -> None:
        ours, theirs = socket.socketpair()
        with ours, theirs:
            theirs.sendall(
                b'{"timestamp": {"seconds": 7, "microseconds": 500000}, '
                b'"event": "SHUTDOWN", "data": {"guest": true}}\n'
                b'{"return": {"status": "shutdown"}}\n'
            )
            qmp = kexec_distro.Qmp.__new__(kexec_distro.Qmp)
            qmp.off, qmp.lock = None, threading.Lock()
            qmp.file = ours.makefile("rw", encoding="utf-8")
            self.assertEqual(qmp.call("query-status"), {"status": "shutdown"})
            self.assertEqual(qmp.off, 7.5)
            qmp.file.close()

    def test_a_desktop_image_comes_in_its_parts_or_whole(self) -> None:
        parts = {
            "asset": "x.qcow2",
            "sha256Hex": "ab",
            "parts": [
                {"name": "x.qcow2.part00", "sha256Hex": "01"},
                {"name": "x.qcow2.part01", "sha256Hex": "02"},
            ],
        }
        base = f"{kexec_distro.TEST_IMAGES}/images-fedora-44-kde"
        self.assertEqual(
            kexec_distro.desktop_files(parts, "fedora-44-kde"),
            [(f"{base}/x.qcow2.part00", "01"), (f"{base}/x.qcow2.part01", "02")],
        )
        whole = {"asset": "x.qcow2", "sha256Hex": "ab"}
        self.assertEqual(
            kexec_distro.desktop_files(whole, "fedora-44-kde"),
            [(f"{base}/x.qcow2", "ab")],
        )

    def test_a_refusal_cell_wants_its_refusal_and_a_failed_activate(self) -> None:
        good = (
            "a line\nthe volume's system has no modules (kernel-modules)\n"
            "activate-ended=1\n"
        )
        self.assertEqual(kexec_distro.refusal_wrong(good, "kernel-modules"), [])
        for text in [
            good.replace("kernel-modules", "kernel-none"),
            good.replace("activate-ended=1", "activate-ended=0"),
            good.replace("activate-ended=1\n", ""),
        ]:
            self.assertTrue(kexec_distro.refusal_wrong(text, "kernel-modules"), text)
        both = "kernel-modules log-accounting"
        self.assertEqual(
            kexec_distro.refusal_wrong(good, both), ["no refusal (log-accounting)"]
        )

    def test_an_entry_that_ended_with_0_gets_time_for_its_shutdown(self) -> None:
        asked = "Type yes to go on: "
        limit = kexec_distro.SHUTDOWN_LIMIT
        for said, since in [
            ("", 0),
            (asked, limit + 1),
            (f"{asked}\nactivate-ended=0\n", 0),
            (f"{asked}\nactivate-ended=0\n", limit),
        ]:
            self.assertIsNone(kexec_distro.entry_wrong(said, since), (said, since))
        for said, since, words in [
            (f"{asked}\nactivate-ended=1\n", 0, "the decoy stayed up: Type yes"),
            (f"{asked}\nactivate-ended=10\n", 0, "the decoy stayed up: Type yes"),
            # The question leaves the line open when nothing answers it.
            (f"{asked}activate-ended=1\n", 0, "the decoy stayed up: Type yes"),
            (f"{asked}\nactivate-ended=0\n", limit + 1, f"up for {limit} s: Type yes"),
        ]:
            wrong = kexec_distro.entry_wrong(said, since)
            self.assertIn(words, str(wrong), (said, since))

    def test_the_ubuntu_cells(self) -> None:
        cells = kexec_distro.DISTROS
        for name in ["kexec-clone-u2404", "kexec-clone-u2604", "kexec-clone-u2604-sb"]:
            self.assertNotIn("refuse", cells[name], name)
        self.assertTrue(cells["kexec-clone-u2604-sb"]["secure_boot"])
        upgrade = cells["kexec-clone-u2404-upgrade"]
        self.assertEqual(upgrade["refuse"], "kernel-modules")
        self.assertTrue(
            upgrade["secure_boot"], "only lockdown boots the decoy's kernel"
        )
        self.assertIn("linux-generic-hwe-24.04", str(upgrade["upgrade"]))
        refuses = cells["kexec-clone-u2604-load-kexec"]
        self.assertEqual(refuses["refuse"], "load-kexec log-accounting")
        self.assertIn("install -y acct", str(refuses["setup"]))
        for name, spec in cells.items():
            self.assertLessEqual(set(spec), kexec_distro.SPEC_KEYS, name)

    def test_ubuntus_collector_is_refused_until_it_is_purged(self) -> None:
        one = [n for n, spec in kexec_distro.DISTROS.items() if spec.get("collector")]
        self.assertEqual(one, ["kexec-clone-u2604"])
        ready = "ready   pre-entry: nothing that runs now would record the entry\n"
        on = (
            "refused log-accounting: sysstat keeps dated records of this computer's "
            "activity on a disk (/var/log/sysstat/sa25); remove it (sudo apt purge "
            "sysstat on Debian and Ubuntu), delete the records it kept (sudo rm -rf "
            "/var/log/sysstat), then restart\n         fix: delete them\n"
        )
        acct = "refused log-accounting: the kernel's process accounting is on\n"
        wrong = kexec_distro.collector_wrong
        self.assertEqual(wrong(on, ready), [])
        self.assertEqual(wrong(acct + on, ready), [])
        for before in ("", ready, acct, on.replace("refused", "warning")):
            self.assertIn("does not refuse", wrong(before, ready)[0], before)
        for command in ("sudo apt purge sysstat", "sudo rm -rf /var/log/sysstat"):
            self.assertIn(command, wrong(on.replace(command, "it"), ready)[0])
        self.assertIn("still refuses", wrong(on, on)[-1])
        # A report that never came to that check proves nothing.
        self.assertIn("did not judge", wrong(on, "")[0])

    def test_only_what_is_installed_is_purged(self) -> None:
        with tempfile.TemporaryDirectory() as made:
            tools = Path(made)
            for name, body in {
                "dpkg-query": '[ "$2" = sysstat ]',
                "apt-get": f'echo "$@" >> {made}/purged',
            }.items():
                (tools / name).write_text(f"#!/bin/sh\n{body}\n")
                (tools / name).chmod(0o755)
            command = kexec_distro.purge("plocate", "sysstat")
            env = os.environ | {"PATH": f"{made}:{os.environ['PATH']}"}
            subprocess.run(["bash", "-c", command], check=True, env=env)
            purged = (tools / "purged").read_text()
        self.assertEqual(purged, "-q purge -y sysstat\n")

    def test_the_calamares_decoy_has_the_stock_line(self) -> None:
        self.assertTrue(kexec_distro.DISTROS["kexec-clone-d13-calamares"]["calamares"])
        uuid = "0a1b2c3d-0000-4000-8000-000000000001"
        # As calamares 3.3.14 prints it with Debian 13's crypttabOptions.
        self.assertEqual(
            kexec_calamares.crypttab_line(uuid),
            f"luks-{uuid} UUID={uuid}     /crypto_keyfile.bin "
            "luks,discard,keyscript=/bin/cat",
        )
        root = kexec_calamares.fstab(uuid, "AB12-34CD").splitlines()[1].split()
        self.assertEqual(root[:3], [f"/dev/mapper/luks-{uuid}", "/", "ext4"])

    def test_grubs_question_is_answered_once(self) -> None:
        class Asked(kexec_distro.VM):
            def __init__(self, work: Path) -> None:
                self.work, self.lines, self.on_line = work, [], []
                self.passphrase = "secret"

        ours, guest = socket.socketpair()
        with tempfile.TemporaryDirectory() as tmp:
            vm = Asked(Path(tmp))
            reader = threading.Thread(target=vm._read, args=(ours,), daemon=True)
            reader.start()
            guest.sendall(b"Welcome\nEnter passphrase for hd0,")
            guest.sendall(b"msdos5 (0a1b): ")
            typed = b""
            guest.settimeout(10)
            while not typed.endswith(b"\r"):
                typed += guest.recv(64)
            guest.settimeout(2)
            with self.assertRaises(TimeoutError):
                guest.recv(64)
            guest.close()
            reader.join(10)
        ours.close()
        self.assertEqual(typed, b"secret\r")

    def test_the_daily_line_is_the_pages_own(self) -> None:
        page = kexec_distro.DAILY_PAGE.read_text(encoding="utf-8")
        entry = kexec_distro.daily_line(page, "/dev/vdb", "activate")
        self.assertIn(entry.replace("/dev/vdb", "/dev/sdX2"), page)
        self.assertIn("unshare --mount", entry)
        check = kexec_distro.daily_line(page, "/dev/vdb", "check")
        self.assertEqual(check.replace("nails check", "nails activate"), entry)
        for broken in (
            page.replace(kexec_distro.DAILY_HEADING, "### Other"),
            page.replace("/dev/sdX2", "/dev/sdY"),
        ):
            with self.assertRaises(kexec_distro.CellFailed):
                kexec_distro.daily_line(broken, "/dev/vdb", "check")

    def test_the_daily_lines_sudo_rule_comes_after_the_accounts_own(self) -> None:
        source = Path(kexec_distro.__file__).read_text(encoding="utf-8")
        rules = set(re.findall(r"/etc/sudoers\.d/[\w-]+", source))
        self.assertIn("/etc/sudoers.d/op", rules)
        self.assertEqual(max(rules), kexec_distro.DAILY_SUDO)

    def test_the_daily_check_must_be_ready_and_leave_nothing_open(self) -> None:
        ready = "ready    clock: reads\nReady: every check passed; it may\n"
        self.assertEqual(kexec_distro.daily_wrong(ready, ""), [])
        self.assertTrue(kexec_distro.daily_wrong(ready, "/dev/mapper/data\n"))
        self.assertTrue(kexec_distro.daily_wrong("Not ready: 1 refused\n", ""))
        self.assertTrue(kexec_distro.daily_wrong("Operation not permitted\n", ""))

    def test_a_decoy_that_was_not_asked_has_not_closed_the_volume(self) -> None:
        # Of the first grep, what ended meanwhile makes the status 2.
        fakes = (
            "ls() { return 2; }; "
            'grep() { if [ "$1" = -l ]; then printf %s "{held}"; return 2; fi; '
            "return {read}; }; "
        )

        def left(held: str, read: int, lost: bool = False) -> str:
            def ssh(command: str, *_: object) -> subprocess.CompletedProcess[str]:
                script = fakes.replace("{held}", held).replace("{read}", str(read))
                return subprocess.run(
                    ["bash", "-c", "exit 255" if lost else script + command],
                    capture_output=True,
                    text=True,
                    check=False,
                )

            vm = object.__new__(kexec_distro.VM)
            with (
                mock.patch.object(vm, "ssh", ssh),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                return kexec_distro.daily_left(vm)

        self.assertEqual(left("", 0), "")
        self.assertEqual(left("/proc/7/mountinfo", 0), "/proc/7/mountinfo")
        for read, lost in ((2, False), (0, True)):
            with self.assertRaises(kexec_distro.CellFailed):
                left("", read, lost)

    def test_a_held_volume_must_be_loud_and_name_the_commands(self) -> None:
        page = kexec_distro.DAILY_PAGE.read_text(encoding="utf-8")
        line = kexec_distro.daily_line(page, "/dev/vdb", "check")
        said = "\n".join(re.findall(r'echo "(.*?)"', line))
        held = f"{kexec_distro.DESKTOP} /dev/mapper/data ext4 rw\n{said}\n"
        self.assertEqual(
            kexec_distro.daily_closing(held),
            ["sudo umount -A /dev/mapper/data", "sudo cryptsetup close data"],
        )
        for silent in (said, held.replace("STILL OPEN", ""), held.split("End")[0]):
            with self.assertRaises(kexec_distro.CellFailed):
                kexec_distro.daily_closing(silent)

    def test_the_check_of_a_held_volume_must_refuse_the_desktops_mount(self) -> None:
        kexec_distro.daily_refused(
            "ready    volume: open\nrefused  mount-elsewhere: the volume is mounted at"
        )
        for other in (
            "refused  volume-busy: a program holds it",
            "ready    mount-elsewhere: nothing",
            "",
        ):
            with self.assertRaises(kexec_distro.CellFailed):
                kexec_distro.daily_refused(other)

    def test_every_cell_is_in_the_lane(self) -> None:
        from ci import kexec

        for name, spec in kexec_distro.DISTROS.items():
            self.assertEqual(name in kexec.cells(), not spec.get("pending"), name)
            self.assertTrue(name.startswith("kexec-clone-"), name)


def with_systemctl(command: str, state: str) -> subprocess.CompletedProcess[str]:
    """Run ``command`` with a ``systemctl`` whose ``show`` runs ``state``."""
    with tempfile.TemporaryDirectory() as tmp:
        fake = Path(tmp) / "systemctl"
        fake.write_text(f"#!/bin/sh\n{state}\n")
        fake.chmod(0o755)
        env = {**os.environ, "PATH": f"{tmp}:{os.environ['PATH']}"}
        return subprocess.run(
            ["sh", "-c", command], env=env, text=True, capture_output=True
        )


class QuietTest(unittest.TestCase):
    def test_the_masks_are_runtime_ones_the_clone_does_not_copy(self) -> None:
        command = kexec_distro.quiet_command()
        self.assertIn("mask --runtime", command)
        for job in kexec_distro.PERIODIC:
            self.assertIn(f"{job}.timer {job}.service", command)
        # The posture cell judges what the session masks: none of those.
        for unit in kexec_distro.POSTURE_MASKED.split():
            self.assertNotIn(f" {unit}", command)

    def test_a_unit_not_quiet_is_named(self) -> None:
        command = kexec_distro.still_active_command()
        quiet = 'case "$3" in LoadState) echo masked ;; *) echo inactive ;; esac'
        self.assertEqual(with_systemctl(command, quiet).returncode, 0)
        for load, active in [("loaded", "inactive"), ("masked", "active")]:
            state = (
                f'case "$4:$3" in man-db.timer:LoadState) echo {load} ;; '
                f"man-db.timer:ActiveState) echo {active} ;; "
                "*:LoadState) echo masked ;; *) echo inactive ;; esac"
            )
            done = with_systemctl(command, state)
            self.assertNotEqual(done.returncode, 0)
            self.assertEqual(
                done.stdout,
                f"periodic unit not quiet: man-db.timer load={load} active={active}\n",
            )

    def test_the_copy_of_an_accounts_local_directory_must_be_roots(self) -> None:
        spec = kexec_distro.DISTROS["kexec-clone-d13-posture"]
        self.assertEqual(spec["with"], "/usr/local")
        want = {"local-owner": "root:root:755 root:root:755"}
        for owner in ("op:op:775 op:op:775 ", "root:root:755 op:op:755 "):
            found = kexec_distro.probe_results([*GOOD, f"PROBE local-owner={owner}"])
            wrong = kexec_distro.verdict(found, want)
            self.assertTrue(any(w.startswith("local-owner=") for w in wrong), wrong)

    def test_the_variable_store_may_not_change(self) -> None:
        self.assertEqual(kexec_distro.store_verdict(b"abc", b"abc"), [])
        self.assertIn("1 bytes", kexec_distro.store_verdict(b"abc", b"abd")[0])
        self.assertIn("2 bytes", kexec_distro.store_verdict(b"abc", b"a")[0])


class WindowTest(unittest.TestCase):
    def test_the_setup_may_change_only_the_named_files(self) -> None:
        before = "/etc/hosts\t1.0\t1.0\n/var/log/wtmp\t1.0\t1.0\n/gone\t1.0\t1.0\n"
        after = "/etc/hosts\t1.0\t2.0\n/var/log/wtmp\t3.0\t3.0\n/new\t4.0\t4.0\n"
        moved = kexec_distro.changed(before, after)
        self.assertEqual(moved, {"/etc/hosts", "/var/log/wtmp", "/gone", "/new"})
        wrong = kexec_distro.setup_verdict(moved)
        self.assertTrue(wrong)
        for path in ("/etc/hosts", "/gone", "/new"):
            self.assertIn(path, wrong[0])
        self.assertNotIn("/var/log/wtmp", wrong[0])
        self.assertEqual(kexec_distro.setup_verdict({"/var/log/wtmp"}), [])
        # The volume is mounted in /run, so no folder for it is left on the disk.
        self.assertIn("/mnt/data", kexec_distro.setup_verdict({"/mnt/data"})[0])
        # Every Ubuntu cell is rid of sysstat before the window opens.
        sample = "/var/log/sysstat/sa25"
        self.assertIn(sample, kexec_distro.setup_verdict({sample})[0])
        self.assertEqual(kexec_distro.changed(before, before), set())
        for lists in (("", ""), (before, "")):
            with self.assertRaisesRegex(kexec_distro.CellFailed, "is empty"):
                kexec_distro.changed(*lists)

    def test_the_session_writes_nothing_and_is_measured(self) -> None:
        self.assertEqual(kexec_distro.session_verdict(0, "1.0 Linux version"), [])
        self.assertTrue(kexec_distro.session_verdict(65536, "1.0 Linux version"))
        self.assertTrue(kexec_distro.session_verdict(None, "1.0 Linux version"))
        self.assertTrue(kexec_distro.session_verdict(0, None), "never opened")


OOMD = (
    'avc:  denied  { sendto } for  pid=312 comm="systemd-oomd" '
    'path="/run/systemd/journal/socket" '
    "scontext=system_u:system_r:systemd_oomd_t:s0 "
    "tcontext=system_u:system_r:syslogd_t:s0 "
    "tclass=unix_dgram_socket permissive=0"
)
ISSUE = OOMD.replace("systemd_oomd_t", "systemd_ssh_issue_t")


def fedora(*lines: str, extra: tuple[str, ...] = ()) -> dict[str, list[str]]:
    """A Fedora probe with the denial ``lines``."""
    probe = ["PROBE begin", "PROBE selinux=Enforcing", "PROBE keys-relabel=0"]
    probe += ["PROBE clock-relabel=0", "PROBE policy=rebuilt"]
    probe += ["PROBE policy-modules=410", "PROBE policy-bytes=3700000,3690000"]
    probe += [f"PROBE avc={len(lines)}", *extra]
    probe += [f"PROBE avc-line=[    3.6] audit: {x}" for x in lines]
    return kexec_distro.probe_results(probe)


class FedoraTest(unittest.TestCase):
    def test_only_the_known_denials_pass(self) -> None:
        self.assertEqual(kexec_distro.selinux_wrong(fedora(OOMD, ISSUE)), [])
        for other in [
            OOMD.replace("systemd_oomd_t", "systemd_hwdb_t"),
            OOMD.replace("syslogd_t", "init_t"),
            OOMD.replace("sendto", "write"),
            OOMD.replace("unix_dgram_socket", "unix_stream_socket"),
            OOMD.replace("/run/systemd/journal/socket", "/dev/log"),
            "something avc:  denied that does not read",
            "avc:  denied  { read } for comm=x " + OOMD,
        ]:
            wrong = kexec_distro.selinux_wrong(fedora(OOMD, other))
            self.assertTrue(any(w.startswith("denial") for w in wrong), other)

    def test_each_release_takes_only_its_own_denials(self) -> None:
        f44 = kexec_distro.DISTROS["kexec-clone-f44"]["denials"]
        f45 = kexec_distro.DISTROS["kexec-clone-f45"]["denials"]
        self.assertEqual(kexec_distro.selinux_wrong(fedora(ISSUE), f44), [])  # type: ignore[arg-type]
        self.assertTrue(kexec_distro.selinux_wrong(fedora(ISSUE), f45))  # type: ignore[arg-type]

    def test_every_doubt_fails(self) -> None:
        for extra, word in [
            (("PROBE journal-failed=yes",), "the journal could not be read"),
            (("PROBE audit-lost=yes",), "audit lines were lost"),
        ]:
            self.assertIn(word, kexec_distro.selinux_wrong(fedora(extra=extra)))
        wrong = kexec_distro.selinux_wrong(kexec_distro.probe_results(["PROBE begin"]))
        self.assertEqual(len(wrong), 7, wrong)
        for key, value, word in (
            ("policy", "failed", "want rebuilt"),
            ("policy-modules", "0", "want 100 or more"),
            ("policy-modules", "", "want 100 or more"),
            ("policy-bytes", "3700000,1200", "not the old one's size"),
            ("policy-bytes", "3700000,", "not the old one's size"),
        ):
            probe = fedora(OOMD)
            probe[key] = [value]
            (only,) = kexec_distro.selinux_wrong(probe)
            self.assertIn(word, only)
        probe = fedora(OOMD)
        probe["avc"] = ["2"]
        self.assertTrue(kexec_distro.selinux_wrong(probe))

    def test_the_newest_image_is_taken(self) -> None:
        pattern = str(kexec_distro.DISTROS["kexec-clone-f44"]["pattern"])
        listing = (
            '<a href="Fedora-Cloud-Base-Generic-44-1.6.x86_64.qcow2">x</a>'
            '<a href="Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2">x</a>'
            '<a href="Fedora-Cloud-Base-Generic-44-1.7.x86_64.raw.xz">x</a>'
        )
        self.assertEqual(
            kexec_distro.newest(listing, pattern),
            "Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2",
        )
        self.assertIsNone(kexec_distro.newest("nothing", pattern))

    def test_the_archive_unpacks_its_two_programs_onto_the_volume(self) -> None:
        name = "nails-0.4.0-x86_64-unknown-linux-musl"
        command = kexec_distro.unpack_command(f"{name}.tar.gz")
        self.assertIn(f" {name}/nails {name}/nails-init;", command)
        self.assertIn(" -C /run/data ", command)
        for other in ("nails.tar.gz", f"{name}.zip", "nails-1;reboot.tar.gz"):
            with self.assertRaises(kexec_distro.CellFailed):
                kexec_distro.unpack_command(other)

    def test_the_root_of_a_cloud_image_is_its_largest_partition(self) -> None:
        table = """{"partitiontable": {"label": "gpt", "sectorsize": 512,
            "partitions": [
                {"node": "d1", "start": 262144, "size": 33292255},
                {"node": "d14", "start": 2048, "size": 6144},
                {"node": "d15", "start": 8192, "size": 253952}]}}"""
        self.assertEqual(
            kexec_distro.largest_partition(table), (262144 * 512, 33292255 * 512)
        )

    def test_an_images_run_writes_session_data_the_probe_reports(self) -> None:
        self.assertNotIn("SESSIONDATA", kexec_distro.PROBE)
        for word in kexec_distro.SESSION_DATA:
            self.assertIn(word, kexec_distro.PROBE)


class ReleaseGateTest(unittest.TestCase):
    """release.yml attests nothing before every cell group passed."""

    def test_the_tag_is_gated_on_the_flow_fence_and_clone_cells(self) -> None:
        text = (
            Path(__file__).resolve().parents[2] / ".github/workflows/release.yml"
        ).read_text(encoding="utf-8")
        attest = text.split("\n  attest:\n", 1)[1].split("runs-on:", 1)[0]
        for job in ("e2e", "fence", "clone", "rebuild", "sbom"):
            self.assertRegex(attest, rf"needs: \[.*\b{job}\b.*\]")
        for group in ("fence", "clone"):
            job = text.split(f"\n  {group}:\n", 1)[1].split("\n\n", 1)[0]
            self.assertIn("uses: ./.github/workflows/kexec.yml", job)
            self.assertIn(f"group: {group}\n", job)
            self.assertIn("cells: all\n", job)
            self.assertIn("cache: false", job)
        clone = text.split("\n  clone:\n", 1)[1].split("\n\n", 1)[0]
        self.assertIn("release-artifact: release-bundle", clone)


class Commands(kexec_distro.VM):
    """A machine that notes its commands and answers each with ``said``."""

    def __init__(self, said: str = "") -> None:
        self.ran: list[str] = []
        self.said = said

    def must(self, command: str, timeout: int = 900, stdin: str | None = None) -> str:
        self.ran.append(command)
        return self.said


class KnownOpenTest(unittest.TestCase):
    """A listed trace is printed; any other still fails the cell."""

    def judge(self, cell: str, own: set[str]) -> tuple[list[str], str]:
        times = kexec_distro.Times(Commands())
        lists = {"kexec-clone-f44": ("/etc/issue",)}
        with (
            mock.patch.object(kexec_distro.harness("known_open"), "KNOWN_OPEN", lists),
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            times.judge_session(cell, own | {"/both"}, {"/both"})
        return times.wrong, out.getvalue()

    def test_only_the_listed_paths_of_the_cell_pass(self) -> None:
        issue = "/etc/issue"
        wrong, said = self.judge("kexec-clone-f44", {issue})
        self.assertEqual(wrong, [])
        label = "KNOWN OPEN, blocks the release"
        self.assertIn(f"{label}: kexec-clone-f44 {issue}\n", said)
        wrong, said = self.judge("kexec-clone-f44", {issue, "/etc/other"})
        self.assertEqual(len(wrong), 1)
        self.assertIn("/etc/other", wrong[0])
        self.assertNotIn(issue, wrong[0])
        wrong, said = self.judge("kexec-clone-d13", {issue})
        self.assertIn(issue, wrong[0])
        self.assertNotIn(label, said)

    def test_only_the_whole_session_uses_the_lists(self) -> None:
        times = kexec_distro.Times(Commands())
        with contextlib.redirect_stdout(io.StringIO()):
            times.judge("init --clone", {"/etc/issue"}, set())
        self.assertEqual(len(times.wrong), 1)
        source = Path(kexec_distro.__file__).read_text(encoding="utf-8")
        self.assertEqual(source.count("known_open"), 2)


class CloneControlTest(unittest.TestCase):
    def test_the_control_holds_a_device_event(self) -> None:
        # The first word is the clock's before the times are set back.
        probe = kexec_distro.atimes().PROBE
        vm = Commands(f"1\n{probe}")
        times = kexec_distro.Times(vm)
        self.assertEqual(times.control(), {"1", probe})
        self.assertEqual(times.wrong, [])
        event = [i for i, line in enumerate(vm.ran) if "udevadm trigger" in line]
        self.assertEqual(len(event), 1, vm.ran)
        self.assertIn("awk", vm.ran[event[0] + 1], "listed right after it")
        self.assertIn("nsenter", vm.ran[event[0]], "without access times")

    def test_a_blind_list_is_no_clone_that_reads_nothing(self) -> None:
        times = kexec_distro.Times(Commands(""))
        self.assertEqual(times.stamped(), set())
        [wrong] = times.wrong
        self.assertIn("do not show the read of", wrong)

    def test_the_entrys_device_events_are_told_with_its_steps(self) -> None:
        vm = Commands()
        marker = f"KERNEL[9.1] change {kexec_distro.MARKER} (mem)"
        step = "[   12.1] EXT4-fs (dm-0): unmounting filesystem x."
        event = "KERNEL[12.2] remove /devices/virtual/block/dm-0 (block)"
        cookie = "DM_COOKIE=4194304"
        shown = [step, event, cookie]
        for lines, told, blind in (
            (["KERNEL[1.0] old", marker, step, "other", event, cookie], shown, False),
            (["KERNEL[1.0] old", step], [step], True),
        ):
            vm.lines = lines
            with contextlib.redirect_stdout(io.StringIO()) as out:
                kexec_distro.Times(vm).log_shown("the entry", 1)
            for line in told:
                self.assertIn(line, out.getvalue())
            self.assertNotIn("old", out.getvalue())
            self.assertNotIn("other", out.getvalue())
            self.assertEqual("the list is blind" in out.getvalue(), blind)

    def test_a_log_that_was_not_read_is_no_log_without_a_denial(self) -> None:
        denial = "echo 'audit: AVC avc:  denied  { read } for'"
        for dmesg, journal, clean in (
            ("echo a", "echo b", True),
            (denial, "echo b", False),
            ("echo a", denial, False),
            (":", "echo b", False),
            ("echo a", ":", False),
            ("return 1", "echo b", False),
            ("echo a", "echo cut; return 1", False),
        ):
            script = f"dmesg() {{ {dmesg}; }}; journalctl() {{ {journal}; }}; "
            with self.subTest(dmesg=dmesg, journal=journal):
                done = subprocess.run(
                    ["bash", "-c", script + kexec_distro.NO_DENIAL],
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(done.returncode == 0, clean)

    def test_a_denial_of_the_entry_is_told_from_the_cells_own(self) -> None:
        line = (
            'AVC avc:  denied  {{ {} }} for  pid=9 comm="x" path="/usr/bin/true" '
            "scontext=unconfined_u:unconfined_r:{}:s0 "
            "tcontext=system_u:system_r:{}:s0 tclass=process permissive=0"
        )
        own = line.format("transition", "unconfined_t", "kernel_t")
        entry = line.format("execute", "init_t", "user_tmp_t")
        vm = Commands("")
        vm.lines = [entry, own, "other", entry]
        for selinux, start, found, blind in (
            (
                True,
                0,
                {("init_t", "user_tmp_t", "process", "execute", "/usr/bin/true")},
                0,
            ),
            (
                True,
                1,
                {("init_t", "user_tmp_t", "process", "execute", "/usr/bin/true")},
                0,
            ),
            (
                True,
                2,
                {("init_t", "user_tmp_t", "process", "execute", "/usr/bin/true")},
                1,
            ),
            (True, 4, set(), 1),
            (False, 0, set(), 0),
        ):
            times = kexec_distro.Times(vm, selinux)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(times.denials("the entry", start), found)
            self.assertEqual(len(times.wrong), blind)
        # What the hidden system shows after the kexec is not the entry's.
        vm.lines = [own, f"[   36.4] {kexec_distro.KEXEC}", f"PROBE avc-line={entry}"]
        times = kexec_distro.Times(vm, True)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(times.denials("the entry", 0), set())
        self.assertEqual(times.wrong, [])

    def test_the_control_removes_the_mapping_without_a_cookie(self) -> None:
        asked: list[tuple[int, bytes]] = []

        def ioctl(_: object, number: int, request: bytes) -> None:
            asked.append((number, request))
            if len(asked) == 1:
                raise OSError("busy")

        with (
            mock.patch("fcntl.ioctl", ioctl),
            mock.patch("time.sleep"),
            mock.patch("builtins.open", mock.mock_open()),
        ):
            exec(kexec_distro.REMOVE, {})  # noqa: S102 - the cell's own program
        self.assertEqual(len(asked), 2)
        number, request = asked[-1]
        # _IOWR(0xfd, 4, struct dm_ioctl)
        self.assertEqual(number, 3 << 30 | 312 << 16 | 0xFD << 8 | 4)
        self.assertEqual(len(request), 312)
        self.assertEqual(struct.unpack_from("=3I2I", request), (4, 0, 0, 312, 312))
        self.assertEqual(request[32:36], bytes(4), "event_nr, the cookie")
        self.assertEqual(request[48:176].rstrip(b"\0"), b"data")

    def test_the_clones_device_events_are_told(self) -> None:
        banner = "monitor will print\n\n"
        marker = f"KERNEL[1.1] change {kexec_distro.MARKER} (mem)\nSEQNUM=1\n\n"
        event = "KERNEL[1.5] change /devices/x (block)\nSEQNUM=2\nSYNTH_UUID=0\n\n"
        for listed, told in (
            (marker + event, "['KERNEL[1.5] change /devices/x (block) SYNTH_UUID=0']"),
            (marker, "[]"),
            (event, "the list is blind"),
            ("", "the list is blind"),
        ):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                kexec_distro.Times(Commands(banner + listed)).tell_devices()
            self.assertTrue(out.getvalue().strip().endswith(told), out.getvalue())


class BtrfsTimesTest(unittest.TestCase):
    def test_a_stamp_since_counts_on_a_file_that_was_there(self) -> None:
        listing = "\0".join(
            [
                "200.5 10.1 ./root/etc/x y",
                "200.5 199.0 ./root/etc/new",
                "50.0 10.0 ./root/etc/old",
                "120.0 10.0 ./root",
                "120.0 10.0 ./home/op/.bashrc",
                "",
            ]
        )
        found = kexec_distro.stamped_since(listing, 100)
        self.assertEqual(found, {"/etc/x y", "/", "/home/op/.bashrc"})

    def test_a_time_reads_in_every_form_find_prints(self) -> None:
        for stamp, whole in (
            ("1798136415.5408904740", 1798136415),
            ("1798136415", 1798136415),
            ("0", 0),
            ("-1.-000000010", -1),
            ("-", None),
            ("", None),
        ):
            self.assertEqual(kexec_distro.seconds(stamp), whole, stamp)
        for stamp in ("x", "1.", "1.2.3", "--1.0", "nan"):
            with self.assertRaises(ValueError):
                kexec_distro.seconds(stamp)

    def test_an_unknown_making_counts_as_old(self) -> None:
        for made in ("", "-", "-1.-000000010"):
            listing = f"200.5 {made} ./root/etc/x\0" + f"50.0 {made} ./root/etc/y\0"
            found = kexec_distro.stamped_since(listing, 100)
            self.assertEqual(found, {"/etc/x"}, made)

    def test_an_access_time_before_1970_is_no_stamp(self) -> None:
        listing = "-1.-000000010 10.0 ./root/etc/x\0"
        self.assertEqual(kexec_distro.stamped_since(listing, 100), set())

    def test_an_entry_that_does_not_read_fails_with_its_path(self) -> None:
        for entry in ("- 10.0 ./root/etc/x", "1.0 x ./root/etc/x", "1.0 ./root/etc/x"):
            with self.assertRaisesRegex(kexec_distro.CellFailed, "/root/etc/x"):
                kexec_distro.stamped_since(f"{entry}\0", 100)


class AccessTimesTest(unittest.TestCase):
    def ask(self, cell: str, images: Path | None) -> tuple[bool, str]:
        """Whether ``cell`` compares access times, and what it printed."""
        out = io.StringIO()
        with (
            mock.patch.object(kexec_distro, "Times") as times,
            contextlib.redirect_stdout(out),
        ):
            vm = mock.Mock(spec=kexec_distro.VM)
            got = kexec_distro.access_times(vm, kexec_distro.DISTROS[cell], images)
        self.assertEqual(vm.mock_calls, [], "nothing runs on the decoy")
        self.assertEqual(got is not None, times.called)
        return got is not None, out.getvalue()

    def test_a_run_for_the_oracle_compares_none_and_says_so(self) -> None:
        marked = [
            name for name, spec in kexec_distro.DISTROS.items() if "atimes" in spec
        ]
        self.assertIn("kexec-clone-d13", marked)
        self.assertIn("kexec-clone-f44", marked)
        for cell in marked:
            self.assertEqual(self.ask(cell, None), (True, ""), cell)
            compared, said = self.ask(cell, Path("images"))
            self.assertFalse(compared, cell)
            self.assertIn("NOT compared", said, cell)
            self.assertIn("oracle", said, cell)

    def test_the_cell_asks_here_and_nowhere_else(self) -> None:
        source = Path(kexec_distro.__file__).read_text()
        self.assertEqual(source.count("aged = "), 1)
        self.assertIn("aged = access_times(vm, spec, images)\n", source)


class LoginLogsTest(unittest.TestCase):
    def rewrite(self, kind: str, names: tuple[str, ...]) -> tuple[str, bool]:
        """Run the cell's own line on login logs of a file system ``kind``:
        what ``chattr`` was asked, and whether every log kept its bytes and
        its inode."""
        with tempfile.TemporaryDirectory() as tmp:
            top = Path(tmp)
            for name in ("bin", "log", "run"):
                (top / name).mkdir()
            for name, body in (
                ("findmnt", f"echo {kind}"),
                ("chattr", f'echo "$@" >> {top}/asked'),
                ("sync", ":"),
            ):
                shim = top / "bin" / name
                shim.write_text(f"#!/bin/sh\n{body}\n")
                shim.chmod(0o755)
            logs = {top / "log" / name: os.urandom(9216) for name in names}
            for file, data in logs.items():
                file.write_bytes(data)
            inodes = [file.stat().st_ino for file in logs]
            line = kexec_distro.PLAIN_LOGINS
            line = line.replace("/var/log/", f"{top}/log/")
            line = line.replace("-p /run", f"-p {top}/run")
            env = {**os.environ, "PATH": f"{top}/bin:{os.environ['PATH']}"}
            subprocess.run(["sh", "-c", line], check=True, env=env)
            self.assertEqual(list((top / "run").iterdir()), [], "nothing left over")
            kept = all(file.read_bytes() == data for file, data in logs.items())
            same = inodes == [file.stat().st_ino for file in logs]
            asked = top / "asked"
            told = asked.read_text() if asked.exists() else ""
            return told.replace(f"{top}/log/", ""), kept and same

    def test_btrfs_logs_are_written_again_uncompressed(self) -> None:
        self.assertEqual(
            self.rewrite("btrfs", ("wtmp", "btmp")), ("+m wtmp\n+m btmp\n", True)
        )
        self.assertEqual(self.rewrite("btrfs", ("wtmp",)), ("+m wtmp\n", True))

    def test_other_file_systems_are_left_alone(self) -> None:
        self.assertEqual(self.rewrite("ext4", ("wtmp", "btmp")), ("", True))

    def test_they_are_rewritten_before_the_first_image(self) -> None:
        source = Path(kexec_distro.__file__).read_text()
        body = source.split("\ndef take_images(", 1)[1]
        self.assertLess(body.index("PLAIN_LOGINS"), body.index("keep_image("))

    RECORDS = b"".join(
        struct.pack("<h2xi32s4s32s256shh48x", *fields)
        for fields in (
            (8, 1111, b"tty1", b"tty1", b"", b"", 2, 15),
            (6, 9, b"ttyS0", b"tyS0", b"LOGIN", b"", 0, 0),
        )
    )

    def test_the_records_read_in_their_order(self) -> None:
        self.assertEqual(
            kexec_distro.login_records(self.RECORDS + b"torn"),
            [
                "DEAD_PROCESS tty1 - pid=1111 exit=2/15",
                "LOGIN_PROCESS ttyS0 LOGIN pid=9 exit=0/0",
                "4 bytes that are no whole record",
            ],
        )

    def show(self, out: bytes, code: int = 0) -> str:
        said = io.StringIO()
        done = subprocess.CompletedProcess([], code, out, b"no such loop")
        with (
            mock.patch.object(subprocess, "run", return_value=done),
            contextlib.redirect_stdout(said),
        ):
            kexec_distro.show_logins(Path("after.raw"))
        return said.getvalue()

    def test_a_plain_log_is_printed_and_any_other_fails(self) -> None:
        said = self.show(b"plain\n" + self.RECORDS)
        self.assertIn("after.raw, stored plain, 768 bytes", said)
        self.assertIn("DEAD_PROCESS tty1", said)
        self.assertIn("no wtmp", self.show(b""))
        with self.assertRaisesRegex(kexec_distro.CellFailed, "stored compressed"):
            self.show(b"compressed\n" + self.RECORDS)
        with self.assertRaisesRegex(kexec_distro.CellFailed, "no such loop"):
            self.show(b"", 1)


class Mirror(kexec_distro.VM):
    """A machine whose package setup fails a number of times."""

    def __init__(self, failures: int) -> None:
        self.failures = failures
        self.ran: list[str] = []

    def must(self, command: str, timeout: int = 900, stdin: str | None = None) -> str:
        self.ran.append(command)
        if self.failures:
            self.failures -= 1
            raise kexec_distro.CellFailed("`install` ended with 1")
        return ""

    def ssh(
        self, command: str, timeout: int = 900, stdin: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        self.ran.append(command)
        return subprocess.CompletedProcess([], 0, "", "")


class SetupPackagesTest(unittest.TestCase):
    def test_a_failed_try_cleans_waits_and_is_taken_again(self) -> None:
        vm = Mirror(2)
        waits: list[float] = []
        kexec_distro.setup_packages(vm, "install", "clean", waits.append)
        self.assertEqual(vm.ran, ["install", "clean", "install", "clean", "install"])
        self.assertEqual(waits, [30, 90])

    def test_a_good_first_try_runs_once(self) -> None:
        vm = Mirror(0)
        waits: list[float] = []
        kexec_distro.setup_packages(vm, "install", "clean", waits.append)
        self.assertEqual((vm.ran, waits), (["install"], []))

    def test_three_failed_tries_name_the_mirror(self) -> None:
        vm = Mirror(3)
        waits: list[float] = []
        with self.assertRaisesRegex(kexec_distro.CellFailed, "^setup failed: mirror"):
            kexec_distro.setup_packages(vm, "install", "clean", waits.append)
        self.assertEqual(vm.ran.count("install"), 3)
        self.assertEqual(waits, [30, 90])


if __name__ == "__main__":
    unittest.main()
