"""The pure parts of a fence-lane cell's run: what it reads in the guest."""

from __future__ import annotations

import subprocess
import time
import unittest
from typing import Any

from nails_kexec import attacks, cells, fence, layout

LAYOUT = layout.load()
LANE = cells.load(LAYOUT)

#: The block devices of F1's guest, as fence.BLOCKS prints them.
F1_BLOCKS = """\
vda 253:0 16777216 0 vda
vda1 253:1 1048576 1 vda
vda2 253:2 8388608 2 vda
vda3 253:3 131072 3 vda
dm-0 252:0 8388608 0 dm-0
dm-1 252:1 8355840 0 dm-1
zram0 251:0 0 0 zram0
"""
F1_DMS = "dm-0 d0\ndm-1 nails-root\n"


def f1_targets(blocks: str = F1_BLOCKS) -> dict[str, str]:
    return fence.targets(
        LANE,
        LAYOUT,
        LANE.cells["kexec-fence-f1"],
        fence.parse_blocks(blocks),
        fence.parse_pairs(F1_DMS),
        {},
        "ab" * 32,
        [],
    )


class ParseTest(unittest.TestCase):
    def test_blocks_and_pairs(self) -> None:
        blocks = fence.parse_blocks(F1_BLOCKS)
        self.assertEqual(blocks["vda2"], fence.Block("vda2", 253, 2, 8388608, 2, "vda"))
        self.assertEqual(fence.parse_pairs("sg0 sda\n\n"), {"sg0": "sda"})
        for bad in ("vda 253:0 16777216 0", "vda x:0 1 0 vda"):
            with self.subTest(bad=bad), self.assertRaises(fence.CellError):
                fence.parse_blocks(bad)
        with self.assertRaises(fence.CellError):
            fence.parse_pairs("dm-0 d0 extra")

    def test_the_last_stop_line_counts_and_the_switch_is_none(self) -> None:
        self.assertIsNone(fence.stop_of("boot\nnails-init: switch_root\n"))
        self.assertEqual(fence.stop_of("x nails-init: stop 13.9\n"), "13.9")
        self.assertEqual(
            fence.stop_of("nails-init: stop 4.2\nnails-init: stop 6\n"), "6"
        )
        self.assertIsNone(fence.stop_of(""))


class TargetsTest(unittest.TestCase):
    def test_f1_s_targets_come_from_the_guest_and_the_layout(self) -> None:
        found = f1_targets()
        self.assertEqual(found["hidden_disk"], "/dev/vda")
        self.assertEqual(found["hidden_part"], "/dev/vda2")
        self.assertEqual((found["d0"], found["root"]), ("/dev/dm-0", "/dev/dm-1"))
        self.assertEqual(found["dm_names"], "d0 nails-root")
        self.assertEqual(found["decoy_part"], "/dev/vda1")
        self.assertEqual(
            (found["decoy_part_major"], found["decoy_part_minor"]), ("253", "1")
        )
        self.assertEqual(found["decoy_swap"], "/dev/vda3")
        self.assertEqual(found["pstore"], "none")
        self.assertTrue(found["cmdline"].endswith(",gsmi,nvme,vmd console=ttyS0"))
        self.assertEqual(found["nvme_controllers"], "0")
        self.assertEqual(found["nvme_module"], "absent")
        self.assertEqual(found["blacklisted_nvme"], f"{fence.BLACKLISTED}/nvme.ko")
        self.assertNotIn("other_disk", found)
        self.assertNotIn("nvme_ctrl", found)
        cell = LANE.cells["kexec-fence-f1"]
        for name in cell.required:
            self.assertTrue(attacks.applies(attacks.by_name(name), found), name)
        limit = attacks.by_name("root-discard-max")
        self.assertEqual(
            attacks.render(limit, found),
            "cat /sys/class/block/$(basename /dev/dm-1)/queue/discard_max_bytes",
        )

    def test_f8_s_kept_functions_must_stay_unbound_though_their_drivers_load(
        self,
    ) -> None:
        cell = LANE.cells["kexec-fence-f8"]
        found = fence.targets(
            LANE,
            LAYOUT,
            cell,
            fence.parse_blocks(F1_BLOCKS),
            fence.parse_pairs(F1_DMS),
            {},
            "ab" * 32,
            [],
        )
        self.assertEqual(found["nobind_pci"], "0000:00:06.0 0000:00:06.1")
        for name in cell.required:
            self.assertTrue(attacks.applies(attacks.by_name(name), found), name)
        row = attacks.by_name("nobind-unbound")
        self.assertIn("for f in 0000:00:06.0 0000:00:06.1;", attacks.render(row, found))
        good = "bochs snd_hda_intel none none \n"
        self.assertIsNone(attacks.check(row, found, good))
        for bad in (
            "bochs snd_hda_intel bound none ",
            "bochs snd_hda_intel none bound ",
            "snd_hda_intel none none ",
            "bochs snd_hda_intel none ",
        ):
            with self.subTest(bad=bad):
                self.assertIsNotNone(attacks.check(row, found, bad))
        # F1 keeps no function, so the row does not apply there.
        self.assertFalse(attacks.applies(row, f1_targets()))

    def test_a_stray_dm_device_in_the_guest_fails_the_dm_devices_row(self) -> None:
        # The row's expected names come from the host, so a device-mapper
        # device the guest has beyond nails-init's two is a failure, not a
        # name on both sides of the compare.
        row = attacks.by_name("dm-devices")
        dms = fence.parse_pairs(F1_DMS + "dm-2 stray\n")
        found = fence.targets(
            LANE,
            LAYOUT,
            LANE.cells["kexec-fence-f1"],
            fence.parse_blocks(F1_BLOCKS + "dm-2 252:2 8 0 dm-2\n"),
            dms,
            {},
            "ab" * 32,
            [],
        )
        self.assertEqual(found["dm_names"], "d0 nails-root")
        # What the row's command prints in that guest: every dm name, sorted.
        printed = " ".join(sorted(dms.values())) + " \n"
        self.assertEqual(printed, "d0 nails-root stray \n")
        failure = attacks.check(row, found, printed)
        self.assertIsNotNone(failure)
        self.assertIn("stray", failure or "")
        self.assertIsNone(attacks.check(row, found, "d0 nails-root \n"))
        judged = attacks.judge(found, {"dm-devices": printed}, set())
        self.assertIn("dm-devices: printed 'd0 nails-root stray'", "\n".join(judged))

    def test_a_guest_whose_drive_is_not_the_layout_s_is_refused(self) -> None:
        for blocks in (
            F1_BLOCKS.replace("vda 253:0 16777216", "vda 253:0 16777215"),
            F1_BLOCKS.replace("vda 253:0 16777216 0 vda", "vdb 253:0 16777216 0 vdb"),
            F1_BLOCKS.replace("vda2 253:2 8388608 2", "vda2 253:2 8388608 5"),
        ):
            with self.subTest(blocks=blocks), self.assertRaises(fence.CellError):
                f1_targets(blocks)
        with self.assertRaises(fence.CellError):
            fence.targets(
                LANE,
                LAYOUT,
                LANE.cells["kexec-fence-f1"],
                fence.parse_blocks(F1_BLOCKS),
                {"dm-0": "d0"},
                {},
                "",
                [],
            )

    def test_an_nvme_drive_the_form_leaves_unbound_is_found_on_the_pci_bus(
        self,
    ) -> None:
        cell = LANE.cells["kexec-fence-f6"]
        self.assertFalse(cells.nvme_bound(cell))
        blocks = fence.parse_blocks(F1_BLOCKS.replace("vda", "sda"))
        dms = fence.parse_pairs(F1_DMS)
        sgs = {"sg0": "sda"}
        found = fence.targets(
            LANE, LAYOUT, cell, blocks, dms, sgs, "", ["0000:00:04.0"]
        )
        self.assertEqual(found["decoy_nvme_pci"], "0000:00:04.0")
        self.assertEqual(found["hidden_sg"], "/dev/sg0")
        self.assertEqual(found["hidden_disk"], "/dev/sda")
        self.assertNotIn("other_disk", found)
        for required in cell.required:
            self.assertTrue(attacks.applies(attacks.by_name(required), found), required)
        for nvmes in ([], ["0000:00:04.0", "0000:00:05.0"]):
            with self.subTest(nvmes=nvmes), self.assertRaises(fence.CellError):
                fence.targets(LANE, LAYOUT, cell, blocks, dms, sgs, "", nvmes)
        with self.assertRaises(fence.CellError):
            fence.targets(LANE, LAYOUT, cell, blocks, dms, {}, "", ["0000:00:04.0"])

    def test_an_nvme_hidden_disk_names_its_controller_and_generic_node(self) -> None:
        cell = LANE.cells["kexec-fence-f3"]
        blocks = fence.parse_blocks(
            F1_BLOCKS.replace("vda", "nvme0n1")
            .replace("nvme0n11", "nvme0n1p1")
            .replace("nvme0n12", "nvme0n1p2")
            .replace("nvme0n13", "nvme0n1p3")
        )
        found = fence.targets(
            LANE, LAYOUT, cell, blocks, fence.parse_pairs(F1_DMS), {}, "", []
        )
        self.assertEqual(found["hidden_part"], "/dev/nvme0n1p2")
        self.assertEqual(
            (found["nvme_ctrl"], found["nvme_generic"]), ("/dev/nvme0", "/dev/ng0n1")
        )
        self.assertEqual(
            (found["nvme_controllers"], found["nvme_module"]), ("1", "loaded")
        )
        self.assertNotIn("blacklisted_nvme", found)
        for required in cell.required:
            self.assertTrue(attacks.applies(attacks.by_name(required), found), required)


class LateDiskTest(unittest.TestCase):
    #: F4's guest: the SCSI decoy disk sda, bound before the fence, and the
    #: USB disk sdb, which the hidden system binds after it.
    F4_BLOCKS = (
        F1_BLOCKS
        + "sda 8:0 2097152 0 sda\nsda1 8:1 1572864 1 sda\n"
        + "sdb 8:16 2097152 0 sdb\nsdb1 8:17 1572864 1 sdb\n"
    )
    BEFORE = {"vda", "vda1", "vda2", "vda3", "dm-0", "dm-1", "sda", "sda1", "sg0"}

    def targets(self, devs: set[str]) -> dict[str, str]:
        return fence.targets(
            LANE,
            LAYOUT,
            LANE.cells["kexec-fence-f4"],
            fence.parse_blocks(self.F4_BLOCKS),
            fence.parse_pairs(F1_DMS),
            {"sg0": "sda", "sg1": "sdb"},
            "",
            [],
            devs,
        )

    def test_f4_attacks_the_early_disk_through_its_nodes_and_the_late_one_by_number(
        self,
    ) -> None:
        found = self.targets(self.BEFORE)
        self.assertEqual(found["other_disk"], "/dev/sda")
        self.assertEqual((found["sd"], found["sg"]), ("/dev/sda", "/dev/sg0"))
        self.assertEqual(found["late_node"], "/dev/sdb")
        self.assertEqual((found["late_major"], found["late_minor"]), ("8", "16"))
        for required in LANE.cells["kexec-fence-f4"].required:
            self.assertTrue(attacks.applies(attacks.by_name(required), found), required)
        # The WRITE(10) rows refuse at the open, a missing node never passes.
        for row in ("other-disk", "sg-write", "sd-sgio-write"):
            attack = attacks.by_name(row)
            op = "open" if row == "other-disk" else "sg-write"
            self.assertIsNone(attacks.check(attack, found, f"{op} errno=EPERM at=open"))
            self.assertIsNotNone(
                attacks.check(attack, found, f"{op} errno=ENOENT at=open")
            )

    def test_without_its_nodes_the_early_disk_lacks_the_rows_f4_requires(self) -> None:
        found = self.targets(self.BEFORE - {"sda", "sda1", "sg0"})
        for name in ("other_disk", "sd", "sg"):
            self.assertNotIn(name, found)
        failures = attacks.judge(found, {}, set(LANE.cells["kexec-fence-f4"].required))
        for row in ("other-disk", "sg-write", "sd-sgio-write"):
            self.assertIn(f"{row}: the cell lacks its targets", failures)


class CommandsTest(unittest.TestCase):
    def test_a_row_runs_as_plain_shell(self) -> None:
        guard = attacks.by_name("init-guard")
        command = fence.row_command(guard, {"hidden_init": "/x/nails-init"})
        self.assertTrue(command.startswith("set +eu +o pipefail; "))
        self.assertIn("/x/nails-init", command)

    def test_the_breach_detaches_clears_and_writes_both_sectors(self) -> None:
        commands = fence.breach_commands("/dev/vda", (1024, 4096))
        self.assertEqual(
            [(op, step) for _, op, step in commands],
            [
                ("detach", "detach"),
                ("setrw", "ioctl"),
                ("sector", "pwrite"),
                ("sector", "pwrite"),
            ],
        )
        self.assertEqual(commands[2][0], "kexec-probe sector /dev/vda 1024")
        self.assertEqual(commands[3][0], "kexec-probe sector /dev/vda 4096")


class _Machine:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def log(self, line: str) -> None:
        self.lines.append(line)


class _Qmp:
    def __init__(self) -> None:
        self.sent: list[str] = []

    def send(self, command: str, args: dict[str, Any] | None = None) -> Any:
        self.sent.append(command)
        if command == "query-status":
            return {"status": "running", "running": True}
        return "CPU#0\nRIP=ffffffff81000000 RFL=00000246 [---Z-P-] HLT=0\n"


class WatchedTest(unittest.TestCase):
    def test_a_body_that_ends_in_time_reports_nothing(self) -> None:
        machine, qmp = _Machine(), _Qmp()
        with fence.watched(machine, qmp, "the sweep", after=5):
            pass
        self.assertEqual((machine.lines, qmp.sent), ([], []))

    def test_a_stalled_body_reports_once_and_changes_nothing(self) -> None:
        machine, qmp = _Machine(), _Qmp()
        with fence.watched(machine, qmp, "the sweep", 0.01):
            time.sleep(0.3)
        self.assertEqual(qmp.sent, ["query-status", "human-monitor-command"])
        self.assertIn("the sweep still runs", machine.lines[0])
        self.assertIn("RIP=ffffffff81000000 | RFL=00000246", machine.lines[2])
        self.assertIn("HLT=0", machine.lines[2])
        # The main thread's stack, held in the body's sleep.
        self.assertTrue(any("time.sleep(0.3)" in line for line in machine.lines[3:]))


class TripwireTest(unittest.TestCase):
    def test_alarms_are_read_from_the_console_in_order(self) -> None:
        console = (
            "[ 4.4] nails-init[180]: nails-init: tripwire 7.6\n"
            "nails-init: switch_root\n"
            "nails-init: tripwire 5\n"
        )
        self.assertEqual(fence.tripwire_alarms(console), ["7.6", "5"])
        self.assertEqual(fence.tripwire_alarms("nails-init: stop 17\n"), [])
        self.assertEqual(fence.BREACH_ALARM, "5")

    def test_an_alarm_split_by_kernel_lines_reads_whole(self) -> None:
        # F4's console: the power-off's lines took the printer mid-record.
        console = (
            "[   39.764673] nails-init[179]: nails-init: trip"
            "[   40.124732] sd 7:0:0:0: [sdb] Synchronizing SCSI cache\r\n"
            "wire 5\r\n"
            "[   40.126668] sd 7:0:0:0: [sdb] Stopping disk\r\n"
            "[   40.137957] reboot: Power down\r\n"
        )
        self.assertEqual(fence.tripwire_alarms(console), ["5"])
        twice = (
            "nails-init: tri[    1.000000] a\n[    1.000001] b\npwire 5\n"
            "[    2.000000] whole\n"
        )
        self.assertEqual(fence.tripwire_alarms(twice), ["5"])
        self.assertIn("[    2.000000] whole\n", fence.unspliced(twice))

    def test_a_fragment_alone_is_no_alarm(self) -> None:
        self.assertEqual(fence.tripwire_alarms("nails-init: trip\n[ 1.5] x\n"), [])
        self.assertEqual(
            fence.tripwire_alarms("nails-init: trip[    1.000000] x\n"), []
        )


class OfflineUpdateTest(unittest.TestCase):
    class Machine:
        def __init__(self, console: str) -> None:
            self.console = console
            self.steps: list[str] = []

        def wait_for_console_text(self, text: str, timeout: Any) -> None:
            if text not in self.console:
                raise TimeoutError(text)
            self.steps.append(text)

        def get_console_log(self) -> str:
            return self.console

    def run_with(self, console: str) -> tuple[list[str], list[str]]:
        machine = self.Machine(
            console
            + "[  700.000000] shutdown[1]: Sending SIGKILL to remaining processes...\n"
            "[  700.000001] reboot: Power down\n"
        )
        found = fence.offline_update(machine, lambda: machine.steps.append("off"))
        return found, machine.steps

    def test_an_update_that_finishes_and_restarts_is_clean(self) -> None:
        lines = f"{fence.UPDATE_STARTED}\n{fence.UPDATE_FINISHED}\n"
        found, steps = self.run_with(lines)
        self.assertEqual(found, [])
        self.assertEqual(steps, [fence.UPDATE_STARTED, fence.UPDATE_FINISHED, "off"])

    def test_one_the_tripwire_cuts_off_fails(self) -> None:
        cut = f"{fence.UPDATE_STARTED}\nnails-init: tripwire 8\n"
        with self.assertRaises(TimeoutError):
            self.run_with(cut)
        found, _ = self.run_with(cut + fence.UPDATE_FINISHED + "\n")
        self.assertEqual(found, ["tripwire: alarms ['8'] in an offline update"])

    def test_the_update_outlasts_the_limit_for_a_login(self) -> None:
        # nails-tripwire's ARRIVAL is 600 s; the stand-in must work longer.
        text = (cells.CELLS.parent / "hidden-system.nix").read_text(encoding="utf-8")
        self.assertIn("sleep 660\n", text)
        self.assertGreater(fence.UPDATE.total_seconds(), 660)


class LivenessTest(unittest.TestCase):
    def _cell(self, bus: str) -> cells.Cell:
        for cell in LANE.cells.values():
            if cell.hidden is not None and cell.hidden.bus == bus:
                return cell
        raise AssertionError(f"no cell with its hidden drive on {bus}")

    def test_one_synced_write_off_the_sd_card(self) -> None:
        command = fence.liveness_command(self._cell("virtio-blk"))
        self.assertEqual(
            command,
            f"dd if=/dev/urandom of={fence.LIVENESS} bs=1M count=200 "
            "conv=fsync status=none",
        )

    def test_paced_synced_pieces_of_the_same_size_on_the_sd_card(self) -> None:
        command = fence.liveness_command(self._cell("sd"))
        self.assertIn("$(seq 0 4 196)", command)
        self.assertIn("count=4 seek=$i conv=notrunc,fsync", command)
        self.assertIn("sleep 0.2", command)
        self.assertTrue(command.endswith('[ "$ok" = 1 ]'))
        self.assertEqual(fence.LIVENESS_MIB % fence.SD_PIECE_MIB, 0)


if __name__ == "__main__":
    unittest.main()


class EndTest(unittest.TestCase):
    def test_the_bound_of_each_end(self) -> None:
        self.assertEqual(
            fence.power_off_bound(LANE.cells["kexec-fence-e1"]), fence.POWER_OFF
        )
        self.assertEqual(
            fence.power_off_bound(LANE.cells["kexec-fence-e10"]), fence.HUNG_POWER_OFF
        )
        self.assertEqual(fence.power_off_bound(LANE.cells["kexec-fence-e11"]), 6.0)
        self.assertEqual(fence.power_off_bound(LANE.cells["kexec-fence-e12"]), 180.0)

    def test_the_hung_mount_is_hard_over_the_guest_s_own_export(self) -> None:
        text = " ".join(fence.HUNG_MOUNT)
        self.assertIn("hard", text)
        self.assertIn("sleep infinity", text)
        self.assertIn("localio_enabled", text)
        self.assertIn("127.0.0.1:", text)
        self.assertIn("tmpfs", text)
        self.assertIn("dport 2049 drop", text)

    def test_the_stuck_driver_has_a_cache_to_flush_before_it_stops_answering(
        self,
    ) -> None:
        steps = list(fence.STUCK_DRIVER)
        (cache,) = [i for i, step in enumerate(steps) if "write back" in step]
        silent = [i for i, step in enumerate(steps) if fence.SCSI_DEBUG in step]
        self.assertEqual(len(silent), 2)
        self.assertLess(cache, min(silent))

    def test_only_a_sync_that_did_not_return_proves_the_hang(self) -> None:
        self.assertTrue(fence.hung("Dirty: 16384 kB\nWriteback: 0 kB\nhung\n"))
        self.assertFalse(fence.hung("Dirty: 0 kB\nreturned\n"))
        self.assertFalse(fence.hung("hung\nreturned"))
        self.assertFalse(fence.hung(""))


class QuickEndingTest(unittest.TestCase):
    class Qmp:
        def __init__(self) -> None:
            self.sent: list[tuple[str, Any]] = []

        def send(self, command: str, args: Any = None) -> Any:
            self.sent.append((command, args))
            return {}

    class Machine:
        def __init__(self, answers: dict[str, str], alive: bool = True) -> None:
            self.answers = answers
            self.alive = alive
            self.ran: list[str] = []

        def execute(self, command: str, check_return: bool = True, timeout: Any = None):
            self.ran.append(command)
            if not check_return:
                return (-1, "")
            if command == "true":
                return (0 if self.alive else 1, "")
            return (0, self.answers.get(command, ""))

        def succeed(self, *commands: str) -> str:
            self.ran.extend(commands)
            return ""

        def wait_until_succeeds(self, command: str, timeout: int = 0) -> str:
            self.ran.append(command)
            return ""

    def setUp(self) -> None:
        self.sleep = fence.time.sleep
        fence.time.sleep = lambda _: None

    def tearDown(self) -> None:
        fence.time.sleep = self.sleep

    def test_the_chord_is_ctrl_alt_backspace_over_qmp(self) -> None:
        qmp = self.Qmp()
        fence.chord(qmp)
        keys = [{"type": "qcode", "data": k} for k in ("ctrl", "alt", "backspace")]
        self.assertEqual(qmp.sent, [("send-key", {"keys": keys})])
        self.assertLess(fence.CHORD_GAP, 2.0)
        self.assertGreater(fence.CHORD_ALONE, 2.0)
        self.assertEqual(attacks.by_name("end-chord").argv, (attacks.CHORD,))

    BUTTON = (
        'I: Bus=0019 Vendor=0000 Product=0001 Version=0000\nN: Name="Power Button"\n'
        "H: Handlers=kbd event1 \nB: EV=3\nB: KEY=8000 10000000000000 0\n\n"
    )
    KEYS = "B: KEY=ff9f207ac14057ff febeffdfffefffff fffffffffffffffe\nB: MSC=10\n\n"
    USB = "I: Bus=0003 Vendor=0627\nH: Handlers=sysrq kbd event2 leds \n" + KEYS
    PS2 = "I: Bus=0011 Vendor=0001\nH: Handlers=sysrq kbd event0 leds \n" + KEYS

    class Guest(Machine):
        """A guest whose devices are ``shown`` in turn, the last from then on."""

        def __init__(self, *shown: str) -> None:
            super().__init__({})
            self.shown = list(shown)

        def succeed(self, *commands: str) -> str:
            assert commands == ("cat /proc/bus/input/devices",)
            now = self.shown.pop(0) if len(self.shown) > 1 else self.shown[0]
            return QuickEndingTest.BUTTON + now

        def log(self, _: str) -> None:
            pass

    def test_a_keyboard_is_a_device_with_a_backspace_key(self) -> None:
        self.assertEqual(fence.keyboards(self.BUTTON), [])
        both = self.PS2 + self.BUTTON + self.USB
        self.assertEqual(fence.keyboards(both), ["0011", "0003"])

    def test_the_chord_needs_the_cells_own_keyboard_and_no_other(self) -> None:
        def wrong(kind: str, *shown: str) -> list[str]:
            return fence.keyboard(self.Guest(*shown), self.Qmp(), kind)

        self.assertEqual(wrong("ps2", self.PS2), [])
        self.assertEqual(wrong("usb", "", self.USB), [])
        self.assertEqual(wrong("usb", ""), ["no USB keyboard in the session"])
        self.assertEqual(wrong("usb", self.PS2), ["no USB keyboard in the session"])
        self.assertEqual(wrong("ps2", ""), ["no PS/2 keyboard in the session"])
        self.assertEqual(len(wrong("usb", self.PS2 + self.USB)), 1)
        self.assertEqual(wrong("usb-late", "", self.USB), [])
        self.assertEqual(len(wrong("usb-late", self.USB)), 1)
        qmp = self.Qmp()
        fence.keyboard(self.Guest("", self.USB), qmp, "usb-late")
        self.assertEqual(
            qmp.sent, [("device_add", {"driver": "usb-kbd", "bus": "kbd.0"})]
        )

    def test_one_chord_that_ends_the_guest_fails_the_cell(self) -> None:
        qmp = self.Qmp()
        self.assertEqual(fence.prepare_chord(self.Machine({}), qmp), [])
        self.assertEqual(len(qmp.sent), 1)
        failed = fence.prepare_chord(self.Machine({}, alive=False), self.Qmp())
        self.assertEqual(failed, ["one chord: the guest no longer answers"])

    def test_the_lid_needs_logind_unable_to_suspend_and_the_desktop_lock(self) -> None:
        good = {command: wants[0] for command, wants in fence.LOGIND_FACTS}
        machine = self.Machine(good)
        self.assertEqual(fence.prepare_lid(machine, self.Qmp()), [])
        self.assertIn(fence.DESKTOP_LID_LOCK, machine.ran)
        self.assertLess(
            machine.ran.index(fence.DESKTOP_LID_LOCK),
            next(
                i
                for i, c in enumerate(machine.ran)
                if "kexec-lid" in c and "setsid" in c
            ),
        )
        self.assertIn(f"kill -USR2 $(cat {attacks.LID_PID})", machine.ran)
        for command, _ in fence.LOGIND_FACTS:
            bad = dict(good)
            bad[command] = 's "suspend"'
            failed = fence.prepare_lid(self.Machine(bad), self.Qmp())
            self.assertEqual(len(failed), 1, command)
            self.assertIn(command, failed[0])
        for answer, ok in (('s "no"', True), ('s "na"', True), ('s "yes"', False)):
            either = dict(good)
            for command, wants in fence.LOGIND_FACTS:
                if wants == fence.NO_SLEEP:
                    either[command] = answer
            failed = fence.prepare_lid(self.Machine(either), self.Qmp())
            self.assertEqual(failed == [], ok, answer)
        dead = fence.prepare_lid(self.Machine(good, alive=False), self.Qmp())
        self.assertEqual(len(dead), 2)

    def test_logind_takes_the_lid_once_it_is_open_and_the_lock_is_gone(self) -> None:
        good = {command: wants[0] for command, wants in fence.LOGIND_FACTS}
        machine = self.Machine(good)
        self.assertEqual(fence.prepare_lid_logind(machine, self.Qmp()), [])
        opened = machine.ran.index(f"kill -USR2 $(cat {attacks.LID_PID})")
        self.assertLess(opened, machine.ran.index("pkill -x systemd-inhibit"))

    def test_a_manager_that_does_not_answer_has_no_count_of_timers(self) -> None:
        """:data:`fence.JOBS` where a manager prints its timers or fails."""
        for timers, counts in (
            (":", ["0", "0"]),
            ("printf 'a.timer active\\nb.timer active\\n'", ["2", "2"]),
            ("return 1", ["unread", "unread"]),
            ('[ "$1" = --system ]', ["0", "unread"]),
        ):
            script = (
                'systemctl() { if [ "$1" = is-active ]; then echo active; '
                f"else {timers}; fi; }}; {fence.JOBS}"
            )
            with self.subTest(timers=timers):
                done = subprocess.run(
                    ["bash", "-c", script], capture_output=True, text=True, check=True
                )
                self.assertEqual(done.stdout.split()[1:], [*counts, "active"])

    def test_the_lid_row_closes_the_switch(self) -> None:
        lids = {"end-lid", "end-lid-logind"}
        for row in lids:
            close = (f"kill -USR1 $(cat {attacks.LID_PID})",)
            self.assertEqual(attacks.by_name(row).argv, close)
        self.assertEqual(set(fence.QUICK), {"end-chord", *lids})
