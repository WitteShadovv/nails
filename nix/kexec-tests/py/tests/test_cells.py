"""The fence lane's cells: the table, the start command and the expectations."""

from __future__ import annotations

import copy
import json
import shlex
import unittest
from typing import Any

from nails_kexec import attacks, cells, layout

LAYOUT = layout.load()
RAW: dict[str, Any] = json.loads(cells.CELLS.read_text(encoding="utf-8"))


class TableTest(unittest.TestCase):
    def test_the_checked_in_cells_hold(self) -> None:
        lane = cells.load(LAYOUT)
        kinds = sorted(c.kind for c in lane.cells.values())
        self.assertEqual(kinds.count("cell"), 5)
        self.assertEqual(kinds.count("stop"), 8)
        self.assertEqual(kinds.count("end"), 9)

    def test_every_end_row_has_its_cell(self) -> None:
        lane = cells.load(LAYOUT)
        ends = {a.name for a in attacks.ATTACKS if a.kind == "end"}
        used = [c.end_row for c in lane.cells.values() if c.kind == "end"]
        self.assertEqual(sorted(used), sorted(ends))

    def test_names_start_with_the_strict_prefix_of_the_runner(self) -> None:
        # ci/e2e/run.py keeps every test named kexec-* under the strict rule.
        for name in cells.load(LAYOUT).cells:
            self.assertTrue(name.startswith("kexec-"), name)

    def test_the_command_line_constant_and_the_output_word(self) -> None:
        lane = cells.load(LAYOUT)
        f1 = lane.cells["kexec-fence-f1"]
        line = cells.cmdline(lane, f1)
        self.assertTrue(line.startswith("efi=noruntime erst_disable init_on_free=1 "))
        self.assertIn(" raid=noautodetect ", line)
        self.assertIn(" systemd.restore_state=0 pstore.backend=none ", line)
        self.assertTrue(
            line.endswith(
                " panic=0 module_blacklist=nvidia,nvidia_drm,"
                "nvidia_modeset,nvidia_uvm,nouveau,firmware_attributes_class,"
                "gsmi,nvme,vmd console=ttyS0"
            )
        )
        # An NVMe hidden drive keeps only the VMD driver from loading.
        f2 = lane.cells["kexec-fence-f2"]
        self.assertEqual(cells.storage(f2), ",vmd")
        self.assertIn(",gsmi,vmd console=ttyS0", cells.cmdline(lane, f2))
        # A stop with no hidden drive takes the form of the drive it boots.
        self.assertEqual(cells.storage(lane.cells["kexec-fence-w1"]), ",nvme,vmd")
        self.assertEqual(cells.pstore(lane), "none")
        w5 = lane.cells["kexec-fence-w5"]
        self.assertTrue(
            cells.cmdline(lane, w5).endswith(",nvme,vmd nails.extra=1 console=ttyS0")
        )

    def test_bad_cells_are_refused(self) -> None:
        def bad(change: Any) -> None:
            raw = copy.deepcopy(RAW)
            change(raw)
            with self.assertRaises((ValueError, KeyError)):
                cells.parse(raw, LAYOUT)

        f1 = lambda raw: raw["cells"]["kexec-fence-f1"]  # noqa: E731
        bad(lambda raw: f1(raw).update(kernel="lts-old"))
        bad(lambda raw: f1(raw).update(stack="luks3"))
        bad(lambda raw: f1(raw)["drives"][0].update(bus="ide"))
        bad(lambda raw: f1(raw)["drives"][0].update(hidden=False))
        bad(lambda raw: f1(raw)["drives"].append(dict(f1(raw)["drives"][0])))
        bad(lambda raw: f1(raw).update(required=["made-up"]))
        bad(lambda raw: f1(raw).update(required=["end-reboot"]))
        bad(lambda raw: raw["cells"].update({"fence-f9": f1(raw)}))
        bad(lambda raw: raw["stops"]["kexec-fence-w2"].update(stop="other"))
        bad(
            lambda raw: raw["stops"]["kexec-fence-w2"].update(
                drives=raw["stops"]["kexec-fence-w1"]["drives"]
            )
        )
        bad(lambda raw: raw["ends"]["kexec-fence-e1"].update(end="hidden-disk-read"))


class ExpectTest(unittest.TestCase):
    def test_a_cell_is_judged_by_its_hidden_drive_s_data_area_and_breach(self) -> None:
        lane = cells.load(LAYOUT)
        expect = cells.expect(lane.cells["kexec-fence-f1"], LAYOUT)
        self.assertEqual(expect.hidden_drive, "hidden")
        self.assertEqual(expect.extent, LAYOUT.data_area("shared", "luks2"))
        self.assertEqual(expect.breach, LAYOUT.breach_sectors("shared", "luks2"))
        self.assertTrue(expect.reaches_hidden)
        f2 = cells.expect(lane.cells["kexec-fence-f2"], LAYOUT)
        self.assertEqual(f2.extent, LAYOUT.data_area("whole", "plain"))

    def test_a_stop_writes_nothing_and_w7_halts_in_the_panic(self) -> None:
        lane = cells.load(LAYOUT)
        w2 = cells.expect(lane.cells["kexec-fence-w2"], LAYOUT)
        self.assertFalse(w2.reaches_hidden)
        self.assertIsNone(w2.breach)
        self.assertEqual(w2.end, "guest-shutdown")
        self.assertEqual(
            cells.expect(lane.cells["kexec-fence-w7"], LAYOUT).end, "panic"
        )
        w1 = cells.expect(lane.cells["kexec-fence-w1"], LAYOUT)
        self.assertEqual(w1.hidden_drive, "")


class StartTest(unittest.TestCase):
    def test_the_start_command_names_every_drive_with_unmap_and_pauses(self) -> None:
        lane = cells.load(LAYOUT)
        f4 = lane.cells["kexec-fence-f4"]
        command = cells.start_command(
            lane,
            f4,
            "qemu-system-x86_64",
            "/k/bzImage",
            "/i/initrd",
            {"hidden": "/s/hidden.qcow2", "decoy": "/s/decoy.qcow2"},
        )
        argv = shlex.split(command)
        self.assertEqual(argv[argv.index("-action") + 1], "shutdown=pause")
        self.assertIn("-nodefaults", argv)
        self.assertEqual(argv[argv.index("-append") + 1], cells.cmdline(lane, f4))
        drives = [argv[i + 1] for i, a in enumerate(argv) if a == "-drive"]
        self.assertEqual(
            drives,
            [
                "file=/s/hidden.qcow2,if=none,id=hidden,format=qcow2,discard=unmap",
                "file=/s/decoy.qcow2,if=none,id=decoy,format=qcow2,discard=unmap",
            ],
        )
        self.assertIn("scsi-hd,drive=decoy,bus=scsi1.0,serial=decoy", argv)
        self.assertNotIn("snapshot", command)
        self.assertNotIn("-S", argv)
        held = cells.start_command(
            lane, f4, "q", "k", "i", {"hidden": "h", "decoy": "d"}, paused=True
        )
        self.assertIn("-S", shlex.split(held))

    def test_guest_nodes(self) -> None:
        lane = cells.load(LAYOUT)
        # A decoy NVMe drive under a form that keeps the NVMe driver from
        # loading has no node at all.
        self.assertEqual(
            cells.guest_nodes(lane.cells["kexec-fence-f3"]), {"hidden": "/dev/vda"}
        )
        self.assertEqual(
            cells.guest_nodes(lane.cells["kexec-fence-f2"]), {"hidden": "/dev/nvme0n1"}
        )
        self.assertEqual(
            cells.guest_nodes(lane.cells["kexec-fence-f5"]), {"hidden": "/dev/mmcblk0"}
        )
        self.assertEqual(cells.partition_node("/dev/vda", 2), "/dev/vda2")
        self.assertEqual(cells.partition_node("/dev/nvme0n1", 1), "/dev/nvme0n1p1")

    def test_the_initrd_loads_zram_first_then_the_hidden_drive_s_chain(self) -> None:
        lane = cells.load(LAYOUT)
        self.assertEqual(
            cells.modules(lane, lane.cells["kexec-fence-f2"]),
            (
                "zram",
                "nvme",
                "cbc",
                "aes_generic|aes",
                "dm_mod",
                "dm_crypt",
                "xts",
                "crc32c_generic|crc32c_cryptoapi",
                "ext4",
            ),
        )


if __name__ == "__main__":
    unittest.main()
