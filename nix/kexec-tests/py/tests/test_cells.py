"""The fence lane's cells: the table, the start command and the expectations."""

from __future__ import annotations

import copy
import json
import shlex
import unittest
from typing import Any

from nails_kexec import attacks, cells, layout, unplug

LAYOUT = layout.load()
RAW: dict[str, Any] = json.loads(cells.CELLS.read_text(encoding="utf-8"))


class TableTest(unittest.TestCase):
    def test_the_checked_in_cells_hold(self) -> None:
        lane = cells.load(LAYOUT)
        kinds = sorted(c.kind for c in lane.cells.values())
        self.assertEqual(kinds.count("cell"), 10)
        self.assertEqual(kinds.count("stop"), 13)
        self.assertEqual(kinds.count("end"), 29)

    def test_every_end_row_has_its_cell(self) -> None:
        lane = cells.load(LAYOUT)
        ends = {a.name for a in attacks.ATTACKS if a.kind == "end"}
        used = [c.end_row for c in lane.cells.values() if c.kind == "end"]
        self.assertEqual(sorted(set(used)), sorted(ends))
        # E14 ends as E1 does, with dirty data left for the end's sync.
        # E19 to E22 end so too, after their unplug steps.
        self.assertEqual(used.count("end-poweroff"), 6)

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
                " panic=0 oops=panic intel_iommu=on"
                " amd_iommu=force_isolation iommu.passthrough=0"
                " iommu.strict=1 pci_stub.ids=10de:ffffffff"
                " module_blacklist=nvidia,nvidia_drm,"
                "nvidia_modeset,nvidia_uvm,nouveau,nova_core,nova_drm,"
                "pvpanic_mmio,pvpanic_pci,firmware_attributes_class,"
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
        # Only a decoy drive whose chain the lane names may be early, and an
        # NVMe one never: its driver is the one the storage form keeps out.
        f4 = lambda raw: raw["cells"]["kexec-fence-f4"]  # noqa: E731
        bad(lambda raw: f4(raw)["drives"][0].update(early=True))
        bad(lambda raw: f4(raw)["drives"][1].update(bus="nvme"))
        bad(lambda raw: raw["modules"].pop("virtio-scsi"))


class NewCellsTest(unittest.TestCase):
    def test_the_second_disk_layout_a_usb_hidden_disk_beside_an_unbound_nvme_decoy(
        self,
    ) -> None:
        lane = cells.load(LAYOUT)
        f6 = lane.cells["kexec-fence-f6"]
        self.assertEqual([d.bus for d in f6.drives], ["usb", "nvme"])
        self.assertFalse(cells.nvme_bound(f6))
        self.assertIn(",gsmi,nvme,vmd ", cells.cmdline(lane, f6))
        argv = shlex.split(
            cells.start_command(lane, f6, "q", "k", "i", {"hidden": "h", "decoy": "d"})
        )
        self.assertIn("qemu-xhci,id=xhci0", argv)
        self.assertIn("usb-storage,drive=hidden,bus=xhci0.0,serial=hidden", argv)
        self.assertEqual(
            cells.modules(lane, f6)[1:4], ("xhci_pci", "usb_storage", "sd_mod")
        )

    def test_the_dgpu_cell_adds_a_display_and_its_audio_on_one_slot(self) -> None:
        lane = cells.load(LAYOUT)
        f8 = lane.cells["kexec-fence-f8"]
        self.assertEqual(
            [f.nobind for f in f8.functions],
            ["0000:00:06.0 1234:1111", "0000:00:06.1 8086:293e"],
        )
        argv = shlex.split(
            cells.start_command(lane, f8, "q", "k", "i", {"hidden": "h"})
        )
        devices = [argv[i + 1] for i, a in enumerate(argv) if a == "-device"]
        self.assertEqual(
            devices[-2:],
            [
                "bochs-display,bus=pcie.0,addr=06.0,multifunction=on",
                "ich9-intel-hda,bus=pcie.0,addr=06.1",
            ],
        )
        self.assertEqual(lane.cells["kexec-fence-f1"].functions, ())

    def test_a_function_needs_a_bus_zero_address_and_an_id_of_its_own(self) -> None:
        for change in (
            lambda f: f[0].update(pci="0000:01:00.0"),
            lambda f: f[0].update(pci="00:06.0"),
            lambda f: f[0].update(id="1234:111"),
            lambda f: f[0].update(id="0x1234:1111"),
            lambda f: f[1].update(pci="0000:00:06.0"),
        ):
            raw = copy.deepcopy(RAW)
            change(raw["cells"]["kexec-fence-f8"]["functions"])
            with self.assertRaises(ValueError):
                cells.parse(raw, LAYOUT)

    def test_the_serpent_cell_boots_without_aes_ni_or_avx_and_lists_every_provider(
        self,
    ) -> None:
        lane = cells.load(LAYOUT)
        f7 = lane.cells["kexec-fence-f7"]
        argv = shlex.split(
            cells.start_command(lane, f7, "q", "k", "i", {"hidden": "h"})
        )
        self.assertEqual(argv[argv.index("-cpu") + 1], "qemu64")
        modules = cells.modules(lane, f7)
        for provider in (
            "serpent_generic",
            "serpent_sse2_x86_64",
            "serpent_avx_x86_64",
            "serpent_avx2",
        ):
            self.assertIn(provider, modules)
        f1 = lane.cells["kexec-fence-f1"]
        self.assertNotIn("serpent_generic", cells.modules(lane, f1))
        self.assertEqual(f1.cpu, "max")

    def test_w9_stops_on_two_controllers_and_e10_waits_for_its_jobs(self) -> None:
        lane = cells.load(LAYOUT)
        w9 = lane.cells["kexec-fence-w9"]
        self.assertTrue(cells.nvme_bound(w9))
        self.assertEqual(cells.STOP_LINES[w9.stop], "20")
        e10 = lane.cells["kexec-fence-e10"]
        self.assertTrue(e10.jobs)
        self.assertEqual(e10.end_row, "end-poweroff-hung")
        self.assertFalse(lane.cells["kexec-fence-e1"].jobs)

    def test_every_cell_has_an_iommu_but_the_stop_without_one(self) -> None:
        lane = cells.load(LAYOUT)
        for cell in lane.cells.values():
            images = {d.id: d.id for d in cell.drives}
            argv = shlex.split(cells.start_command(lane, cell, "q", "k", "i", images))
            devices = [argv[i + 1] for i, a in enumerate(argv) if a == "-device"]
            iommus = [d for d in devices if d.startswith("intel-iommu")]
            want = [] if cell.name == "kexec-fence-w13" else [cells.IOMMU]
            self.assertEqual(iommus, want, cell.name)

    def test_w13_stops_on_a_machine_without_an_iommu(self) -> None:
        lane = cells.load(LAYOUT)
        w13 = lane.cells["kexec-fence-w13"]
        self.assertEqual((w13.kind, w13.stop), ("stop", "no-iommu"))
        self.assertEqual(cells.STOP_LINES[w13.stop], "26")
        self.assertEqual(w13.drives, lane.cells["kexec-fence-f1"].drives)

    def test_e11_to_e13_end_through_nails_kexec_and_a_hung_mount(self) -> None:
        lane = cells.load(LAYOUT)
        e11 = lane.cells["kexec-fence-e11"]
        self.assertEqual(e11.end_row, "end-emergency")
        self.assertTrue(e11.hung_mount)
        self.assertEqual(e11.within, 6.0)
        e12 = lane.cells["kexec-fence-e12"]
        self.assertEqual(e12.end_row, "end-reboot-hung-mount")
        self.assertTrue(e12.hung_mount)
        self.assertEqual(e12.within, 180.0)
        e13 = lane.cells["kexec-fence-e13"]
        self.assertEqual(e13.end_row, "end-deactivate")
        self.assertFalse(e13.hung_mount)
        self.assertEqual(lane.cells["kexec-fence-e1"].within, 0.0)
        e14 = lane.cells["kexec-fence-e14"]
        self.assertEqual(e14.end_row, "end-poweroff")
        self.assertTrue(e14.dirty)
        self.assertFalse(lane.cells["kexec-fence-e1"].dirty)
        self.assertEqual(lane.cells["kexec-fence-e19"].unplug, "revoke")
        self.assertEqual(lane.cells["kexec-fence-e20"].unplug, "fail")
        self.assertEqual(lane.cells["kexec-fence-e21"].unplug, "late")
        self.assertEqual(lane.cells["kexec-fence-e22"].unplug, "swap")
        self.assertEqual(lane.cells["kexec-fence-e1"].unplug, "")
        e23 = lane.cells["kexec-fence-e23"]
        self.assertTrue(e23.update)
        self.assertEqual(e23.end_row, "end-reboot")
        self.assertFalse(lane.cells["kexec-fence-e2"].update)

    def test_a_stuck_driver_ends_in_a_restart_and_every_other_end_in_a_power_off(
        self,
    ) -> None:
        lane = cells.load(LAYOUT)
        ends = [c for c in lane.cells.values() if c.kind == "end"]
        stuck = {c.name: c.end_row for c in ends if c.stuck_driver}
        want = {
            "e26": "end-emergency",
            "e27": "end-deactivate",
            "e28": "end-tripwire",
            "e29": attacks.LID_LOGIND_END,
        }
        self.assertEqual(stuck, {f"kexec-fence-{k}": v for k, v in want.items()})
        for cell in ends:
            end = "guest-reset" if cell.stuck_driver else "guest-shutdown"
            self.assertEqual(cells.expect(cell, LAYOUT).end, end, cell.name)

    def test_an_unplug_cell_gets_only_what_its_steps_plug_into(self) -> None:
        lane = cells.load(LAYOUT)
        images = {"hidden": "h", "late": "l"}

        def command(name: str) -> str:
            cell = lane.cells[name]
            return cells.start_command(lane, cell, "q", "k", "i", images)

        # The stick is a USB disk: unfence opens no disk on an internal bus.
        for name in ("kexec-fence-e19", "kexec-fence-e20", "kexec-fence-e22"):
            self.assertIn(unplug.HUB_DEVICE, command(name), name)
        # The root port takes the internal disk unfence must refuse.
        self.assertIn(unplug.PORT_DEVICE, command("kexec-fence-e19"))
        for name in ("kexec-fence-e20", "kexec-fence-e21", "kexec-fence-e22"):
            self.assertNotIn("pcie-root-port", command(name), name)
        for name in ("kexec-fence-e1", "kexec-fence-e21"):
            self.assertNotIn("qemu-xhci", command(name), name)
        self.assertNotIn("pcie-root-port", command("kexec-fence-e1"))

    def test_e21_is_a_volume_on_nvme_beside_a_sata_disk_found_late(self) -> None:
        lane = cells.load(LAYOUT)
        e21 = lane.cells["kexec-fence-e21"]
        self.assertEqual(
            [(d.id, d.bus, d.early) for d in e21.drives],
            [
                ("hidden", "nvme", False),
                ("late", "sata", False),
            ],
        )
        # The initrd carries the NVMe driver and none of the SATA disk's, so
        # the hidden system binds that disk after the fence.
        loaded = cells.modules(lane, e21)
        self.assertIn("nvme", loaded)
        for name in ("ahci", "libahci", "sd_mod"):
            self.assertNotIn(name, loaded)
        self.assertEqual(cells.storage(e21), ",vmd")
        images = {"hidden": "h", "late": "l"}
        command = cells.start_command(lane, e21, "q", "k", "i", images)
        self.assertIn("ahci,id=ahci1", command)
        self.assertIn("ide-hd,drive=late,bus=ahci1.0,serial=late", command)
        self.assertEqual(
            cells.guest_nodes(e21), {"hidden": "/dev/nvme0n1", "late": "/dev/sda"}
        )

    def test_the_late_steps_need_one_late_sata_drive(self) -> None:
        raw = copy.deepcopy(RAW)
        del raw["ends"]["kexec-fence-e21"]["drives"]
        with self.assertRaises(ValueError):
            cells.parse(raw, LAYOUT)
        raw = copy.deepcopy(RAW)
        raw["ends"]["kexec-fence-e21"]["unplug"] = "revoke"
        with self.assertRaises(ValueError):
            cells.parse(raw, LAYOUT)

    def test_every_medium_of_the_stick_has_a_size_of_its_own(self) -> None:
        sizes = list(unplug.MEDIA_BYTES.values())
        self.assertEqual(len(set(sizes)), len(sizes))
        self.assertTrue(all(size % 512 == 0 and size > 0 for size in sizes))

    def test_an_unknown_unplug_is_refused(self) -> None:
        raw = copy.deepcopy(RAW)
        raw["ends"]["kexec-fence-e19"]["unplug"] = "maybe"
        with self.assertRaises(ValueError):
            cells.parse(raw, LAYOUT)

    def test_the_fence_refuses_a_write_open_by_eperm_only(self) -> None:
        eperm = "dd: failed to open '/dev/vdb': Operation not permitted\nrc=1"
        self.assertTrue(unplug.refused(eperm))
        self.assertFalse(unplug.refused("rc=0"))
        self.assertFalse(unplug.refused("dd: No such device\nrc=1"))

    def test_e15_and_e16_are_the_quick_endings_within_six_seconds(self) -> None:
        lane = cells.load(LAYOUT)
        e15 = lane.cells["kexec-fence-e15"]
        self.assertEqual((e15.kind, e15.end_row, e15.within), ("end", "end-chord", 6.0))
        e16 = lane.cells["kexec-fence-e16"]
        self.assertEqual((e16.kind, e16.end_row, e16.within), ("end", "end-lid", 6.0))
        for name, row in (("e17", "end-listener-kill"), ("e18", "end-listener-stop")):
            cell = lane.cells[f"kexec-fence-{name}"]
            self.assertEqual((cell.end_row, cell.within), (row, 6.0))

    def test_the_usb_keyboards_are_the_only_ones(self) -> None:
        lane = cells.load(LAYOUT)
        for name, usb in (("e15", None), ("e24", True), ("e25", False)):
            cell = lane.cells[f"kexec-fence-{name}"]
            self.assertEqual((cell.end_row, cell.within), ("end-chord", 6.0))
            command = cells.start_command(lane, cell, "q", "k", "i", {"hidden": "h"})
            argv = shlex.split(command)
            self.assertEqual("q35,accel=kvm:tcg,i8042=off" in argv, usb is not None)
            self.assertEqual("qemu-xhci,id=kbd" in argv, usb is not None)
            self.assertEqual("usb-kbd,bus=kbd.0" in argv, bool(usb))
        raw = copy.deepcopy(RAW)
        raw["ends"]["kexec-fence-e24"]["keyboard"] = "serial"
        with self.assertRaisesRegex(ValueError, "keyboard"):
            cells.parse(raw, LAYOUT)

    def test_a_bound_below_zero_is_refused(self) -> None:
        raw = copy.deepcopy(RAW)
        raw["ends"]["kexec-fence-e11"]["within"] = -1
        with self.assertRaisesRegex(ValueError, "within"):
            cells.parse(raw, LAYOUT)

    def test_an_unknown_processor_is_refused(self) -> None:
        raw = copy.deepcopy(RAW)
        raw["cells"]["kexec-fence-f7"]["cpu"] = "pentium"
        with self.assertRaises(ValueError):
            cells.parse(raw, LAYOUT)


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

    def test_the_clock_stops_move_the_reading_past_the_bound_or_the_skew(
        self,
    ) -> None:
        lane = cells.load(LAYOUT)
        stops = {c.stop: c for c in lane.cells.values() if c.kind == "stop"}
        # nails-init's bound is 900 s and its skew 60 s (nails-init/src/clock.rs);
        # lane.nix moves the readings by the same offsets.
        self.assertLess(cells.RTC_OFFSETS["stale-image"], -900)
        self.assertGreater(cells.RTC_OFFSETS["clock-back"], 60)
        self.assertEqual(sorted(cells.RTC_OFFSETS), ["clock-back", "stale-image"])
        for stop, line in (
            ("stale-image", "23"),
            ("clock-back", "23"),
            ("no-clock-driver", "22"),
        ):
            self.assertEqual(cells.STOP_LINES[stop], line)
            self.assertFalse(cells.expect(stops[stop], LAYOUT).reaches_hidden)
            self.assertEqual(stops[stop].drives, lane.cells["kexec-fence-f1"].drives)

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


class F4Test(unittest.TestCase):
    def test_the_scsi_decoy_is_bound_before_the_fence_and_the_usb_disk_after(
        self,
    ) -> None:
        lane = cells.load(LAYOUT)
        f4 = lane.cells["kexec-fence-f4"]
        self.assertEqual(
            [d.bus for d in f4.drives], ["virtio-blk", "virtio-scsi", "usb"]
        )
        self.assertEqual([d.early for d in f4.drives], [False, True, False])
        modules = cells.modules(lane, f4)
        # The initrd binds the hidden disk and the SCSI decoy, never the USB
        # disk, whose driver only the hidden system loads.
        self.assertEqual(
            modules[1:5], ("virtio_pci", "virtio_blk", "virtio_scsi", "sd_mod")
        )
        self.assertNotIn("usb_storage", modules)
        self.assertNotIn(
            "virtio_scsi", cells.modules(lane, lane.cells["kexec-fence-f1"])
        )
        self.assertEqual(
            cells.guest_nodes(f4),
            {"hidden": "/dev/vda", "decoy": "/dev/sda", "late": "/dev/sdb"},
        )
        self.assertEqual(cells.storage(f4), ",nvme,vmd")
        for row in (
            "other-disk",
            "sg-write",
            "sd-sgio-write",
            "late-disk",
            "late-node",
        ):
            self.assertIn(row, f4.required)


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
            {
                "hidden": "/s/hidden.qcow2",
                "decoy": "/s/decoy.qcow2",
                "late": "/s/late.qcow2",
            },
        )
        argv = shlex.split(command)
        self.assertEqual(argv[argv.index("-action") + 1], "shutdown=pause")
        # The clock starts at the reading every cell's configuration carries.
        self.assertEqual(lane.rtc, "2026-01-01T00:00:00")
        self.assertEqual(argv[argv.index("-rtc") + 1], f"base={lane.rtc},clock=host")
        self.assertIn("-nodefaults", argv)
        self.assertEqual(argv[argv.index("-append") + 1], cells.cmdline(lane, f4))
        drives = [argv[i + 1] for i, a in enumerate(argv) if a == "-drive"]
        self.assertEqual(
            drives,
            [
                "file=/s/hidden.qcow2,if=none,id=hidden,format=qcow2,discard=unmap",
                "file=/s/decoy.qcow2,if=none,id=decoy,format=qcow2,discard=unmap",
                "file=/s/late.qcow2,if=none,id=late,format=qcow2,discard=unmap",
            ],
        )
        self.assertIn("scsi-hd,drive=decoy,bus=scsi1.0,serial=decoy", argv)
        self.assertIn("usb-storage,drive=late,bus=xhci2.0,serial=late", argv)
        self.assertNotIn("snapshot", command)
        self.assertNotIn("-S", argv)
        held = cells.start_command(
            lane,
            f4,
            "q",
            "k",
            "i",
            {"hidden": "h", "decoy": "d", "late": "l"},
            paused=True,
        )
        self.assertIn("-S", shlex.split(held))

    def test_guest_nodes(self) -> None:
        lane = cells.load(LAYOUT)
        # A decoy NVMe drive under a form that keeps the NVMe driver from
        # loading has no node at all, and a USB disk is a SCSI disk.
        self.assertEqual(
            cells.guest_nodes(lane.cells["kexec-fence-f6"]), {"hidden": "/dev/sda"}
        )
        self.assertEqual(
            cells.guest_nodes(lane.cells["kexec-fence-f3"]), {"hidden": "/dev/nvme0n1"}
        )
        self.assertEqual(
            cells.guest_nodes(lane.cells["kexec-fence-w9"]),
            {"hidden": "/dev/nvme0n1", "decoy": "/dev/nvme1n1"},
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


class DmNamesTest(unittest.TestCase):
    def test_a_cascade_adds_its_lower_layers(self) -> None:
        self.assertEqual(cells.dm_names(1), ("d0", "nails-root"))
        self.assertEqual(cells.dm_names(2), ("c1", "d0", "nails-root"))
        self.assertEqual(layout.load().stacks["tcrypt-hidden"].layers, 2)
