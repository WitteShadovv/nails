"""The flow cell's inputs, as flow-lane.nix writes them, land in their fields."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from nails_kexec import flow
from nails_kexec.flow import Inputs


class DocumentedStatusTest(unittest.TestCase):
    def judge(self, ended: int, said: str) -> list[str]:
        ran: list[str] = []

        class Session:
            def execute(self, command: str, timeout: int) -> tuple[int, str]:
                ran.append(command)
                return ended, said

        flow.documented_status(Session(), lambda _: None)
        return ran

    def test_the_command_runs_as_the_guide_writes_it(self) -> None:
        said = "This session's start is not recorded as finished yet.\n"
        self.assertEqual(self.judge(0, said), ["sudo /nails status 2>&1"])

    def test_a_failure_or_a_silent_status_is_red(self) -> None:
        for ended, said in [
            (1, "This session's start finished.\nrefused (volume-mount)"),
            (0, "network: tor"),
        ]:
            with self.assertRaises(flow.FlowError):
                self.judge(ended, said)


class InputsTest(unittest.TestCase):
    def test_every_flag_lands_in_its_own_field(self) -> None:
        flags = ("traffic", "session", "off", "nvme", "expiry", "crash", "multipath")
        text = {
            "cell": "c",
            "qemu": "q",
            "qemu_img": "qi",
            "ovmf_code": "oc",
            "ovmf_vars": "ov",
            "disk": "d",
            "layout": "l",
            "stack": "s",
            "tools": {"debugfs": "/bin/debugfs"},
            "ssh_key": "k",
            "pstore_switch": "read-only",
        }
        for on in flags:
            raw = dict(text, **{flag: flag == on for flag in flags})
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "inputs.json"
                path.write_text(json.dumps(raw), encoding="utf-8")
                inputs = Inputs.load(path)
            with self.subTest(on=on):
                self.assertEqual(
                    {f: getattr(inputs, f) for f in flags}, {f: f == on for f in flags}
                )
                for key, value in text.items():
                    self.assertEqual(getattr(inputs, key), value)

    def test_the_optional_flags_default_off(self) -> None:
        raw = {
            "cell": "c",
            "qemu": "q",
            "qemu_img": "qi",
            "ovmf_code": "oc",
            "ovmf_vars": "ov",
            "disk": "d",
            "layout": "l",
            "stack": "s",
            "traffic": False,
            "tools": {},
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inputs.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            inputs = Inputs.load(path)
        self.assertEqual(
            (inputs.session, inputs.off, inputs.nvme, inputs.expiry, inputs.ssh_key),
            (False, False, False, False, ""),
        )
        self.assertEqual((inputs.crash, inputs.pstore_switch), (False, ""))


class CrashStoresTest(unittest.TestCase):
    """What the crash rows require of efi_pstore's switch and of the mute."""

    ON = ("10240", "efi_pstore", "N")

    def test_a_cell_is_red_on_the_other_kind_of_switch(self) -> None:
        for mode, kind in (("644", "writable"), ("444", "read-only")):
            self.assertEqual(flow.judge_switch(mode, kind), [])
        self.assertIn("read-only", flow.judge_switch("444", "writable")[0])
        self.assertIn("writable", flow.judge_switch("644", "read-only")[0])
        self.assertTrue(flow.judge_switch("644", ""))

    def test_every_cell_with_crash_rows_names_its_switch(self) -> None:
        lane = Path(__file__).parents[2] / "cells.json"
        flows = json.loads(lane.read_text(encoding="utf-8"))["flows"]
        crash = {n: f for n, f in flows.items() if f.get("crash") or f.get("off")}
        self.assertTrue(crash)
        for name, raw in crash.items():
            self.assertIn(raw.get("pstore_switch"), ("writable", "read-only"), name)

    def test_the_mute_of_each_kind_of_switch(self) -> None:
        on = list(self.ON)
        fixed, off = ["0", "efi_pstore", "N"], ["0", "(null)", "Y"]
        self.assertEqual(flow.judge_mute("read-only", on, on, fixed), [])
        self.assertEqual(flow.judge_mute("writable", on, on, off), [])
        for switch, after in (
            ("read-only", on),
            ("read-only", off),
            ("read-only", []),
            ("writable", on),
            ("writable", fixed),
            ("writable", ["10240", "(null)", "Y"]),
            ("writable", []),
        ):
            with self.subTest(switch=switch, after=after):
                found = flow.judge_mute(switch, on, on, after)
                self.assertEqual(len(found), 1)
                self.assertIn("mute left", found[0])

    def test_check_must_change_nothing_and_the_store_must_be_on_before(self) -> None:
        on, muted = list(self.ON), ["0", "efi_pstore", "N"]
        found = flow.judge_mute("read-only", on, muted, muted)
        self.assertIn("check changed", found[0])
        for before in (muted, ["10240", "(null)", "N"], ["10240", "efi_pstore", "Y"]):
            found = flow.judge_mute("read-only", before, before, muted)
            self.assertIn("was not on", found[0])


class HiddenNvmeTest(unittest.TestCase):
    """A volume on an NVMe drive beside the cell's empty NVMe drive."""

    def test_the_empty_drive_is_not_judged_by_a_trace_that_counts_both(self) -> None:
        raw = dict(RaidDiskTest.RAW, nvme=True, hidden_bus="nvme", hidden_disk="/h")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inputs.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            inputs = Inputs.load(path)
        self.assertFalse(inputs.traces_nvme())
        command = flow.start_command(
            inputs,
            Path("/d"),
            Path("/v"),
            None,
            None,
            nvme_disk=Path("/w/n.qcow2"),
            hidden_disk=Path("/w/h.qcow2"),
        )
        self.assertIn(f"nvme,drive={flow.HIDDEN},serial={flow.HIDDEN_SERIAL}", command)
        self.assertIn(f"nvme,drive={flow.NVME}", command)
        alone = dict(RaidDiskTest.RAW, nvme=True)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inputs.json"
            path.write_text(json.dumps(alone), encoding="utf-8")
            self.assertTrue(Inputs.load(path).traces_nvme())


class MultipathTest(unittest.TestCase):
    """A decoy and its volume on an NVMe drive with native multipath."""

    PATH = "1\nno number\n/sys/devices/virtual/nvme-subsystem/nvme-subsys0/nvme0n1\n"

    def test_the_flow_disk_is_a_namespace_of_a_controller_in_a_subsystem(self) -> None:
        raw = dict(RaidDiskTest.RAW, multipath=True)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inputs.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            inputs = Inputs.load(path)
        command = flow.start_command(inputs, Path("/d"), Path("/v"), None, None)
        self.assertIn("subsys=subsys0", command)
        self.assertIn(f"nvme-ns,drive={flow.DISK},bus=flowctl", command)
        self.assertNotIn("virtio-blk-pci", command)

    def judge(self, path: str, said: str) -> list[str]:
        class Machine:
            def succeed(self, _: str) -> str:
                return path

            def execute(self, _: str) -> tuple[int, str]:
                return 0, said

            def log(self, _: str) -> None:
                pass

        return flow._multipath_decoy(Machine())

    def test_the_decoy_must_show_the_hidden_path_and_pass_check(self) -> None:
        ready = "Ready: every check passed"
        self.assertEqual(self.judge(self.PATH, ready), [])
        self.assertIn("check was", self.judge(self.PATH, "refused (iommu-off)")[0])
        plain = "0\n/sys/devices/pci0000:00/0000:00:04.0/nvme/nvme0/nvme0n1\n"
        self.assertIn("no native multipath", self.judge(plain, ready)[0])

    def test_a_node_that_opens_in_the_session_is_red(self) -> None:
        class Machine:
            def succeed(self, _: str) -> str:
                return "1\n"

            def execute(self, command: str) -> tuple[int, str]:
                if "/dev/ng0n1" in command:
                    return 0, ""
                return 1, "head: cannot open: Operation not permitted\n"

            def log(self, _: str) -> None:
                pass

        [failure] = flow._multipath_session(Machine())
        self.assertIn("/dev/ng0n1", failure)


if __name__ == "__main__":
    unittest.main()


class StackToolsTest(unittest.TestCase):
    """Each stack's volume is opened and closed with its own stock tool."""

    def test_veracrypts_own_stack_uses_its_mapping_and_tool(self) -> None:
        self.assertEqual(flow._mapping("veracrypt-argon2"), "veracrypt1")
        self.assertIn("veracrypt", flow._close("veracrypt-argon2"))
        self.assertIn("--dismount", flow._close("veracrypt-argon2"))

    def test_the_other_stacks_use_cryptsetup(self) -> None:
        for stack in ("luks2", "luks1", "plain", "tcrypt-hidden"):
            self.assertEqual(flow._mapping(stack), "volume", stack)
            self.assertEqual(flow._close(stack), "cryptsetup close volume", stack)


class RaidDiskTest(unittest.TestCase):
    """A `raid` cell's second decoy disk is read and attached."""

    RAW = {
        "cell": "c",
        "qemu": "q",
        "qemu_img": "qi",
        "ovmf_code": "oc",
        "ovmf_vars": "ov",
        "disk": "d",
        "layout": "l",
        "stack": "luks2",
        "traffic": False,
        "tools": {},
    }

    def load(self, raw: dict[str, object]) -> Inputs:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inputs.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            return Inputs.load(path)

    def test_the_raid_image_is_read_and_defaults_to_none(self) -> None:
        self.assertEqual(self.load(self.RAW).raid, "")
        self.assertEqual(self.load(dict(self.RAW, raid="/r.qcow2")).raid, "/r.qcow2")

    def test_the_raid_disk_is_a_virtio_drive_of_its_own(self) -> None:
        inputs = self.load(self.RAW)
        disk, vars_ = Path("/w/d.qcow2"), Path("/w/v.fd")
        without = flow.start_command(inputs, disk, vars_, None, None)
        self.assertNotIn("decoy-raid", without)
        with_raid = flow.start_command(
            inputs, disk, vars_, None, None, raid_disk=Path("/w/r.qcow2")
        )
        self.assertIn(f"file=/w/r.qcow2,if=none,id={flow.RAID}", with_raid)
        self.assertIn(f"virtio-blk-pci,drive={flow.RAID},serial=decoy-raid", with_raid)


class HiddenBusTest(unittest.TestCase):
    """A hidden disk on a bus of its own: attached, found and judged."""

    def load(self, **extra: object) -> Inputs:
        raw: dict[str, object] = dict(RaidDiskTest.RAW, **extra)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inputs.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            return Inputs.load(path)

    def test_the_volume_stays_on_the_flow_disk_by_default(self) -> None:
        inputs = self.load()
        self.assertEqual(inputs.hidden(), (flow.DISK, flow.DISK))
        command = flow.start_command(inputs, Path("/d"), Path("/v"), None, None)
        self.assertNotIn(flow.HIDDEN, command)

    def test_each_bus_attaches_the_hidden_disk_with_its_serial(self) -> None:
        devices = {"usb-bot": "usb-storage", "usb-uas": "usb-uas", "sata": "ahci"}
        for bus, device in devices.items():
            inputs = self.load(hidden_bus=bus, hidden_disk="/h.qcow2")
            self.assertEqual(inputs.hidden(), (flow.HIDDEN, flow.HIDDEN_LAYOUT))
            hidden = Path("/w/h.qcow2")
            command = flow.start_command(
                inputs, Path("/d"), Path("/v"), None, None, hidden_disk=hidden
            )
            with self.subTest(bus=bus):
                self.assertIn(f"file=/w/h.qcow2,if=none,id={flow.HIDDEN}", command)
                self.assertIn(device, command)
                self.assertIn(f"serial={flow.HIDDEN_SERIAL}", command)

    def test_the_hidden_disk_is_found_by_its_size(self) -> None:
        from nails_kexec import layout as layouts

        inputs = self.load(hidden_bus="sata", hidden_disk="/h.qcow2")
        loaded = layouts.load()
        size = loaded.disks[flow.HIDDEN_LAYOUT].sectors * 512
        found = flow._hidden_partition(loaded, inputs)
        self.assertIn("lsblk", found)
        self.assertIn(f"$2=={size}", found)
        # No other disk of a cell has that size.
        for name, disk in loaded.disks.items():
            if name != flow.HIDDEN_LAYOUT:
                self.assertNotEqual(disk.sectors * 512, size, name)


class SataStandbyTest(unittest.TestCase):
    """A standby cell's SATA decoy disk and its trace."""

    def test_the_sata_decoy_shares_the_ahci_controller_and_is_traced(self) -> None:
        raw = dict(RaidDiskTest.RAW, hidden_bus="sata", hidden_disk="/h", standby=True)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inputs.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            inputs = Inputs.load(path)
        self.assertTrue(inputs.standby)
        command = flow.start_command(
            inputs,
            Path("/d"),
            Path("/v"),
            None,
            Path("/w/t"),
            hidden_disk=Path("/w/h.qcow2"),
            sata_decoy=Path("/w/s.qcow2"),
        )
        self.assertIn(f"ide-hd,bus=ahci.1,drive={flow.SATA_DECOY}", command)
        self.assertIn("ide_bus_exec_cmd", command)


class UsbStopTest(unittest.TestCase):
    """A USB standby cell traces SCSI commands and has no SATA decoy disk."""

    def test_the_usb_cell_traces_scsi_and_adds_no_sata_disk(self) -> None:
        raw = dict(RaidDiskTest.RAW, hidden_bus="usb-uas", hidden_disk="/h")
        raw["standby"] = True
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inputs.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            inputs = Inputs.load(path)
        command = flow.start_command(
            inputs, Path("/d"), Path("/v"), None, Path("/w/t"), hidden_disk=Path("/h")
        )
        self.assertIn("scsi_req_parsed", command)
        self.assertNotIn(flow.SATA_DECOY, command)


class Decoy:
    """A machine whose entry prints ``said`` and ends with ``ended``, and
    which keeps the mounts the test makes."""

    def __init__(self, said: str, ended: int = 1, units: str = "dmar0\n") -> None:
        self.said, self.ended, self.units = said, ended, units
        self.hidden = False
        self.entries: list[tuple[str, bool]] = []

    def log(self, _: str) -> None:
        pass

    def execute(self, command: str) -> tuple[int, str]:
        if "activate" not in command:
            return 0, ""
        self.entries.append((command, self.hidden))
        if self.ended < 0:
            raise TimeoutError(command)
        return self.ended, self.said

    def succeed(self, command: str) -> str:
        if command == "mount -t tmpfs none /sys/class/iommu":
            self.hidden = True
        elif command == "umount /sys/class/iommu":
            self.hidden = False
        elif command == "ls -A /sys/class/iommu":
            return "" if self.hidden else self.units
        elif command == "cat /sys/kernel/kexec_loaded":
            return "0\n"
        else:
            raise AssertionError(command)
        return ""


class RefusedEntries(unittest.TestCase):
    def test_the_iommu_is_hidden_from_the_entry_only(self) -> None:
        decoy = Decoy("no unit (iommu-off)")
        self.assertEqual(flow._no_iommu(decoy), [])
        self.assertFalse(decoy.hidden)
        [(command, hidden)] = decoy.entries
        self.assertTrue(hidden)
        # In the machine's own namespace: another one is refused before.
        self.assertNotIn("unshare", command)

    def test_the_iommu_comes_back_when_the_entry_breaks_off(self) -> None:
        decoy = Decoy("", ended=-1)
        with self.assertRaises(TimeoutError):
            flow._no_iommu(decoy)
        self.assertFalse(decoy.hidden)

    def test_an_iommu_that_stays_away_fails_the_step(self) -> None:
        [failure] = flow._no_iommu(Decoy("(iommu-off)", units=""))
        self.assertIn("no IOMMU is back", failure)

    def test_another_refusal_does_not_count(self) -> None:
        [failure] = flow._no_iommu(Decoy("(mount-elsewhere)"))
        self.assertIn("(mount-elsewhere)", failure)
        [failure] = flow._elsewhere(Decoy("(iommu-off)"))
        self.assertIn("(iommu-off)", failure)
        self.assertEqual(len(flow._elsewhere(Decoy("(mount-elsewhere)", ended=0))), 1)

    def test_the_entry_runs_in_a_namespace_of_its_own(self) -> None:
        decoy = Decoy("(mount-elsewhere)")
        self.assertEqual(flow._elsewhere(decoy), [])
        [(command, hidden)] = decoy.entries
        self.assertIn(f"unshare -m {flow.ACTIVATE}", command)
        self.assertFalse(hidden)
