"""The flow cell's inputs, as flow-lane.nix writes them, land in their fields."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from nails_kexec import flow
from nails_kexec.flow import Inputs


class InputsTest(unittest.TestCase):
    def test_every_flag_lands_in_its_own_field(self) -> None:
        flags = ("traffic", "session", "off", "nvme", "expiry")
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
