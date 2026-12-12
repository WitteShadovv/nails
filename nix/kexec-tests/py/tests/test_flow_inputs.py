"""The flow cell's inputs, as flow-lane.nix writes them, land in their fields."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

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
