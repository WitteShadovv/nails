"""The SATA disks' last command at the power-off."""

from __future__ import annotations

import unittest

from nails_kexec import standby

A = "1234@1.5:ide_bus_exec_cmd IDE exec cmd: bus 0x55a0; state 0x55b0; cmd 0x{:02x}"
B = "ide_bus_exec_cmd IDE exec cmd: bus 0x66a0; state 0x66b0; cmd 0x{:02x}"


class StandbyTest(unittest.TestCase):
    def test_the_last_command_per_bus_counts(self) -> None:
        lines = [A.format(0xEC), B.format(0xEC), A.format(0xE7), A.format(0xE0)]
        lines += ["pci_nvme_admin_cmd unrelated", B.format(0xE0)]
        last = standby.last_commands(lines)
        self.assertEqual(last, {"0x55a0": 0xE0, "0x66a0": 0xE0})
        self.assertEqual(standby.judge(last, 2), [])

    def test_a_disk_that_ends_on_another_command_fails(self) -> None:
        last = standby.last_commands([A.format(0xE0), B.format(0xE7)])
        found = standby.judge(last, 2)
        self.assertEqual(len(found), 1)
        self.assertIn("0x66a0", found[0])
        self.assertIn("0xe7", found[0])

    def test_a_disk_missing_from_the_trace_fails(self) -> None:
        last = standby.last_commands([A.format(0xE0)])
        found = standby.judge(last, 2)
        self.assertEqual(found, ["the trace shows 1 SATA disks, not 2"])
        self.assertEqual(standby.judge({}, 1), ["the trace shows 0 SATA disks, not 1"])


S = "scsi_req_parsed target 0 lun 0 tag {} command {} dir 0 length 0"


class ScsiStopTest(unittest.TestCase):
    def test_a_usb_disk_that_ends_on_start_stop_unit_passes(self) -> None:
        lines = [S.format(1, 0x28), S.format(2, 0x35), S.format(3, 0x1B)]
        last = standby.last_scsi(lines)
        self.assertEqual(last, {"0:0": 0x1B})
        self.assertEqual(standby.judge(last, 1, standby.START_STOP_UNIT, "USB"), [])

    def test_a_usb_disk_left_without_a_stop_fails(self) -> None:
        last = standby.last_scsi([S.format(1, 0x1B), S.format(2, 0x35)])
        found = standby.judge(last, 1, standby.START_STOP_UNIT, "USB")
        self.assertEqual(found, ["the USB disk 0:0 ended on command 0x35, not 0x1b"])
        none = standby.judge({}, 1, standby.START_STOP_UNIT, "USB")
        self.assertEqual(none, ["the trace shows 0 USB disks, not 1"])
