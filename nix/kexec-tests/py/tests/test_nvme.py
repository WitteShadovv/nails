"""The NVMe commands in a QEMU trace after the decoy's shutdown notification."""

from __future__ import annotations

import unittest

from nails_kexec import nvme

BOOT = [
    "1@0.1:pci_nvme_admin_cmd cid 0 sqid 0 opc 0x6 opname 'NVME_ADM_CMD_IDENTIFY'",
    "1@0.2:pci_nvme_mmio_stopped ",
    "1@0.3:pci_nvme_mmio_start_success ",
    "1@0.4:pci_nvme_admin_cmd cid 1 sqid 0 opc 0x5 opname 'NVME_ADM_CMD_CREATE_CQ'",
]
SHUTDOWN = [
    "1@9.0:pci_nvme_admin_cmd cid 2 sqid 0 opc 0x0 opname 'NVME_ADM_CMD_DELETE_SQ'",
    "1@9.1:pci_nvme_mmio_shutdown_set ",
]


class CountTest(unittest.TestCase):
    def test_everything_after_the_decoy_s_notification_counts(self) -> None:
        self.assertEqual(nvme.count(BOOT + SHUTDOWN), nvme.After(True, 0, 0))
        again = [
            "2@20.0:pci_nvme_mmio_stopped ",
            "2@20.1:pci_nvme_admin_cmd cid 0 sqid 0 opc 0x6 opname 'x'",
            "2@20.2:pci_nvme_admin_cmd cid 1 sqid 0 opc 0x9 opname 'y'",
        ]
        self.assertEqual(nvme.count(BOOT + SHUTDOWN + again), nvme.After(True, 2, 1))
        # A hidden kernel that bound the drive and let it go at its own
        # power-off: its notification must not hide what it did before.
        later = again + ["2@30.0:pci_nvme_mmio_shutdown_set"]
        self.assertEqual(nvme.count(BOOT + SHUTDOWN + later), nvme.After(True, 2, 1, 1))
        self.assertEqual(len(nvme.judge(nvme.count(BOOT + SHUTDOWN + later))), 3)
        alone = ["3@40.0:pci_nvme_mmio_shutdown_set"]
        self.assertEqual(nvme.count(BOOT + SHUTDOWN + alone), nvme.After(True, 0, 0, 1))

    def test_no_notification_counts_nothing(self) -> None:
        self.assertEqual(nvme.count(BOOT), nvme.After(False, 0, 0))
        self.assertEqual(nvme.count([]), nvme.After(False, 0, 0))

    def test_events_match_by_name_alone_in_both_line_forms(self) -> None:
        lines = [
            "1@1.0 pci_nvme_mmio_shutdown_set",
            "pci_nvme_admin_cmd cid 0",
            "1@1.2:pci_nvme_admin_cmd_extra cid 0",
            "1@1.3:xpci_nvme_mmio_stopped",
            "1@1.4:pci_nvme_mmio_shutdown_cleared",
        ]
        self.assertEqual(nvme.count(lines), nvme.After(True, 1, 0))


class JudgeTest(unittest.TestCase):
    def test_the_entry_needs_the_notification_and_nothing_after(self) -> None:
        self.assertEqual(nvme.judge(nvme.After(True, 0, 0)), [])
        self.assertIn(
            "no shutdown notification", nvme.judge(nvme.After(False, 0, 0))[0]
        )
        found = nvme.judge(nvme.After(True, 3, 1))
        self.assertEqual(len(found), 2)
        self.assertIn("took 3 admin commands", found[0])
        self.assertIn("disabled 1 times", found[1])
        again = nvme.judge(nvme.After(True, 0, 0, 1))
        self.assertEqual(len(again), 1)
        self.assertIn("1 more shutdown notifications", again[0])

    def test_the_control_must_show_the_drive_started_again(self) -> None:
        self.assertEqual(nvme.judge_control(nvme.After(True, 4, 1)), [])
        self.assertIn("not live", nvme.judge_control(nvme.After(True, 0, 0))[0])
        self.assertIn("not live", nvme.judge_control(nvme.After(False, 0, 0))[0])


if __name__ == "__main__":
    unittest.main()
