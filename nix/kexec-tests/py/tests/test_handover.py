"""The count of stale receive writes in a QEMU trace of the kexec."""

from __future__ import annotations

import unittest

from nails_kexec import handover

OLD = [
    "1@0.1 pci_cfg_write e1000e 00:02.0 @0x4 <- 0x403",
    "1@0.2 pci_cfg_write e1000e 00:02.0 @0x4 <- 0x7",
    "1@0.3 e1000e_core_ctrl_sw_reset",
    "1@0.4 e1000e_rx_written_to_guest",
]


def kexec(*between: str, reset: bool = True) -> list[str]:
    lines = OLD + [
        "2@5.0 pci_cfg_write e1000e 00:02.0 @0x4 <- 0x403",
        "2@5.1 e1000e_rx_written_to_guest",
        "2@5.2 pci_cfg_write e1000e 00:02.0 @0x4 <- 0x7",
        *between,
    ]
    if reset:
        lines += ["2@5.4 e1000e_core_ctrl_sw_reset", "2@5.5 e1000e_rx_written_to_guest"]
    return lines


class CountTest(unittest.TestCase):
    def test_writes_between_bus_master_and_reset_count_and_no_others(self) -> None:
        stale = "2@5.3 e1000e_rx_written_to_guest"
        self.assertEqual(
            handover.count(kexec(stale, stale)), handover.Handover(True, True, True, 2)
        )
        self.assertEqual(
            handover.count(kexec()), handover.Handover(True, True, True, 0)
        )

    def test_a_missing_reset_counts_to_the_end_and_fails(self) -> None:
        stale = "2@5.3 e1000e_rx_written_to_guest"
        found = handover.count(kexec(stale, reset=False))
        self.assertEqual(found, handover.Handover(True, True, False, 1))
        self.assertEqual(len(handover.judge(found)), 2)

    def test_a_trace_without_the_card_or_its_bus_master_fails(self) -> None:
        self.assertEqual(
            handover.judge(handover.count([])),
            ["the trace shows no kernel starting the network card"],
        )
        lines = ["pci_cfg_write e1000e 00:02.0 @0x4 <- 0x403"]
        self.assertFalse(handover.count(lines).bus_master)
        self.assertEqual(len(handover.judge(handover.count(lines))), 1)

    def test_a_clean_handover_passes(self) -> None:
        self.assertEqual(handover.judge(handover.count(kexec())), [])


if __name__ == "__main__":
    unittest.main()
