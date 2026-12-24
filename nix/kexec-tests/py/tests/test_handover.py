"""The count of stale receive writes in a QEMU trace of the kexec."""

from __future__ import annotations

import unittest
from collections.abc import Iterator

from nails_kexec import handover

#: The writes of the card's command register as kexec-flow-h1 recorded them,
#: with the firmware of edk2 202608 and of 202611: the firmware and the decoy's
#: own kernel (``up``), the decoy's shutdown and the next kernel up to its
#: driver (``next``), and the driver's masking of the interrupt after it.
RECORDED = {
    "202608": {
        "up": "0x0 0x0 0x0 0x2 0x0 0x27 0x0 0x0 0x3 0x3 0x0 0x7 0x7 0x407 0x7"
        + " 0x4 0x7" * 7
        + " 0x407 reset rx",
        "next": "0x7 0x3 0x403 0x3" + " 0x0 0x3" * 7 + " 0x7",
        "masked": "0x407",
    },
    "202611": {
        "up": "0x2 0x0 0x27 0x0 0x3 0x0 0x400 0x0 0x2 0x6 0x406 reset rx",
        "next": "0x6 0x2 0x402 0x2" + " 0x0 0x2" * 7 + " 0x6",
        "masked": "0x406",
    },
}
#: The card's last writes in the entry: the session's own shutdown.
SESSION_DOWN = {"202608": "0x7 0x3", "202611": "0x6 0x2"}


def lines(writes: str) -> list[str]:
    """Trace lines of command writes, ``reset`` and ``rx`` (a receive write)."""
    events = {
        "reset": "1@0.1 e1000e_core_ctrl_sw_reset Doing SW reset",
        "rx": "1@0.1 e1000e_rx_written_to_guest Received packet written to guest",
    }
    return [
        events.get(word, f"1@0.1 pci_cfg_write e1000e 00:02.0 @0x4 <- {word}")
        for word in writes.split()
    ]


class CountTest(unittest.TestCase):
    def runs(self) -> Iterator[tuple[str, list[str], list[str], list[str]]]:
        """Each firmware's decoy, next kernel and start of its driver."""
        for name, part in RECORDED.items():
            with self.subTest(firmware=name):
                driver = lines(f"{part['masked']} reset rx {SESSION_DOWN[name]}")
                yield name, lines(part["up"]), lines(part["next"]), driver

    def test_a_clean_handover_passes(self) -> None:
        for _, up, kernel, driver in self.runs():
            found = handover.count(up + kernel + driver, len(up))
            self.assertEqual(found, handover.Handover(True, True, True, 0))
            self.assertEqual(handover.judge(found), [])

    def test_writes_between_bus_master_and_reset_count_and_no_others(self) -> None:
        for _, up, kernel, driver in self.runs():
            found = handover.count(up + kernel + lines("rx rx") + driver, len(up))
            self.assertEqual(found, handover.Handover(True, True, True, 2))
            self.assertEqual(len(handover.judge(found)), 1)

    def test_the_decoys_own_receive_writes_do_not_count(self) -> None:
        for _, up, kernel, driver in self.runs():
            # Bus mastering is still on after the decoy's first write here.
            down = lines("rx") + kernel[:1] + lines("rx") + kernel[1:]
            found = handover.count(up + down + driver, len(up))
            self.assertEqual(found, handover.Handover(True, True, True, 0))

    def test_a_later_start_of_the_card_hides_no_stale_write(self) -> None:
        for _, up, kernel, driver in self.runs():
            first = up + kernel + lines("rx") + driver
            found = handover.count(first + kernel[2:] + driver, len(up))
            self.assertEqual(found, handover.Handover(True, True, True, 1))

    def test_a_missing_reset_counts_to_the_end_and_fails(self) -> None:
        for _, up, kernel, _driver in self.runs():
            found = handover.count(up + kernel + lines("rx"), len(up))
            self.assertEqual(found, handover.Handover(True, True, False, 1))
            self.assertEqual(len(handover.judge(found)), 2)

    def test_the_decoys_own_start_is_not_the_next_kernels(self) -> None:
        for name, up, _kernel, _driver in self.runs():
            # The decoy's shutdown alone, with no kernel after it.
            down = lines(SESSION_DOWN[name])
            self.assertEqual(
                handover.judge(handover.count(up + down, len(up))),
                ["the trace shows no kernel starting the network card"],
            )
        # With the newer firmware the decoy's start reads the same.
        self.assertTrue(handover.count(up, 0).reset)

    def test_a_card_that_is_never_enabled_fails(self) -> None:
        for _, up, kernel, _driver in self.runs():
            found = handover.count(up + kernel[:-1] + lines("rx"), len(up))
            self.assertEqual(found, handover.Handover(True, False, False, 0))
            self.assertEqual(
                handover.judge(found),
                ["the trace shows the next kernel never set bus mastering on the card"],
            )

    def test_an_empty_trace_fails(self) -> None:
        self.assertEqual(
            handover.judge(handover.count([], 0)),
            ["the trace shows no kernel starting the network card"],
        )

    def test_only_a_bit_flipped_and_put_back_is_a_kernels_start(self) -> None:
        for writes in (
            "0x2 0x402 0x6 reset",  # not put back
            "0x2 0x403 0x2 0x6 reset",  # another bit with it
            "0x6 0x406 0x6 reset",  # a driver at work: bus mastering is on
            "0x406 0x402 0x2 0x6 reset",  # unmasked after the driver let go
            "0x2 0x402",  # the trace ends in between
        ):
            with self.subTest(writes=writes):
                self.assertFalse(handover.count(lines(writes), 0).enumerated)


class MasteringTest(unittest.TestCase):
    def test_the_last_command_write_of_the_card_decides(self) -> None:
        self.assertIsNone(handover.mastering([]))
        for name, part in RECORDED.items():
            with self.subTest(firmware=name):
                up, kernel = lines(part["up"]), lines(part["next"])
                self.assertTrue(handover.mastering(up))
                # From the decoy's shutdown of the card to the next kernel's
                # driver it stays off.
                for end in range(2, len(kernel)):
                    self.assertFalse(handover.mastering(up + kernel[:end]))
                self.assertTrue(handover.mastering(up + kernel))

    def test_the_log_shows_the_writes_in_order(self) -> None:
        self.assertEqual(handover.commands(lines("0x2 reset 0x402 rx")), "0x2 0x402")

    def test_other_registers_and_devices_do_not_count(self) -> None:
        self.assertIsNone(
            handover.mastering(
                [
                    "pci_cfg_write e1000e 00:02.0 @0x10 <- 0x7",
                    "pci_cfg_write e1000e 00:02.0 @0x44 <- 0x0",
                    "pci_cfg_write virtio-blk 00:03.0 @0x4 <- 0x0",
                ]
            )
        )


if __name__ == "__main__":
    unittest.main()
