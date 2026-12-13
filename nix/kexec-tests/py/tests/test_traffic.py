"""The control's traffic goes only while the card's bus mastering is off."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from nails_kexec.flow import Traffic

CARD = "1@0.{} pci_cfg_write e1000e 00:02.0 @0x4 <- {}\n"


class GateTest(unittest.TestCase):
    def test_the_gate_follows_the_trace_as_it_grows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trace = Path(tmp) / "control.trace"
            traffic = Traffic(0, trace)
            # No trace yet, then the decoy's driver with bus mastering on.
            self.assertFalse(traffic._card_off())
            trace.write_text(CARD.format(1, "0x7"))
            self.assertFalse(traffic._card_off())
            # The shutdown's write, cut in two: half a line changes nothing.
            line = CARD.format(2, "0x3")
            with trace.open("a") as f:
                f.write(line[:20])
            self.assertFalse(traffic._card_off())
            with trace.open("a") as f:
                f.write(line[20:] + "1@0.3 e1000e_rx_descr\n")
            self.assertTrue(traffic._card_off())
            # The next kernel's enumeration keeps it off, its driver's bus
            # mastering closes the gate.
            with trace.open("a") as f:
                f.write(CARD.format(4, "0x403"))
            self.assertTrue(traffic._card_off())
            with trace.open("a") as f:
                f.write(CARD.format(5, "0x407"))
            self.assertFalse(traffic._card_off())


if __name__ == "__main__":
    unittest.main()
