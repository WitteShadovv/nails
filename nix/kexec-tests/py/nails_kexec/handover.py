"""The network card's handover across the kexec, from QEMU's trace.

A network card that keeps receiving after the decoy's shutdown writes each
frame it took in through the decoy's old receive ring once the next kernel's
driver turns bus mastering back on and before that driver resets the card:
a descriptor write-back and the frame's bytes, into memory the next kernel
owns. The entry lets every network function go before the kexec, so no such
write may happen. QEMU's e1000e model traces each step, and this module
counts, per kexec, the receive writes in that window:

- the next kernel's enumeration writes 0x403 to the card's PCI command
  register (``pci_cfg_write e1000e ... @0x4 <- 0x403``, its last such write
  in the trace marks the next kernel);
- its driver then sets bus mastering (``@0x4 <- 0x7``): the window opens;
- its first MAC reset (``e1000e_core_ctrl_sw_reset``) closes it;
- each ``e1000e_rx_written_to_guest`` in between is one stale receive write.

The cell runs with ``-trace`` for those events and inbound traffic during
the kexec, and fails unless the count is 0 and the window was seen; the
control run (no unbind) shows writes, so the trace and the traffic are live.
"""

from __future__ import annotations

from dataclasses import dataclass

#: The QEMU trace events the count reads.
EVENTS = (
    "pci_cfg_write",
    "e1000e_rx_descr",
    "e1000e_rx_desc_buff_write",
    "e1000e_rx_written_to_guest",
    "e1000e_core_ctrl_sw_reset",
)

ENUMERATE = "@0x4 <- 0x403"
BUS_MASTER = "@0x4 <- 0x7"


@dataclass(frozen=True)
class Handover:
    """What the trace shows of the next kernel's start of the card."""

    #: Whether the next kernel enumerated the card at all.
    enumerated: bool
    #: Whether its driver set bus mastering after that.
    bus_master: bool
    #: Whether its driver reset the card after that.
    reset: bool
    #: The receive writes between bus mastering and the reset (to the end of
    #: the trace when there was no reset).
    stale_writes: int


def _card(line: str) -> bool:
    return "pci_cfg_write e1000e" in line


def count(lines: list[str]) -> Handover:
    """The handover of the last kernel the trace ``lines`` show starting the
    card."""
    enumerations = [
        i for i, line in enumerate(lines) if _card(line) and ENUMERATE in line
    ]
    if not enumerations:
        return Handover(False, False, False, 0)
    last = enumerations[-1]
    start = next(
        (
            i
            for i in range(last, len(lines))
            if _card(lines[i]) and BUS_MASTER in lines[i]
        ),
        None,
    )
    if start is None:
        return Handover(True, False, False, 0)
    end = next(
        (
            i
            for i in range(start, len(lines))
            if "e1000e_core_ctrl_sw_reset" in lines[i]
        ),
        None,
    )
    window = lines[start : len(lines) if end is None else end]
    written = sum("e1000e_rx_written_to_guest" in line for line in window)
    return Handover(True, True, end is not None, written)


def judge(handover: Handover) -> list[str]:
    """The failures of a run whose entry let the card go."""
    if not handover.enumerated:
        return ["the trace shows no kernel starting the network card"]
    if not handover.bus_master:
        return ["the trace shows the next kernel never set bus mastering on the card"]
    failures = []
    if not handover.reset:
        failures.append("the trace shows no reset of the card by the next kernel")
    if handover.stale_writes:
        failures.append(
            f"{handover.stale_writes} receive writes through the old ring "
            "before the next kernel reset the card"
        )
    return failures
