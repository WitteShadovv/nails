"""The network card's handover across the kexec, from QEMU's trace.

A network card that keeps receiving after the decoy's shutdown writes each
frame it took in through the decoy's old receive ring once the next kernel's
driver turns bus mastering back on and before that driver resets the card:
a descriptor write-back and the frame's bytes, into memory the next kernel
owns. The entry lets every network function go before the kexec, so no such
write may happen. QEMU's e1000e model traces each step, and this module
counts, per kexec, the receive writes in that window:

- the next kernel's enumeration tests the card's PCI command register
  (``pci_cfg_write e1000e ... @0x4 <- ...``): with bus mastering off, it
  flips the interrupt disable bit of the value it found and writes that
  value back (:func:`_probes`);
- its driver then sets the bus master bit: the window opens;
- its first MAC reset (``e1000e_core_ctrl_sw_reset``) closes it;
- each ``e1000e_rx_written_to_guest`` in between is one stale receive write.

Only those two bits are read. The rest of the register depends on the
firmware: the decoy's kernel found 0x7 there with edk2 202608 and 0x0 with
202611. With 202611 the decoy's own start reads like the next kernel's, so
:func:`count` takes the point in the trace where the decoy was still up. The
first start after it is the next kernel's. A point taken before the decoy's
own start would count that one, so :func:`running` must hold for the lines
before it. The cell has one e1000e: a second card's lines would be read as
the same card's.

The cell runs with ``-trace`` for those events and inbound traffic during
the kexec, and fails unless the count is 0 and the window was seen; the
control run (no unbind) shows writes, so the trace and the traffic are live.

Both runs send their frames only while the card's bus mastering is off
(:func:`mastering`): from the last write that turns it off (the decoy
kernel's shutdown of the card in the control, the unbind in the entry) to
the next kernel's driver. Each such frame waits in QEMU, and the first bus
mastering writes it through whatever receive ring the card still holds.
Ungated, a frame now and then (7 of 123 runs) reached the card in the few
milliseconds after the decoy's driver had emptied its ring and before bus
mastering went off, and the control then showed no stale write. Why that
frame used up the ring is inferred, not traced: QEMU's e1000e skips a
descriptor with no buffer without consuming the frame, so one frame can
walk every emptied descriptor. No failing run was traced.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

#: The QEMU trace events the count reads.
EVENTS = (
    "pci_cfg_write",
    "e1000e_rx_descr",
    "e1000e_rx_desc_buff_write",
    "e1000e_rx_written_to_guest",
    "e1000e_core_ctrl_sw_reset",
)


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


#: The command register write of the card, its bus master bit and its
#: interrupt disable bit.
_COMMAND = re.compile(r"@0x4 <- (0x[0-9a-f]+)\b")
_MASTER = 0x4
_INTX_DISABLE = 0x400


def _writes(lines: list[str]) -> list[tuple[int, int]]:
    """The writes of the card's command register: line index and value."""
    found = ((i, _COMMAND.search(line)) for i, line in enumerate(lines) if _card(line))
    return [(i, int(m.group(1), 16) & 0xFFFF) for i, m in found if m is not None]


def _probes(writes: list[tuple[int, int]]) -> list[int]:
    """The line of each kernel's test of the register in ``writes``: a write
    that flips the interrupt disable bit alone of the value the register
    held, and the next write puts that value back, with bus mastering off
    all along. The register starts at 0. A driver that masks or unmasks the
    interrupt flips the same bit but does not flip it back at once."""
    held = [0, *(value for _, value in writes)]
    return [
        line
        for k, (line, value) in enumerate(writes[:-1])
        if value == held[k] ^ _INTX_DISABLE
        and writes[k + 1][1] == held[k]
        and not value & _MASTER
    ]


def mastering(lines: list[str]) -> bool | None:
    """Whether the card's last command register write in ``lines`` set bus
    mastering, or ``None`` when no line writes it."""
    writes = _writes(lines)
    return bool(writes[-1][1] & _MASTER) if writes else None


def running(lines: list[str]) -> bool:
    """Whether ``lines`` show a kernel's driver at work on the card: it reset
    the card, and bus mastering is on."""
    reset = any("e1000e_core_ctrl_sw_reset" in line for line in lines)
    return reset and mastering(lines) is True


def commands(lines: list[str]) -> str:
    """The values written to the card's command register, in order, for the
    log: the start of a kernel shows in them, and firmware and kernels differ
    in the bits they leave set."""
    return " ".join(f"{value:#x}" for _, value in _writes(lines))


def count(lines: list[str], decoy: int) -> Handover:
    """The handover of the first kernel the trace ``lines`` show starting the
    card after their first ``decoy`` lines, which the decoy wrote."""
    writes = _writes(lines)
    probes = [line for line in _probes(writes) if line >= decoy]
    if not probes:
        return Handover(False, False, False, 0)
    start = next(
        (i for i, value in writes if i > probes[0] and value & _MASTER),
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
