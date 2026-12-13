"""The SATA disks' last command at the session's power-off, from QEMU's trace.

A SATA disk whose power goes with no STANDBY IMMEDIATE before it counts an
unsafe shutdown in its SMART log, a record of the session. At its power-off
the hidden kernel stops each ATA disk it has bound (sd's stop, which libata
sends as STANDBY IMMEDIATE, 0xE0), the volume's disk and every decoy disk on
the same AHCI controller alike. QEMU traces each non-NCQ ATA command with
``ide_bus_exec_cmd``, naming the IDE bus (one per AHCI port) and the
command, and this module reads, per bus, the last command of the run. Each
of the cell's SATA disks must end on STANDBY IMMEDIATE.

The cell runs with ``-trace`` for that event.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

#: The QEMU trace event of one non-NCQ ATA command.
EVENTS = ("ide_bus_exec_cmd",)
#: ATA STANDBY IMMEDIATE.
STANDBY_IMMEDIATE = 0xE0

_LINE = re.compile(
    r"ide_bus_exec_cmd\b.*?bus (0x[0-9a-f]+); state 0x[0-9a-f]+; cmd 0x([0-9a-f]+)"
)


def last_commands(lines: Iterable[str]) -> dict[str, int]:
    """Each IDE bus's last ATA command in the trace ``lines``."""
    last: dict[str, int] = {}
    for line in lines:
        found = _LINE.search(line)
        if found:
            last[found.group(1)] = int(found.group(2), 16)
    return last


def judge(last: dict[str, int], disks: int) -> list[str]:
    """What is wrong with ``last``, the trace's last command per bus, for a
    run with ``disks`` SATA disks."""
    failures = []
    if len(last) < disks:
        failures.append(f"the trace shows {len(last)} SATA disks, not {disks}")
    for bus, cmd in sorted(last.items()):
        if cmd != STANDBY_IMMEDIATE:
            failures.append(
                f"the SATA disk on bus {bus} ended on command 0x{cmd:02x}, "
                "not STANDBY IMMEDIATE (0xe0)"
            )
    return failures
