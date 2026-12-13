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
#: The QEMU trace event of one SCSI command (a USB disk's, by UAS or BOT).
SCSI_EVENTS = ("scsi_req_parsed",)
#: SCSI START STOP UNIT, what sd sends a disk whose shutdown it manages.
START_STOP_UNIT = 0x1B

_SCSI = re.compile(r"scsi_req_parsed\b.*?target (\d+) lun (\d+) tag \d+ command (\d+) ")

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


def last_scsi(lines: Iterable[str]) -> dict[str, int]:
    """Each SCSI disk's (``target:lun``) last command in the trace."""
    last: dict[str, int] = {}
    for line in lines:
        found = _SCSI.search(line)
        if found:
            last[f"{found.group(1)}:{found.group(2)}"] = int(found.group(3))
    return last


def judge(
    last: dict[str, int],
    disks: int,
    want: int = STANDBY_IMMEDIATE,
    kind: str = "SATA",
) -> list[str]:
    """What is wrong with ``last``, the trace's last command per disk, for a
    run with ``disks`` such disks, each to end on ``want``."""
    failures = []
    if len(last) < disks:
        failures.append(f"the trace shows {len(last)} {kind} disks, not {disks}")
    for disk, cmd in sorted(last.items()):
        if cmd != want:
            failures.append(
                f"the {kind} disk {disk} ended on command 0x{cmd:02x}, not 0x{want:02x}"
            )
    return failures
