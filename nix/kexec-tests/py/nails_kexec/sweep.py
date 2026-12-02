"""The device-number sweep, judged on the host.

In the hidden session the probe (``kexec-probe sweep``) makes a node in a
tmpfs for every block and character major from 0 to :data:`MAX_MAJOR` with
each minor of :data:`MINORS`, and for every node in ``/dev`` besides, and
prints whether ``mknod`` passed. Where the device program refused the
number and ``/dev`` has a node of it, it also opens that node for reading and
for writing, which must be refused too. Nothing is opened for a number the
program allows, so no driver's open runs: a watchdog that starts on open, or
a hibernation image node that refuses itself, cannot blur the program's
answer.

The policy it is judged by is the hidden session's, as the session's
``/proc/devices`` names the majors, kept here apart from nails-fence's own
copy so the two check each other: block devices are refused except loop
(major 7), the majors named ``zram`` and the session's own root; character
devices are allowed except the majors named in :data:`DENIED_NAMES`, SCSI
generic (21), MTD (90) and the pairs of :data:`DENIED_PAIRS`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

#: The highest major the sweep takes.
MAX_MAJOR = 511
#: The minors the sweep takes of every major.
MINORS = (0, 1, 255, 256, (1 << 20) - 1)
#: The character devices denied by name in ``/proc/devices``.
DENIED_NAMES = (
    "sg",
    "bsg",
    "nvme",
    "nvme-generic",
    "tpm",
    "mtd",
    "vfio",
    "vfio-dev",
    "uio",
    "rpmb",
)
#: Character majors denied by number: SCSI generic and MTD.
DENIED_MAJORS = (21, 90)
#: Character devices denied exactly: ``/dev/mem``, ``/dev/port``,
#: ``/dev/nvram``, ``/dev/tpm0`` and ``/dev/mapper/control``.
DENIED_PAIRS = ((1, 1), (1, 4), (10, 144), (10, 224), (10, 236))
#: The block major of loop devices.
LOOP = 7

_LINE = re.compile(
    r"^sweep (?P<type>[bc]) (?P<major>\d+) (?P<minor>\d+) "
    r"mknod=(?P<mknod>\S+) read=(?P<read>\S+) write=(?P<write>\S+)$"
)


@dataclass(frozen=True)
class Devices:
    """``/proc/devices``: the majors of each name, per section."""

    block: dict[str, frozenset[int]]
    char: dict[str, frozenset[int]]


def parse_devices(text: str) -> Devices:
    """Both sections of ``/proc/devices``; a missing section or a line that
    is not ``<major> <name>`` is an error."""
    sections: dict[str, dict[str, set[int]]] = {}
    current: dict[str, set[int]] | None = None
    for line in text.splitlines():
        if not line.strip():
            continue
        if line in ("Character devices:", "Block devices:"):
            current = sections.setdefault(line, {})
            continue
        m = re.fullmatch(r"\s*(\d+) (\S+)", line)
        if m is None or current is None:
            raise ValueError(f"/proc/devices: a bad line {line!r}")
        current.setdefault(m.group(2), set()).add(int(m.group(1)))
    if set(sections) != {"Character devices:", "Block devices:"}:
        raise ValueError("/proc/devices: a section is missing")

    def frozen(section: dict[str, set[int]]) -> dict[str, frozenset[int]]:
        return {name: frozenset(majors) for name, majors in section.items()}

    return Devices(
        block=frozen(sections["Block devices:"]),
        char=frozen(sections["Character devices:"]),
    )


def denied(
    devices: Devices, own: set[tuple[int, int]], kind: str, major: int, minor: int
) -> bool:
    """Whether the hidden session's policy refuses ``major:minor`` of
    ``kind`` (``b`` or ``c``); ``own`` are the session root's numbers."""
    if kind == "b":
        allowed = major == LOOP or major in devices.block.get("zram", frozenset())
        return not (allowed or (major, minor) in own)
    named = {m for name in DENIED_NAMES for m in devices.char.get(name, frozenset())}
    return major in named or major in DENIED_MAJORS or (major, minor) in DENIED_PAIRS


@dataclass(frozen=True)
class Probe:
    kind: str
    major: int
    minor: int
    mknod: str
    read: str
    write: str


def parse_sweep(text: str) -> list[Probe]:
    """The probe's sweep lines, which must end with ``sweep done``."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines or lines[-1] != "sweep done":
        raise ValueError("the sweep did not finish")
    probes: list[Probe] = []
    for line in lines[:-1]:
        m = _LINE.match(line)
        if m is None:
            raise ValueError(f"a bad sweep line {line!r}")
        probes.append(
            Probe(
                m["type"],
                int(m["major"]),
                int(m["minor"]),
                m["mknod"],
                m["read"],
                m["write"],
            )
        )
    return probes


def judge(
    devices: Devices, own: set[tuple[int, int]], probes: list[Probe]
) -> list[str]:
    """One line per probe whose answer differs from the policy, and one per
    part of the grid the sweep did not cover."""
    failures: list[str] = []
    seen = {(p.kind, p.major, p.minor) for p in probes}
    for kind in "bc":
        for major in range(MAX_MAJOR + 1):
            for minor in MINORS:
                if (kind, major, minor) not in seen:
                    failures.append(f"{kind} {major}:{minor}: not swept")
    for probe in probes:
        name = f"{probe.kind} {probe.major}:{probe.minor}"
        if denied(devices, own, probe.kind, probe.major, probe.minor):
            if probe.mknod != "EPERM":
                failures.append(f"{name}: denied, yet mknod gave {probe.mknod}")
            for op in ("read", "write"):
                answer = getattr(probe, op)
                if answer not in ("-", "EPERM"):
                    failures.append(f"{name}: denied, yet {op} gave {answer}")
        elif probe.mknod != "0":
            failures.append(f"{name}: allowed, yet mknod gave {probe.mknod}")
    return failures
