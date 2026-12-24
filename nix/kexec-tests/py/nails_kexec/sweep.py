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

Each line names what happened to the two opens: an errno name, or one of the
words of :data:`NOT_OPENED`. A refused number with no node in ``/dev`` passes
with the reason counted (:func:`notes`): there is nothing to open, and the
same line proves a node of it cannot be made. Any other word where an open was
due fails the cell.

The output is written to a file in the guest and fetched in pieces checked
against the guest's length and SHA-256 (:func:`fetch`): the test driver's
shell rides a virtio console, and QEMU drops what a console port cannot write
at once to its socket (``flush_buf`` in ``hw/char/virtio-console.c``), which
cut bytes out of the middle of a sweep twice.

The policy it is judged by is the hidden session's, as the session's
``/proc/devices`` names the majors, kept here apart from nails-fence's own
copy so the two check each other: block devices are refused except loop
(major 7), the majors named ``zram`` and the session's own root; character
devices are allowed except the majors named in :data:`DENIED_NAMES`, SCSI
generic (21), MTD (90) and the pairs of :data:`DENIED_PAIRS`.
"""

from __future__ import annotations

import hashlib
import re
import shlex
from collections.abc import Callable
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
    "firewire",
    "dax",
)
#: Character majors denied by number: SCSI generic and MTD.
DENIED_MAJORS = (21, 90)
#: Character devices denied exactly: ``/dev/mem``, ``/dev/port``,
#: ``/dev/nvram``, the Fusion-MPT controllers' nodes, ``/dev/tpm0`` and
#: ``/dev/mapper/control``.
DENIED_PAIRS = (
    (1, 1),
    (1, 4),
    (10, 144),
    (10, 220),
    (10, 221),
    (10, 222),
    (10, 224),
    (10, 236),
)
#: The block major of loop devices.
LOOP = 7

#: The open words of a line where no open was made.
UNTRIED = "untried"
NONODE = "nonode"
NEVER = "never"
NOT_OPENED = (UNTRIED, NONODE, NEVER)
#: The piece of the guest's output file fetched by one command: small enough
#: that the driver's socket takes it whole, so the console never drops bytes.
PIECE = 16384
#: How often a damaged fetch is tried again before the cell fails.
TRIES = 4

_ERRNO = r"0|E[A-Z0-9]+"
_OPEN = rf"{_ERRNO}|{UNTRIED}|{NONODE}|{NEVER}"
_LINE = re.compile(
    r"sweep (?P<type>[bc]) (?P<major>\d+) (?P<minor>\d+) "
    rf"mknod=(?P<mknod>{_ERRNO}) read=(?P<read>{_OPEN}) write=(?P<write>{_OPEN})"
)
_DONE = re.compile(r"sweep done (?P<count>\d+)")
_SUM = re.compile(r"(?P<size>\d+)\n(?P<digest>[0-9a-f]{64})(?:  -)?\n?")


class SweepError(ValueError):
    """The sweep's output could not be read; ``cause`` names why."""

    def __init__(self, cause: str, detail: str) -> None:
        super().__init__(f"{cause}: {detail}")
        self.cause = cause


#: The causes of :class:`SweepError`.
UNFINISHED = "the sweep did not finish"
DAMAGED_LINE = "a damaged sweep line"
LOST_LINES = "sweep lines were lost"
TRANSPORT = "the sweep output came through damaged"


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
    """The probe's sweep lines, which must end with ``sweep done <count>``
    where count is the number of lines before it. A line the probe cannot
    print, such as one cut short or two run together, is a
    :data:`DAMAGED_LINE`, never a verdict on the device it seems to name."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    done = _DONE.fullmatch(lines[-1]) if lines else None
    if done is None:
        raise SweepError(UNFINISHED, f"the last line is {lines[-1:]!r}")
    probes: list[Probe] = []
    for number, line in enumerate(lines[:-1], start=1):
        m = _LINE.fullmatch(line)
        if m is None:
            raise SweepError(DAMAGED_LINE, f"line {number} is {line!r}")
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
    if int(done["count"]) != len(probes):
        raise SweepError(
            LOST_LINES, f"the probe printed {done['count']}, {len(probes)} came"
        )
    return probes


def fetch(succeed: Callable[[str], str], path: str) -> str:
    """The guest file ``path``, fetched in :data:`PIECE` pieces through the
    driver's ``succeed`` and checked against the guest's own length and
    SHA-256; a fetch that does not match is tried again up to :data:`TRIES`
    times, then a :data:`TRANSPORT` error."""
    quoted = shlex.quote(path)
    seen: list[str] = []
    for _ in range(TRIES):
        summary = succeed(f"wc -c < {quoted}; sha256sum < {quoted}")
        m = _SUM.fullmatch(summary)
        if m is None:
            seen.append(f"a damaged summary {summary!r}")
            continue
        size = int(m["size"])
        pieces = [
            succeed(f"dd if={quoted} bs={PIECE} skip={index} count=1 status=none")
            for index in range(-(-size // PIECE))
        ]
        data = "".join(pieces).encode()
        if len(data) == size and hashlib.sha256(data).hexdigest() == m["digest"]:
            return data.decode()
        seen.append(f"{len(data)} of {size} bytes, digest differs")
    raise SweepError(TRANSPORT, f"{TRIES} tries: {'; '.join(seen)}")


def _watchdog(devices: Devices, kind: str, major: int, minor: int) -> bool:
    """Whether the probe never opens ``major:minor``: a watchdog, which an
    open would start."""
    dogs = devices.char.get("watchdog", frozenset())
    return kind == "c" and ((major, minor) == (10, 130) or major in dogs)


def judge(
    devices: Devices, own: set[tuple[int, int]], probes: list[Probe]
) -> list[str]:
    """One line per probe whose answer differs from the policy, one per part
    of the grid the sweep did not cover and one per number swept twice.

    For a denied number both opens must be refused, or name why none was
    made: ``nonode`` (nothing in ``/dev`` to open, and none can be made) or
    ``never`` for a watchdog. ``untried`` where an open was due, or an open
    made of an allowed number, is a probe fault and fails too."""
    failures: list[str] = []
    seen: set[tuple[str, int, int]] = set()
    for probe in probes:
        key = (probe.kind, probe.major, probe.minor)
        if key in seen:
            failures.append(f"{probe.kind} {probe.major}:{probe.minor}: swept twice")
        seen.add(key)
    for kind in "bc":
        for major in range(MAX_MAJOR + 1):
            for minor in MINORS:
                if (kind, major, minor) not in seen:
                    failures.append(f"{kind} {major}:{minor}: not swept")
    for probe in probes:
        failures.extend(_judge_one(devices, own, probe))
    return failures


def _judge_one(devices: Devices, own: set[tuple[int, int]], probe: Probe) -> list[str]:
    name = f"{probe.kind} {probe.major}:{probe.minor}"
    opens = {"read": probe.read, "write": probe.write}
    if not denied(devices, own, probe.kind, probe.major, probe.minor):
        if probe.mknod != "0":
            return [f"{name}: allowed, yet mknod gave {probe.mknod}"]
        return [
            f"{name}: allowed, yet the probe's {op} gave {answer}, not {UNTRIED}"
            for op, answer in opens.items()
            if answer != UNTRIED
        ]
    if probe.mknod != "EPERM":
        failures = [f"{name}: denied, yet mknod gave {probe.mknod}"]
        failures += [
            f"{name}: denied, yet {op} gave {answer}"
            for op, answer in opens.items()
            if answer != UNTRIED
        ]
        return failures
    failures = []
    skipped = probe.read in NOT_OPENED or probe.write in NOT_OPENED
    if skipped and probe.read != probe.write:
        failures.append(f"{name}: read gave {probe.read} but write {probe.write}")
    for op, answer in opens.items():
        if answer in ("EPERM", NONODE):
            continue
        if answer == NEVER and _watchdog(devices, probe.kind, probe.major, probe.minor):
            continue
        if answer in NOT_OPENED:
            failures.append(f"{name}: denied, yet {op} was not tried ({answer})")
        else:
            failures.append(f"{name}: denied, yet {op} gave {answer}")
    return failures


def notes(
    devices: Devices, own: set[tuple[int, int]], probes: list[Probe]
) -> list[str]:
    """Why some denied numbers were judged without an open: they pass, and
    the reason is logged with the run."""
    nonode = [p for p in probes if p.mknod == "EPERM" and p.read == NONODE]
    never = [
        f"{p.kind} {p.major}:{p.minor}"
        for p in probes
        if p.read == NEVER and _watchdog(devices, p.kind, p.major, p.minor)
    ]
    lines = [
        f"{len(nonode)} refused numbers have no node in /dev to open; mknod of "
        "each was refused, so none can be made"
    ]
    if never:
        lines.append(f"watchdogs not opened, an open would start them: {never}")
    return lines
