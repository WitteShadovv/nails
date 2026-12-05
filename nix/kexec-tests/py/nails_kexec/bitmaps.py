"""The dirty bitmaps of a kexec run: one window over every writable drive.

A window opens before the guest's first instruction and ends at its
power-off. A qcow2 drive gets a persistent bitmap offline, with ``qemu-img
bitmap --add``, before QEMU starts: QEMU loads it when it opens the image and
records every write, write-zeroes and passed-on discard from then on, with no
QMP command before the first instruction. A raw drive cannot hold a
persistent bitmap, so a run with one starts QEMU paused (``-S``) and adds the
bitmap over QMP before ``cont``. :meth:`Window.prepare` and
:meth:`Window.start` choose between the two by each drive's format, so a cell
names its drives and nothing else.

Every bitmap has a granularity of 512 bytes, one guest sector. While QEMU
runs, each qcow2 bitmap must show the flag ``in-use``, QEMU's own mark that
it loaded the bitmap: a drive opened with ``snapshot=on`` keeps the flag off
and records nothing, and that is an oracle error. Every judged drive is
opened with ``discard=unmap``, or a guest discard would never reach its
bitmap. :meth:`Window.cut` starts a new phase on every drive at once. At the
end QEMU pauses at the guest's power-off (``-action shutdown=pause``), and
:meth:`Window.finish` reads every bitmap through QEMU's own NBD server with
the block-write oracle's reader, before QEMU exits.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from nails_e2e import blockwrites

#: One guest sector.
GRANULARITY = blockwrites.GRANULARITY
#: What every line of the strict oracle starts with (ci/e2e/run.py keys on it).
MARK = "kexec oracle"
#: The line printed before the first bitmap goes on any drive: a run whose
#: log lacks it opened no window, and only such a run may be retried.
WINDOW_OPENED = f"{MARK}: window opened"
#: The name of the first phase's bitmap on every drive.
FIRST = "kexec-strict"
#: How long the harness waits for QEMU to pause at the guest's power-off.
POWER_OFF_WAIT = 600.0


class Qmp(Protocol):
    """What the window needs of a QMP connection."""

    def send(self, command: str, args: dict[str, Any] | None = None) -> Any:
        """The ``return`` of ``command``; raises on a QMP error."""

    def events(self) -> list[dict[str, Any]]:
        """The events received since the last call."""


Runner = Callable[[list[str]], str]


def run(argv: list[str]) -> str:
    """Run a host tool; its standard output, or ``CalledProcessError``."""
    return subprocess.run(argv, check=True, capture_output=True, text=True).stdout


@dataclass(frozen=True)
class Image:
    """A writable drive the harness made for a run."""

    #: The ``id`` of its ``-drive`` (the device ``query-block`` names).
    drive: str
    path: Path
    #: ``qcow2`` or ``raw``.
    fmt: str


@dataclass
class Phase:
    name: str
    bitmap: str


@dataclass
class Reads:
    """What a window found: the dirty byte ranges of every drive in every
    phase, how the guest ended, the unmap counters around the window, and the
    errors met on the way. A phase a drive could not be read in is absent."""

    drives: list[str] = field(default_factory=list)
    phases: list[str] = field(default_factory=list)
    ranges: dict[tuple[str, str], list[blockwrites.Range]] = field(default_factory=dict)
    #: QEMU's SHUTDOWN reason, "panic" for a kernel panic the harness saw on
    #: the console, or ``None``.
    end: str | None = None
    #: ``(unmap_operations, unmap_bytes)`` of every drive at the window's
    #: start and at its end.
    unmaps_before: dict[str, tuple[int, int]] = field(default_factory=dict)
    unmaps_after: dict[str, tuple[int, int]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


def offline_bitmaps(text: str) -> dict[str, list[str]]:
    """Each persistent bitmap's flags, by name, in ``qemu-img info
    --output=json`` output."""
    info = json.loads(text)
    found = info.get("format-specific", {}).get("data", {}).get("bitmaps") or []
    return {str(b.get("name")): [str(f) for f in b.get("flags") or []] for b in found}


def unmaps(stats: list[dict[str, Any]]) -> dict[str, tuple[int, int]]:
    """``(unmap_operations, unmap_bytes)`` of every drive in a
    ``query-blockstats`` reply, by device (its node name where it has none).
    A drive whose entry lacks either counter is left out, which the verdict
    takes for an oracle error: a missing counter never reads as 0."""
    found: dict[str, tuple[int, int]] = {}
    for entry in stats:
        name = str(entry.get("device") or entry.get("node-name") or "")
        counters = entry.get("stats") or {}
        if not name or not {"unmap_operations", "unmap_bytes"} <= set(counters):
            continue
        found[name] = (
            int(counters["unmap_operations"]),
            int(counters["unmap_bytes"]),
        )
    return found


def writable(blocks: list[dict[str, Any]]) -> list[blockwrites.Drive]:
    """Every writable drive of a ``query-block`` reply. The hidden set is
    empty: no drive is the hidden volume's by its serial or its file name,
    so ``empty<N>.qcow2`` and the hidden volume's own drive are judged like
    every other."""
    judged, other = blockwrites.drives(blocks, None, set())
    if other:
        raise RuntimeError("the oracle core set drives aside with no hidden set")
    return judged


def recording(
    blocks: list[dict[str, Any]], drive: blockwrites.Drive, name: str
) -> bool:
    """Whether ``query-block`` lists the bitmap ``name`` of ``drive`` as
    recording."""
    for block in blocks:
        inserted = block.get("inserted") or {}
        if inserted.get("node-name") != drive.node and block.get("device") != (
            drive.device
        ):
            continue
        listed = list(inserted.get("dirty-bitmaps") or []) + list(
            block.get("dirty-bitmaps") or []
        )
        for bitmap in listed:
            if bitmap.get("name") == name:
                return bool(bitmap.get("recording"))
    return False


def _name(drive: blockwrites.Drive) -> str:
    return drive.device or drive.node


class Window:
    """The dirty bitmaps of one run of one QEMU."""

    def __init__(
        self,
        qemu_img: str,
        log: Callable[[str], None],
        runner: Runner = run,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.qemu_img = qemu_img
        self.log = log
        self.runner = runner
        self.clock = clock
        self.sleep = sleep
        self.images: dict[str, Image] = {}
        self.tracked: list[blockwrites.Drive] = []
        self.phases: list[Phase] = []
        self.reads = Reads()
        self.serial = 0

    def say(self, text: str) -> None:
        self.log(f"{MARK}: {text}")

    def error(self, text: str) -> None:
        self.reads.errors.append(text)
        self.say(f"error: {text}")

    # Before QEMU starts.

    def prepare(self, images: Iterable[Image], first: str = "strict") -> bool:
        """Put the first phase's bitmap on every qcow2 image, offline; the
        phase is ``first`` (a flow cell's starts with the decoy's own boot).
        Returns whether QEMU must start paused (``-S``) for a raw drive's
        bitmap."""
        self.images = {image.drive: image for image in images}
        # Printed first, so a run that fails from here on is never retried.
        self.log(f"{WINDOW_OPENED} on " + ", ".join(sorted(self.images)))
        self.phases = [Phase(first, FIRST)]
        paused = False
        for image in self.images.values():
            if image.fmt == "qcow2":
                self.runner(
                    [
                        self.qemu_img,
                        "bitmap",
                        "--add",
                        "--enable",
                        "-g",
                        str(GRANULARITY),
                        str(image.path),
                        FIRST,
                    ]
                )
            elif image.fmt == "raw":
                paused = True
            else:
                raise ValueError(f"{image.drive}: no bitmap for format {image.fmt}")
        return paused

    # Once QEMU's QMP answers.

    def start(self, qmp: Qmp) -> None:
        """Check that every writable drive QEMU lists records from its open,
        add the bitmaps of raw drives while QEMU still waits at prelaunch,
        take the unmap counters, and let a paused QEMU run."""
        status = (qmp.send("query-status") or {}).get("status")
        blocks = qmp.send("query-block") or []
        self.tracked = writable(blocks)
        names = sorted(_name(d) for d in self.tracked)
        self.reads.drives = names
        if names != sorted(self.images):
            raise RuntimeError(
                f"QEMU lists the writable drives {names}, the harness made "
                f"{sorted(self.images)}"
            )
        raw = [d for d in self.tracked if self.images[_name(d)].fmt == "raw"]
        if raw:
            if status != "prelaunch":
                raise RuntimeError(f"a raw drive, and QEMU is {status}, not paused")
            actions = [
                {
                    "type": "block-dirty-bitmap-add",
                    "data": {"node": d.node, "name": FIRST, "granularity": GRANULARITY},
                }
                for d in raw
            ]
            qmp.send("transaction", {"actions": actions})
            blocks = qmp.send("query-block") or []
        for drive in self.tracked:
            image = self.images[_name(drive)]
            if not recording(blocks, drive, FIRST):
                raise RuntimeError(f"{_name(drive)}: QEMU lists no recording {FIRST}")
            if image.fmt == "raw":
                if blockwrites.bitmap_count(blocks, drive, FIRST) != 0:
                    raise RuntimeError(f"{_name(drive)}: its new bitmap is not empty")
                continue
            info = [self.qemu_img, "info", "-U", "--output=json", str(image.path)]
            flags = offline_bitmaps(self.runner(info)).get(FIRST, [])
            if "in-use" not in flags:
                raise RuntimeError(
                    f"{_name(drive)}: QEMU did not load its bitmap (flags {flags}); "
                    "a snapshot drive or a backing file records nothing"
                )
        self.reads.unmaps_before = unmaps(qmp.send("query-blockstats") or [])
        if status == "prelaunch":
            qmp.send("cont")
        self.say("every writable drive records: " + ", ".join(names))

    def cut(self, qmp: Qmp, phase: str) -> None:
        """End the current phase on every drive and start ``phase``, in one
        transaction."""
        self.serial += 1
        bitmap = f"kexec-{self.serial}"
        actions = [
            {
                "type": "block-dirty-bitmap-disable",
                "data": {"node": d.node, "name": self.phases[-1].bitmap},
            }
            for d in self.tracked
        ] + [
            {
                "type": "block-dirty-bitmap-add",
                "data": {"node": d.node, "name": bitmap, "granularity": GRANULARITY},
            }
            for d in self.tracked
        ]
        qmp.send("transaction", {"actions": actions})
        self.phases.append(Phase(phase, bitmap))
        self.say(f"phase {phase} starts")

    # At the end.

    def wait_for_power_off(self, qmp: Qmp, timeout: float = POWER_OFF_WAIT) -> None:
        """Wait until QEMU paused at the guest's power-off, and record why it
        shut down (QEMU's SHUTDOWN event)."""
        deadline = self.clock() + timeout
        while True:
            status = (qmp.send("query-status") or {}).get("status")
            for event in qmp.events():
                if event.get("event") == "SHUTDOWN":
                    self.reads.end = str((event.get("data") or {}).get("reason"))
            if status == "shutdown":
                break
            if self.clock() > deadline:
                raise TimeoutError(f"QEMU did not pause at a power-off in {timeout} s")
            self.sleep(0.2)
        if self.reads.end is None:
            self.error("QEMU paused at a power-off without a SHUTDOWN event")

    def stop_at_panic(self, qmp: Qmp) -> None:
        """At a kernel panic the harness saw on the console: the guest halts
        under ``panic=0`` and never powers off, so stop QEMU to read it."""
        qmp.send("stop")
        self.reads.end = "panic"

    def closed(self) -> None:
        """Once QEMU exited: the first phase's bitmap of every qcow2 drive
        must be stored back, without the flag ``in-use``. A bitmap left
        ``in-use`` was not stored (QEMU was killed), and QEMU will never
        trust it again. :meth:`finish` disabled it, so ``auto`` is gone too."""
        for image in self.images.values():
            if image.fmt != "qcow2":
                continue
            info = [self.qemu_img, "info", "--output=json", str(image.path)]
            try:
                flags = offline_bitmaps(self.runner(info)).get(FIRST)
            except Exception as e:  # noqa: BLE001 - every failure is an oracle error
                self.error(f"{image.drive}: its bitmaps could not be read: {e}")
                continue
            if flags is None or "in-use" in flags:
                self.error(
                    f"{image.drive}: bitmap {FIRST} was not stored back clean "
                    f"(flags {flags})"
                )

    def finish(self, qmp: Qmp) -> Reads:
        """Read every bitmap of every phase, and the unmap counters, while
        QEMU holds the drives. Every failure is an oracle error."""
        reads = self.reads
        reads.phases = [p.name for p in self.phases]
        try:
            reads.unmaps_after = unmaps(qmp.send("query-blockstats") or [])
            actions = [
                {
                    "type": "block-dirty-bitmap-disable",
                    "data": {"node": d.node, "name": self.phases[-1].bitmap},
                }
                for d in self.tracked
            ]
            qmp.send("transaction", {"actions": actions})
            blocks = qmp.send("query-block") or []
            with tempfile.TemporaryDirectory(prefix="kx") as tmp:
                sock = os.path.join(tmp, "s")
                qmp.send(
                    "nbd-server-start",
                    {"addr": {"type": "unix", "data": {"path": sock}}},
                )
                try:
                    for phase in self.phases:
                        for drive in self.tracked:
                            key = (_name(drive), phase.name)
                            reads.ranges[key] = self._read(
                                qmp, sock, blocks, drive, phase
                            )
                finally:
                    qmp.send("nbd-server-stop")
        except Exception as e:  # noqa: BLE001 - every failure is an oracle error
            self.error(f"the window could not be read: {e}")
        return reads

    def _read(
        self,
        qmp: Qmp,
        sock: str,
        blocks: list[dict[str, Any]],
        drive: blockwrites.Drive,
        phase: Phase,
    ) -> list[blockwrites.Range]:
        count = blockwrites.bitmap_count(blocks, drive, phase.bitmap)
        if count is None:
            raise RuntimeError(f"{_name(drive)}: bitmap {phase.bitmap} is gone")
        if count == 0:
            return []
        self.serial += 1
        export = f"kx{self.serial}"
        qmp.send(
            "block-export-add",
            {
                "type": "nbd",
                "id": export,
                "node-name": drive.node,
                "name": export,
                "writable": False,
                "bitmaps": [phase.bitmap],
            },
        )
        try:
            opts = f"driver=nbd,server.type=unix,server.path={sock},export={export}"
            entries = json.loads(
                self.runner(
                    [
                        self.qemu_img,
                        "map",
                        "--output=json",
                        "--image-opts",
                        f"{opts},x-dirty-bitmap=qemu:dirty-bitmap:{phase.bitmap}",
                    ]
                )
            )
            return blockwrites.dirty_ranges(entries, count)
        finally:
            qmp.send("block-export-del", {"id": export, "mode": "hard"})


@dataclass
class DriverQmp:
    """The NixOS test driver's QMP session of a machine, as :class:`Qmp`."""

    machine: Any

    def send(self, command: str, args: dict[str, Any] | None = None) -> Any:
        client = self.machine.qmp_client
        if client is None:
            raise RuntimeError("the machine has no QMP client")
        return client.send(command, args or {}).get("return")

    def events(self) -> list[dict[str, Any]]:
        client = self.machine.qmp_client
        found: list[dict[str, Any]] = []
        while client is not None and not client.pending_events.empty():
            found.append(client.pending_events.get_nowait())
        return found
