"""The layout constants of the kexec harness's disks (``layout.json``).

The host builds every disk from these constants (``nix/kexec-tests/disks.nix``)
and judges every run by them: the allowed extent of a run is the hidden
volume's data area computed here, never anything the guest reports. Sizes and
offsets in the file are 512-byte sectors; what this module returns is in
bytes of the drive, as QEMU's dirty bitmaps count.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

#: The file beside this package's directory that holds the constants.
LAYOUT = Path(__file__).resolve().parent.parent.parent / "layout.json"

#: What a partition, or a disk with no partition table, may hold.
CONTENTS = ("hidden", "decoy-ext4", "decoy-swap", "esp", "decoy-root")
#: The sectors GPT keeps at the end of a disk for its backup header and table.
GPT_TAIL = 33
#: Partitions start on a 1 MiB boundary.
ALIGN = 2048


@dataclass(frozen=True)
class Partition:
    """One partition, in sectors."""

    number: int
    start: int
    sectors: int
    content: str


@dataclass(frozen=True)
class Disk:
    """One disk, in sectors: its partitions, or its content when it has no
    partition table."""

    name: str
    sectors: int
    partitions: tuple[Partition, ...]
    #: The content of a disk with no partition table, "" otherwise.
    content: str = ""


@dataclass(frozen=True)
class Stack:
    """A crypt stack of the hidden volume: where its data area starts within
    the volume, in sectors, and the sector size of its encryption."""

    name: str
    offset: int
    sector_size: int
    #: The sectors after the data area that the stack keeps for itself (a
    #: VeraCrypt volume's backup headers), 0 for none.
    tail: int = 0
    #: How many crypt layers the stack has.
    layers: int = 1


@dataclass(frozen=True)
class Extent:
    """A byte range of a drive."""

    offset: int
    length: int

    @property
    def end(self) -> int:
        return self.offset + self.length


@dataclass(frozen=True)
class Layout:
    sector: int
    disks: dict[str, Disk]
    stacks: dict[str, Stack]

    def hidden_range(self, disk: str) -> tuple[int, int, int]:
        """The hidden volume's range on ``disk``: its partition number (0 on
        a disk with no partition table), first sector and length."""
        found = self.disks[disk]
        if found.content == "hidden":
            return 0, 0, found.sectors
        (part,) = [p for p in found.partitions if p.content == "hidden"]
        return part.number, part.start, part.sectors

    def data_area(self, disk: str, stack: str) -> Extent:
        """The hidden volume's data area on ``disk`` under ``stack``: the
        allowed extent of a run, in bytes of the drive."""
        _, start, sectors = self.hidden_range(disk)
        offset = self.stacks[stack].offset
        tail = self.stacks[stack].tail
        return Extent(
            (start + offset) * self.sector, (sectors - offset - tail) * self.sector
        )

    def breach_sectors(self, disk: str, stack: str) -> tuple[int, int]:
        """The byte offsets of the two sectors the breach phase writes: the
        last one before the data area and the first one after it."""
        area = self.data_area(disk, stack)
        return area.offset - self.sector, area.end


def _int(value: Any, what: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"{what} is not a whole number: {value!r}")
    return value


def parse(payload: Any) -> Layout:
    """The layout in the parsed JSON ``payload``, checked (:func:`check`)."""
    if not isinstance(payload, dict):
        raise ValueError("the layout is not a JSON object")
    sector = _int(payload.get("sector"), "sector")
    disks: dict[str, Disk] = {}
    for name, raw in dict(payload.get("disks") or {}).items():
        table = raw.get("table")
        parts = tuple(
            Partition(
                _int(p.get("number"), f"{name}: number"),
                _int(p.get("start"), f"{name}: start"),
                _int(p.get("sectors"), f"{name}: sectors"),
                str(p.get("content")),
            )
            for p in raw.get("partitions") or []
        )
        if table == "gpt":
            disks[name] = Disk(name, _int(raw.get("sectors"), name), parts)
        elif table == "none" and not parts:
            content = str(raw.get("content"))
            disks[name] = Disk(name, _int(raw.get("sectors"), name), (), content)
        else:
            raise ValueError(f"{name}: an unknown partition table {table!r}")
    stacks = {
        name: Stack(
            name,
            _int(raw.get("offset"), f"{name}: offset"),
            _int(raw.get("sector_size"), f"{name}: sector_size"),
            _int(raw.get("tail", 0), f"{name}: tail"),
            _int(raw.get("layers", 1), f"{name}: layers"),
        )
        for name, raw in dict(payload.get("stacks") or {}).items()
    }
    layout = Layout(sector, disks, stacks)
    check(layout)
    return layout


def check(layout: Layout) -> None:
    """Raise ``ValueError`` unless every disk's partitions are aligned,
    ordered, apart and inside the disk with room for GPT's backup, every
    content is known, a disk holds at most one hidden volume, and every
    stack's data area is whole sectors of its encryption on every disk."""
    if layout.sector != 512:
        raise ValueError("the sector is 512 bytes")
    for disk in layout.disks.values():
        if disk.content:
            if disk.content not in CONTENTS:
                raise ValueError(f"{disk.name}: an unknown content {disk.content!r}")
            continue
        end = ALIGN
        numbers = [p.number for p in disk.partitions]
        if numbers != list(range(1, len(numbers) + 1)):
            raise ValueError(f"{disk.name}: partitions are not numbered 1, 2, ...")
        for part in disk.partitions:
            if part.content not in CONTENTS:
                raise ValueError(f"{disk.name}: an unknown content {part.content!r}")
            if part.start % ALIGN or part.sectors % ALIGN or part.sectors == 0:
                raise ValueError(f"{disk.name}: partition {part.number} is unaligned")
            if part.start < end:
                raise ValueError(f"{disk.name}: partition {part.number} overlaps")
            end = part.start + part.sectors
        if end > disk.sectors - GPT_TAIL:
            raise ValueError(f"{disk.name}: the partitions leave no room for GPT")
        if [p.content for p in disk.partitions].count("hidden") > 1:
            raise ValueError(f"{disk.name}: two hidden volumes")
    for name, disk in layout.disks.items():
        if disk.content != "hidden" and not any(
            p.content == "hidden" for p in disk.partitions
        ):
            continue
        _, _, sectors = layout.hidden_range(name)
        for stack in layout.stacks.values():
            unit = stack.sector_size // layout.sector
            if stack.sector_size % layout.sector or stack.offset % unit:
                raise ValueError(f"{stack.name}: its offset is not whole sectors")
            area = sectors - stack.offset - stack.tail
            if area % unit or stack.tail % unit or area <= 0:
                raise ValueError(f"{stack.name} on {name}: no whole data area")


def load(path: Path = LAYOUT) -> Layout:
    """The layout in ``path``."""
    return parse(json.loads(path.read_text(encoding="utf-8")))
