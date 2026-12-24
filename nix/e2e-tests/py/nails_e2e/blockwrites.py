"""The core of the block-write oracle: which sectors of a drive a guest wrote,
and what each held.

QEMU dirty bitmaps (granularity 512 bytes) on a run's drives record each write
and write-zeroes the guest makes, and each discard a drive with
``discard=unmap`` passes on. They live in QEMU, on the host, where nothing in
the guest can reach them. This module reads what QEMU and ``qemu-img`` say of
them: the drives (:func:`drives`), a bitmap's sectors (:func:`dirty_ranges`),
the arithmetic on sector ranges, and, on ext4, what each range holds
(:func:`describe`). The kexec harness (``nix/kexec-tests/py``) opens the
windows and judges what it finds.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from typing import Any

#: The bitmaps' granularity: one guest sector.
GRANULARITY = 512
#: A verdict that fails the test.
STRICT = "strict"

#: The most blocks of one range the report names a writer for.
ATTRIBUTE_LIMIT = 64


@dataclass(frozen=True)
class Drive:
    """A drive as ``query-block`` lists it."""

    device: str
    node: str
    file: str
    #: The serial of the device the drive backs, "" where it has none.
    serial: str = ""


def drives(
    blocks: list[dict[str, Any]],
    serials: dict[str, str] | None = None,
    hidden: set[str] | None = None,
) -> tuple[list[Drive], list[Drive]]:
    """The writable drives of a ``query-block`` reply, each with its serial
    from ``serials`` (by device): the decoy drives, then the others. With
    ``hidden``, the serials of the drives the hidden volume lies on, the
    others are those drives; without it, the extra disks
    (``empty<N>.qcow2``)."""
    decoy: list[Drive] = []
    other: list[Drive] = []
    for block in blocks:
        inserted = block.get("inserted")
        if not inserted or inserted.get("ro"):
            continue
        device = str(block.get("device") or block.get("qdev") or "")
        drive = Drive(
            device=device,
            node=str(inserted.get("node-name", "")),
            file=str(inserted.get("file", "")),
            serial=(serials or {}).get(device, ""),
        )
        name = os.path.basename(_backing_file(inserted))
        if hidden is not None:
            is_other = bool(drive.serial) and drive.serial in hidden
        else:
            is_other = re.fullmatch(r"empty\d+\.qcow2", name) is not None
        if is_other:
            other.append(drive)
        else:
            decoy.append(drive)
    return decoy, other


def _backing_file(inserted: dict[str, Any]) -> str:
    """The image a drive was started with: below ``-snapshot``'s temporary
    overlay, its backing file."""
    image = inserted.get("image") or {}
    while image.get("backing-image"):
        image = image["backing-image"]
    return str(image.get("filename") or inserted.get("file", ""))


def bitmap_count(blocks: list[dict[str, Any]], drive: Drive, name: str) -> int | None:
    """The dirty byte count of bitmap ``name`` on ``drive``, from a
    ``query-block`` reply; ``None`` when it is not listed."""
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
                return int(bitmap.get("count", 0))
    return None


Range = tuple[int, int]


def dirty_ranges(entries: list[dict[str, Any]], count: int) -> list[Range]:
    """The dirty byte ranges ``(offset, length)`` in a ``qemu-img map`` over an
    NBD export with ``x-dirty-bitmap``, given the bitmap's dirty ``count``.

    The NBD client reports the bitmap through the allocation flags, where a
    dirty area reads as a hole (``"data": false``). Which reading holds is
    settled against the count QEMU reports for the bitmap: the one whose total
    matches it. Raises when neither does.
    """
    holes = merge(
        [(e["start"], e["length"]) for e in entries if not e.get("data", False)]
    )
    data = merge([(e["start"], e["length"]) for e in entries if e.get("data", False)])
    for candidate in (holes, data):
        if total(candidate) == count:
            return candidate
    raise ValueError(
        f"the map shows {total(holes)} or {total(data)} dirty bytes, the bitmap {count}"
    )


def merge(ranges: list[Range]) -> list[Range]:
    """``ranges`` sorted, with touching and overlapping ones joined."""
    out: list[Range] = []
    for start, length in sorted(r for r in ranges if r[1] > 0):
        if out and start <= out[-1][0] + out[-1][1]:
            end = max(out[-1][0] + out[-1][1], start + length)
            out[-1] = (out[-1][0], end - out[-1][0])
        else:
            out.append((start, length))
    return out


def total(ranges: list[Range]) -> int:
    """The bytes ``ranges`` cover."""
    return sum(length for _, length in ranges)


def outside(ranges: list[Range], allowed: list[Range]) -> list[Range]:
    """The parts of ``ranges`` outside every range of ``allowed``."""
    out: list[Range] = []
    allowed = merge(allowed)
    for start, length in merge(ranges):
        cursor, end = start, start + length
        for a_start, a_length in allowed:
            a_end = a_start + a_length
            if a_end <= cursor or a_start >= end:
                continue
            if a_start > cursor:
                out.append((cursor, a_start - cursor))
            cursor = max(cursor, a_end)
        if cursor < end:
            out.append((cursor, end - cursor))
    return out


def sector_text(ranges: list[Range], limit: int = 40) -> str:
    """``ranges`` as inclusive 512-byte sector ranges, at most ``limit``."""
    parts = []
    for start, length in ranges[:limit]:
        first = start // 512
        last = (start + length - 1) // 512
        parts.append(f"{first}" if first == last else f"{first}-{last}")
    more = len(ranges) - limit
    return ", ".join(parts) + (f" and {more} more" if more > 0 else "")


# --- What a range holds, on ext4 --------------------------------------------


@dataclass
class Ext4Layout:
    """What ``debugfs stats`` says of an ext4 filesystem's layout."""

    block_size: int
    inodes_per_group: int
    inode_size: int
    #: (first block, last block, what it is) of every metadata area.
    areas: list[tuple[int, int, str]] = field(default_factory=list)
    #: (first block of the inode table, its group).
    tables: list[tuple[int, int, int]] = field(default_factory=list)


def _backup_groups(groups: int) -> list[int]:
    """The groups that hold a superblock copy under ``sparse_super``: 0, 1
    and the powers of 3, 5 and 7."""
    found = {0, 1}
    for base in (3, 5, 7):
        power = base
        while power < groups:
            found.add(power)
            power *= base
    return sorted(g for g in found if g < groups)


def parse_stats(text: str) -> Ext4Layout | None:
    """The layout in ``debugfs -R stats`` output, ``None`` when it shows
    none. The superblock copies and group descriptors are placed as
    ``sparse_super`` places them."""

    def header(name: str) -> int | None:
        m = re.search(rf"^{re.escape(name)}:\s+(\d+)", text, re.MULTILINE)
        return int(m.group(1)) if m else None

    block_size = header("Block size")
    per_group = header("Inodes per group")
    inode_size = header("Inode size")
    if not block_size or not per_group or not inode_size:
        return None
    layout = Ext4Layout(block_size, per_group, inode_size)
    first = header("First block") or 0
    blocks_per_group = header("Blocks per group") or 0
    table_blocks = header("Inode blocks per group") or 1
    reserved = header("Reserved GDT blocks") or 0
    desc_size = header("Group descriptor size") or 32
    groups = 0
    for m in re.finditer(
        r"Group\s+(\d+): block bitmap at (\d+), inode bitmap at (\d+), "
        r"inode table at (\d+)",
        text,
    ):
        group = int(m.group(1))
        groups = max(groups, group + 1)
        for at, what in ((int(m.group(2)), "block"), (int(m.group(3)), "inode")):
            layout.areas.append((at, at, f"{what} bitmap of group {group}"))
        table = int(m.group(4))
        layout.tables.append((table, table + table_blocks - 1, group))
    if blocks_per_group:
        gdt = -(-groups * desc_size // block_size)
        for group in _backup_groups(groups):
            start = group * blocks_per_group + first
            layout.areas.append((start, start, f"superblock of group {group}"))
            if gdt + reserved:
                last = start + gdt + reserved
                what = f"group descriptors of group {group}"
                layout.areas.append((start + 1, last, what))
    return layout


@dataclass
class BlockKind:
    """What one filesystem block is: a named metadata area, an inode-table
    block (with the inodes it holds), or neither (a data or journal block,
    for ``icheck``)."""

    area: str | None = None
    inodes: tuple[int, int] | None = None


def classify(layout: Ext4Layout, block: int) -> BlockKind:
    """What ``block`` holds by ``layout``."""
    if block == 0:
        return BlockKind(area="superblock of group 0")
    for first, last, what in layout.areas:
        if first <= block <= last:
            return BlockKind(area=what)
    for first, last, group in layout.tables:
        if first <= block <= last:
            per_block = layout.block_size // layout.inode_size
            first_inode = group * layout.inodes_per_group + (block - first) * (
                per_block
            )
            return BlockKind(inodes=(first_inode + 1, first_inode + per_block))
    return BlockKind()


def parse_icheck(text: str) -> dict[int, int | None]:
    """Block to inode from ``debugfs icheck`` output (``None``: no inode)."""
    found: dict[int, int | None] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].isdigit():
            found[int(parts[0])] = int(parts[1]) if parts[1].isdigit() else None
    return found


def parse_ncheck(text: str) -> dict[int, str]:
    """Inode to path from ``debugfs ncheck`` output."""
    found: dict[int, str] = {}
    for line in text.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            found.setdefault(int(parts[0]), re.sub(r"^/+", "/", parts[1].strip()))
    return found


#: Inodes ext4 reserves, by number.
RESERVED_INODES = {
    1: "bad blocks inode",
    2: "/",
    5: "boot loader inode",
    7: "reserved GDT inode",
    8: "the journal",
    11: "lost+found",
}


_DATA = re.compile(r"data of inode \d+ \(([^)]*)\)")
_AREA = re.compile(
    r"(superblock|group descriptors|reserved GDT blocks|block bitmap|inode bitmap)"
    r" of group \d+"
)
_EXT4 = re.compile(
    r"^sectors [^:]+: (?P<part>[^,]+), ext4 blocks [0-9-]+(?: \(first blocks\))?: "
    r"(?P<desc>.*)$"
)
_NOT_EXT4 = re.compile(r"^sectors [^:]+: (?P<part>[^,]+), not ext4")


def items_of(writers: list[str]) -> set[str]:
    """What the writer lines of :func:`describe` name, comparable from one
    window to another: each written file by its path and each ext4 metadata
    area by its class (``superblock``, ``journal``, ``inode table``, ``free
    blocks``...), each with its partition; a range not told is
    ``unattributed``."""
    items: set[str] = set()
    for line in writers:
        line = line.strip()
        if "outside every partition" in line:
            items.add("outside every partition")
            continue
        m = _NOT_EXT4.match(line)
        if m:
            items.add(f"{m['part']}: not ext4")
            continue
        m = _EXT4.match(line)
        if not m:
            items.add("unattributed")
            continue
        part, desc = m["part"], m["desc"]
        for path in _DATA.findall(desc):
            name = {"the journal": "journal", "no name": "an unlinked inode"}.get(
                path, path
            )
            items.add(f"{part}: {re.sub(r'^/+', '/', name)}")
        for area in _AREA.findall(desc):
            items.add(f"{part}: {area}")
        if "inode table slots" in desc:
            items.add(f"{part}: inode table")
        if "free blocks" in desc:
            items.add(f"{part}: free blocks")
        if desc == "nothing told":
            items.add("unattributed")
    return items


def _run(argv: list[str]) -> str:
    return subprocess.run(argv, check=True, capture_output=True, text=True).stdout


def partitions(raw: str, tools: dict[str, str]) -> list[tuple[int, int, str]]:
    """``(byte offset, byte length, name)`` of each partition of the raw disk
    image, or the whole image when it has no partition table."""
    size = os.path.getsize(raw)
    try:
        table = json.loads(_run([tools["sfdisk"], "--json", raw]))["partitiontable"]
    except Exception:  # noqa: BLE001 - no partition table
        return [(0, size, "the whole disk")]
    sector = int(table.get("sectorsize", 512))
    out = []
    for part in table.get("partitions", []):
        out.append(
            (
                int(part["start"]) * sector,
                int(part["size"]) * sector,
                os.path.basename(str(part.get("node", "partition"))),
            )
        )
    return out or [(0, size, "the whole disk")]


def describe(raw: str, ranges: list[Range], tools: dict[str, str]) -> list[str]:
    """One line per range: the partition it falls in and, on ext4, what each
    written block holds."""
    lines: list[str] = []
    layouts: dict[str, tuple[Ext4Layout | None, str]] = {}
    parts = partitions(raw, tools)
    for start, length in ranges:
        sectors = sector_text([(start, length)])
        part = next((p for p in parts if p[0] <= start < p[0] + p[1]), None)
        if part is None:
            lines.append(f"sectors {sectors}: outside every partition")
            continue
        offset, _, name = part
        device = f"{raw}?offset={offset}" if offset else raw
        if device not in layouts:
            layouts[device] = _layout(device, tools)
        layout, why = layouts[device]
        if layout is None:
            lines.append(
                f"sectors {sectors}: {name}, not ext4 ({why}): writer not told"
            )
            continue
        first = (start - offset) // layout.block_size
        last = (start - offset + length - 1) // layout.block_size
        blocks = list(range(first, last + 1))[:ATTRIBUTE_LIMIT]
        held = _ext4_writers(device, layout, blocks, tools)
        cut = " (first blocks)" if last - first + 1 > ATTRIBUTE_LIMIT else ""
        lines.append(
            f"sectors {sectors}: {name}, ext4 blocks {first}-{last}{cut}: {held}"
        )
    return lines


def _layout(device: str, tools: dict[str, str]) -> tuple[Ext4Layout | None, str]:
    """The ext4 layout of ``device``, or ``None`` and why not."""
    try:
        layout = parse_stats(_run([tools["debugfs"], "-R", "stats", device]))
    except subprocess.CalledProcessError as e:
        said = (e.stderr or "").strip().splitlines()
        return None, said[-1] if said else str(e)
    except Exception as e:  # noqa: BLE001 - not ext4
        return None, str(e)
    return layout, "" if layout else "debugfs shows no ext4 layout"


def _ext4_writers(
    device: str, layout: Ext4Layout, blocks: list[int], tools: dict[str, str]
) -> str:
    named: list[str] = []
    inodes: set[int] = set()
    plain: list[int] = []
    for block in blocks:
        kind = classify(layout, block)
        if kind.area:
            named.append(kind.area)
        elif kind.inodes:
            inodes.update(range(kind.inodes[0], kind.inodes[1] + 1))
        else:
            plain.append(block)
    data: set[int] = set()
    if plain:
        owners = parse_icheck(
            _run(
                [tools["debugfs"], "-R", "icheck " + " ".join(map(str, plain)), device]
            )
        )
        unowned = [b for b, i in owners.items() if i is None]
        data.update(i for i in owners.values() if i is not None)
        if unowned:
            named.append(f"free blocks {unowned[:8]}")
    wanted = sorted((inodes | data) - set(RESERVED_INODES))
    paths = (
        parse_ncheck(
            _run(
                [
                    tools["debugfs"],
                    "-R",
                    "ncheck -c " + " ".join(map(str, wanted)),
                    device,
                ]
            )
        )
        if wanted
        else {}
    )
    for inode in sorted(data):
        name = RESERVED_INODES.get(inode) or paths.get(inode, "no name")
        named.append(f"data of inode {inode} ({name})")
    if inodes:
        held = [
            f"{i} {RESERVED_INODES.get(i) or paths[i]}"
            for i in sorted(inodes)
            if i in paths or i in RESERVED_INODES
        ]
        span = f"{min(inodes)}-{max(inodes)}"
        named.append(
            f"inode table slots {span}"
            + (f", in use: {'; '.join(held[:12])}" if held else ", none in use")
        )
    return "; ".join(dict.fromkeys(named)) or "nothing told"
