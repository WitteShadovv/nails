"""A built disk's partition table, checked against the layout at build time.

``python3 -I table.py SFDISK.json DISK.json`` exits non-zero unless the
table ``sfdisk --json`` read from the built disk is a GPT whose partitions
are exactly those of the layout's disk, in order, by number, start and
length. It imports nothing but the standard library.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def differences(table: dict[str, Any], disk: dict[str, Any]) -> list[str]:
    """How the ``sfdisk --json`` ``table`` differs from the layout's ``disk``."""
    found: list[str] = []
    part = table.get("partitiontable") or {}
    if part.get("label") != "gpt":
        found.append(f"the table is {part.get('label')!r}, not gpt")
    if int(part.get("sectorsize", 512)) != 512:
        found.append("the sector is not 512 bytes")
    got = [(int(p["start"]), int(p["size"])) for p in part.get("partitions") or []]
    want = [(int(p["start"]), int(p["sectors"])) for p in disk.get("partitions") or []]
    if got != want:
        found.append(f"the partitions are {got}, not {want}")
    return found


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: table.py SFDISK.json DISK.json", file=sys.stderr)
        return 2
    table = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    disk = json.loads(Path(argv[2]).read_text(encoding="utf-8"))
    found = differences(table, disk)
    for line in found:
        print(f"the built disk is not the layout's: {line}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
