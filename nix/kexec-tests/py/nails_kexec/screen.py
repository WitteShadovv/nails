"""What a guest's text consoles hold, read from its memory.

The entry carries no serial console into the kernel it loads, since another
machine can record that line, so nails-init's words go to the session's
screen, which a cell has no display for. QEMU pauses at the power-off, and the
kernel's screen buffers are still in the guest's memory then: two bytes for
each character, the character and its colours. A program's own text, which
the memory holds too, has no such bytes between its characters, so only what
was written to a screen is found. The binary under test is the one that ships,
and it has no switch for this.
"""

from __future__ import annotations

import mmap
import re
from pathlib import Path
from typing import Any


def shown(memory: Path, words: str) -> list[str]:
    """Every place a screen in the dump ``memory`` shows ``words``, each with
    the characters after them up to the first blank."""
    cells = b"".join(re.escape(c.encode()) + b"." for c in words)
    pattern = re.compile(b"(?s)" + cells + rb"((?:[!-~].){0,16})")
    with (
        memory.open("rb") as file,
        mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as held,
    ):
        return [m[1][::2].decode("ascii") for m in pattern.finditer(held)]


def read(qmp: Any, work: Path, words: str) -> list[str]:
    """:func:`shown` of the paused guest behind ``qmp``."""
    dump = work / "memory.elf"
    qmp.send("dump-guest-memory", {"paging": False, "protocol": f"file:{dump}"})
    try:
        return shown(dump, words)
    finally:
        dump.unlink()
