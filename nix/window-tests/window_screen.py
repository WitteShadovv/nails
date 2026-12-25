"""Reads a cell's screen: its words, and where they stand."""

from __future__ import annotations

import csv
import io
import re
import subprocess
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

#: How often the text of the screen is read larger than it shows.
SCALE = 3

#: One word read off the screen: its text and its box in screen pixels.
Word = tuple[str, int, int, int, int]
#: The words of one line.
Line = list[Word]


def lines_of(tsv: str, scale: int = SCALE) -> list[Line]:
    """The words tesseract's TSV lists, by line, in screen pixels."""
    lines: dict[tuple[str, ...], Line] = {}
    for row in csv.DictReader(io.StringIO(tsv), delimiter="\t", quoting=csv.QUOTE_NONE):
        text = (row.get("text") or "").strip()
        if not text:
            continue
        key = tuple(row[k] for k in ("page_num", "block_num", "par_num", "line_num"))
        box = [int(row[k]) // scale for k in ("left", "top", "width", "height")]
        lines.setdefault(key, []).append((text, box[0], box[1], box[2], box[3]))
    return list(lines.values())


def _plain(word: str) -> str:
    return re.sub(r"[^a-z0-9]", "", word.lower())


def place(
    lines: Sequence[Line], label: str, beside: str = ""
) -> tuple[int, int] | None:
    """The middle of the lowest line that reads ``label`` and nothing else, or
    else of the lowest run of words that does; with ``beside`` only where that
    word stands at the same height. A button stands below the text that names
    it, and a sentence may name a button above it. A question's heading, which
    ends in "?", is no button."""
    wanted = [_plain(word) for word in label.split()]
    heights = [
        word[2] + word[4] // 2
        for line in lines
        for word in line
        if beside and _plain(word[0]) == _plain(beside)
    ]
    found: list[tuple[bool, int, int]] = []
    for line in lines:
        words = [_plain(word[0]) for word in line]
        for at in range(len(words) - len(wanted) + 1):
            if words[at : at + len(wanted)] == wanted:
                first, last = line[at], line[at + len(wanted) - 1]
                x, y = (first[1] + last[1] + last[3]) // 2, first[2] + first[4] // 2
                if not beside or any(abs(y - height) <= 8 for height in heights):
                    alone = len(words) == len(wanted) and last[0][-1] != "?"
                    found.append((alone, y, x))
    if not found:
        return None
    _, y, x = max(found)
    return x, y


def read(shot: Path) -> list[Line]:
    """The lines of the picture ``shot``. tesseract sets one threshold between
    black and white for a whole picture, which the desktop behind the window
    then decides. So it gets only what is thinner than a letter's stroke and
    darker than what is around it, and in a second picture what is brighter:
    each surface is white there, whatever its colour."""
    found: list[Line] = []
    with tempfile.TemporaryDirectory() as tmp:
        large = str(Path(tmp) / "large.png")
        for thin in ("BottomHat", "TopHat"):
            subprocess.run(
                ["magick", str(shot), "-colorspace", "Gray"]
                + ["-morphology", thin, "Square:4", "-level", "0,35%", "-negate"]
                + ["-filter", "Lanczos", "-resize", f"{SCALE * 100}%", large],
                check=True,
            )
            try:
                done = subprocess.run(
                    ["tesseract", large, "-", "--psm", "11", "tsv"],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=90,
                )
            except subprocess.TimeoutExpired:
                continue
            found += lines_of(done.stdout)
    return found


def screen(machine: Any) -> list[Line]:
    """What the screen of the driver's ``machine`` reads."""
    with tempfile.TemporaryDirectory() as tmp:
        shot = Path(tmp) / "shot.ppm"
        machine.send_monitor_command(f"screendump {shot}")
        deadline = time.monotonic() + 10
        while not shot.exists() or shot.stat().st_size == 0:
            assert time.monotonic() < deadline, "no picture of the screen"
            time.sleep(0.2)
        time.sleep(0.5)
        return read(shot)


def text(lines: Sequence[Line]) -> str:
    return "\n".join(" ".join(word[0] for word in line) for line in lines)
