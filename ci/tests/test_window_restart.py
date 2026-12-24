"""The Restart cell's reading of the screen and of what a process holds."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[2] / "nix/window-tests/window_restart.py"
SPEC = importlib.util.spec_from_file_location("window_restart", SOURCE)
assert SPEC is not None and SPEC.loader is not None
window_restart = importlib.util.module_from_spec(SPEC)
sys.modules["window_restart"] = window_restart
SPEC.loader.exec_module(window_restart)

HEAD = (
    "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num"
    "\tleft\ttop\twidth\theight\tconf\ttext\n"
)


def tsv(*words: tuple[int, int, int, str]) -> str:
    """A table of words: their line, left and top, and text, each 60 by 30."""
    return HEAD + "".join(
        f"5\t1\t{line}\t1\t1\t{at}\t{left}\t{top}\t60\t30\t90\t{text}\n"
        for at, (line, left, top, text) in enumerate(words)
    )


class ScreenTest(unittest.TestCase):
    def test_a_label_is_clicked_in_its_middle_on_the_real_screen(self) -> None:
        lines = window_restart.lines_of(
            tsv((1, 300, 600, "Enter"), (1, 390, 600, "by"), (1, 480, 600, "Restart"))
        )
        self.assertEqual(window_restart.place(lines, "Enter by Restart"), (140, 205))
        self.assertIsNone(window_restart.place(lines, "Shut Down"))

    def test_the_button_is_the_lowest_place_that_reads_its_label(self) -> None:
        lines = window_restart.lines_of(
            tsv(
                (1, 300, 900, "Down"),
                (2, 300, 300, "Down?"),
            )
        )
        self.assertEqual(window_restart.place(lines, "Down"), (110, 305))

    def test_enter_is_the_one_beside_check(self) -> None:
        lines = window_restart.lines_of(
            tsv(
                (1, 300, 1200, "Enter"),
                (2, 300, 900, "Enter\u2026"),
                (2, 600, 900, "Check"),
            )
        )
        self.assertEqual(window_restart.place(lines, "Enter", "Check"), (110, 305))


class HoldsTest(unittest.TestCase):
    MAPS = "7f00-7f01 r-xp 00000000 fd:0a 12 /mnt/volume/gui/lib/libc.so.6\n"
    MOUNTS = "30 20 253:10 / /mnt/volume rw - ext4 /dev/mapper/volume rw\n"

    def test_a_mapped_file_and_a_mount_of_the_volume_show(self) -> None:
        held = window_restart.holds("253:10", self.MAPS, self.MOUNTS)
        self.assertEqual(held, [self.MAPS.strip(), self.MOUNTS.strip()])

    def test_another_file_system_does_not(self) -> None:
        self.assertEqual(window_restart.holds("253:1", self.MAPS, self.MOUNTS), [])


if __name__ == "__main__":
    unittest.main()
