"""The layout constants and the extents judged by them."""

from __future__ import annotations

import copy
import json
import unittest
from typing import Any

from nails_kexec import layout

RAW: dict[str, Any] = json.loads(layout.LAYOUT.read_text(encoding="utf-8"))


class LayoutTest(unittest.TestCase):
    def test_the_checked_in_layout_holds(self) -> None:
        found = layout.load()
        self.assertEqual(found.hidden_range("shared"), (2, 1050624, 8388608))
        self.assertEqual(found.hidden_range("whole"), (0, 0, 8388608))

    def test_a_veracrypt_stack_leaves_its_tail_out_of_the_data_area(self) -> None:
        found = layout.load()
        area = found.data_area("whole", "tcrypt-hidden")
        self.assertEqual((area.offset, area.length), (2096896 * 512, 6291200 * 512))
        argon = found.data_area("whole", "veracrypt-argon2")
        self.assertEqual(
            (argon.offset, argon.length), (256 * 512, (8388608 - 512) * 512)
        )

    def test_a_tail_that_leaves_no_data_area_refuses(self) -> None:
        raw = copy.deepcopy(RAW)
        raw["stacks"]["plain"]["tail"] = 8388608
        with self.assertRaises(ValueError):
            layout.parse(raw)

    def test_the_data_area_starts_after_the_header_and_ends_with_the_volume(
        self,
    ) -> None:
        found = layout.load()
        area = found.data_area("shared", "luks2")
        self.assertEqual(area.offset, (1050624 + 32768) * 512)
        self.assertEqual(area.end, (1050624 + 8388608) * 512)
        plain = found.data_area("whole", "plain")
        self.assertEqual((plain.offset, plain.length), (0, 8388608 * 512))

    def test_the_breach_sectors_border_the_data_area(self) -> None:
        found = layout.load()
        for disk, stack in (
            ("shared", "luks2"),
            ("shared", "luks1"),
            ("shared", "plain"),
        ):
            with self.subTest(disk=disk, stack=stack):
                area = found.data_area(disk, stack)
                before, after = found.breach_sectors(disk, stack)
                self.assertEqual(before + 512, area.offset)
                self.assertEqual(after, area.end)
        # On the shared disk the sector after the data area is the decoy
        # swap's first: where a d0 one sector too long would write.
        swap = found.disks["shared"].partitions[2]
        self.assertEqual(found.breach_sectors("shared", "luks2")[1], swap.start * 512)

    def bad(self, change: Any) -> None:
        raw = copy.deepcopy(RAW)
        change(raw)
        with self.assertRaises(ValueError):
            layout.parse(raw)

    def test_bad_layouts_are_refused(self) -> None:
        parts = lambda raw: raw["disks"]["shared"]["partitions"]  # noqa: E731
        self.bad(lambda raw: parts(raw)[1].update(start=1050000))
        self.bad(lambda raw: parts(raw)[1].update(start=1048576))
        self.bad(lambda raw: parts(raw)[2].update(sectors=16777216))
        self.bad(lambda raw: parts(raw)[0].update(content="hidden"))
        self.bad(lambda raw: parts(raw)[0].update(content="swap"))
        self.bad(lambda raw: parts(raw)[0].update(number=4))
        self.bad(lambda raw: parts(raw)[0].update(sectors=-1))
        self.bad(lambda raw: raw["disks"]["shared"].update(table="mbr"))
        self.bad(lambda raw: raw["stacks"]["luks2"].update(offset=32767))
        self.bad(lambda raw: raw["stacks"]["luks2"].update(offset=8388608))
        self.bad(lambda raw: raw.update(sector=4096))
        self.bad(lambda raw: raw.update(sector=True))


if __name__ == "__main__":
    unittest.main()
