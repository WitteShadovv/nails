"""The build-time check of a built disk's partition table."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from nails_kexec import layout, table

RAW = json.loads(layout.LAYOUT.read_text(encoding="utf-8"))
SHARED = RAW["disks"]["shared"]


def sfdisk(partitions: list[tuple[int, int]], label: str = "gpt") -> dict[str, object]:
    return {
        "partitiontable": {
            "label": label,
            "sectorsize": 512,
            "partitions": [
                {"node": f"disk.raw{n}", "start": s, "size": z}
                for n, (s, z) in enumerate(partitions, 1)
            ],
        }
    }


class TableTest(unittest.TestCase):
    def test_the_layout_s_own_table_passes(self) -> None:
        parts = [(p["start"], p["sectors"]) for p in SHARED["partitions"]]
        self.assertEqual(table.differences(sfdisk(parts), SHARED), [])

    def test_a_moved_partition_or_another_label_fails(self) -> None:
        parts = [(p["start"], p["sectors"]) for p in SHARED["partitions"]]
        moved = [parts[0], (parts[1][0] + 8, parts[1][1]), parts[2]]
        self.assertEqual(len(table.differences(sfdisk(moved), SHARED)), 1)
        self.assertEqual(len(table.differences(sfdisk(parts, "dos"), SHARED)), 1)
        self.assertEqual(len(table.differences(sfdisk(parts[:2]), SHARED)), 1)

    def test_the_script_s_exit(self) -> None:
        parts = [(p["start"], p["sectors"]) for p in SHARED["partitions"]]
        with tempfile.TemporaryDirectory() as tmp:
            got, disk = Path(tmp) / "got.json", Path(tmp) / "disk.json"
            got.write_text(json.dumps(sfdisk(parts)), encoding="utf-8")
            disk.write_text(json.dumps(SHARED), encoding="utf-8")
            self.assertEqual(table.main(["t", str(got), str(disk)]), 0)
            got.write_text(json.dumps(sfdisk(parts[:1])), encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(table.main(["t", str(got), str(disk)]), 1)
                self.assertEqual(table.main(["t"]), 2)
            self.assertIn("the built disk is not the layout's", err.getvalue())


if __name__ == "__main__":
    unittest.main()
