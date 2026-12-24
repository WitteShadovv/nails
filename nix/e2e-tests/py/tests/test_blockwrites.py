"""Host-side tests for the core of the block-write oracle."""

from __future__ import annotations

import unittest

from nails_e2e import blockwrites

ROOT = {
    "device": "drive1",
    "qdev": "/machine/peripheral/root",
    "inserted": {"node-name": "#block100", "file": "/tmp/vm-state/machine.qcow2"},
}
DATA = {
    "device": "drive2",
    "qdev": "/machine/peripheral/data",
    "inserted": {"node-name": "#block200", "file": "/tmp/vm-state/empty0.qcow2"},
}
STORE = {
    "device": "drive3",
    "inserted": {"node-name": "#block300", "file": "/tmp/store.img", "ro": True},
}
CDROM = {"device": "ide1-cd0"}


class Drives(unittest.TestCase):
    def test_the_extra_disks_and_read_only_drives_are_no_decoy_drive(self) -> None:
        decoy, other = blockwrites.drives([ROOT, DATA, STORE, CDROM])
        self.assertEqual([d.device for d in decoy], ["drive1"])
        self.assertEqual([d.device for d in other], ["drive2"])

    def test_a_snapshot_drive_is_named_by_its_backing_image(self) -> None:
        block = {
            "device": "ide0-hd0",
            "inserted": {
                "node-name": "#block1",
                "file": "/var/tmp/vl.abc",
                "image": {
                    "filename": "/var/tmp/vl.abc",
                    "backing-image": {"filename": "/nix/store/x-image.qcow2"},
                },
            },
        }
        decoy, other = blockwrites.drives([block])
        self.assertEqual([d.node for d in decoy], ["#block1"])
        self.assertEqual(other, [])


class Ranges(unittest.TestCase):
    MAP = [
        {"start": 0, "length": 4096, "data": True},
        {"start": 4096, "length": 1024, "data": False},
        {"start": 5120, "length": 1 << 20, "data": True},
        {"start": 5120 + (1 << 20), "length": 512, "data": False},
    ]

    def test_the_dirty_ranges_are_the_holes_when_their_total_is_the_count(
        self,
    ) -> None:
        self.assertEqual(
            blockwrites.dirty_ranges(self.MAP, 1536),
            [(4096, 1024), (5120 + (1 << 20), 512)],
        )

    def test_the_dirty_ranges_are_the_data_when_their_total_is_the_count(
        self,
    ) -> None:
        self.assertEqual(
            blockwrites.dirty_ranges(self.MAP, 4096 + (1 << 20)),
            [(0, 4096), (5120, 1 << 20)],
        )

    def test_a_map_that_matches_no_count_raises(self) -> None:
        with self.assertRaises(ValueError):
            blockwrites.dirty_ranges(self.MAP, 7)

    def test_ranges_merge_and_the_allowed_extents_are_cut_out(self) -> None:
        self.assertEqual(
            blockwrites.merge([(10, 5), (0, 10), (30, 2), (31, 4)]), [(0, 15), (30, 5)]
        )
        self.assertEqual(
            blockwrites.outside([(0, 100)], [(10, 10), (50, 60)]), [(0, 10), (20, 30)]
        )
        self.assertEqual(blockwrites.outside([(0, 100)], []), [(0, 100)])
        self.assertEqual(blockwrites.outside([(0, 100)], [(0, 100)]), [])

    def test_sectors_are_named_inclusive(self) -> None:
        self.assertEqual(blockwrites.sector_text([(0, 512), (1024, 4096)]), "0, 2-9")
        self.assertEqual(
            blockwrites.sector_text([(0, 512)] * 3, limit=1), "0 and 2 more"
        )


WRITERS = [
    "sectors 0-7: the whole disk, ext4 blocks 0-0: superblock of group 0",
    "sectors 8-31: disk.raw2, ext4 blocks 1-3: group descriptors of group 0",
    "sectors 100: disk.raw2, ext4 blocks 12-12: data of inode 8 (the journal); "
    "data of inode 12 (no name); data of inode 393227 (//var/lib/systemd/random-seed)",
    "sectors 200: disk.raw2, ext4 blocks 25-25 (first blocks): inode table slots "
    "1-16, in use: 2 /; 11 lost+found; free blocks [7]",
    "sectors 16384: disk.raw1, not ext4 (bad magic): writer not told",
    "sectors 1: outside every partition",
    "could not tell the writers: boom",
]


class Verdicts(unittest.TestCase):
    def test_the_writers_are_compared_by_file_and_metadata_class(self) -> None:
        self.assertEqual(
            blockwrites.items_of(WRITERS),
            {
                "the whole disk: superblock",
                "disk.raw2: group descriptors",
                "disk.raw2: journal",
                "disk.raw2: an unlinked inode",
                "disk.raw2: /var/lib/systemd/random-seed",
                "disk.raw2: inode table",
                "disk.raw2: free blocks",
                "disk.raw1: not ext4",
                "outside every partition",
                "unattributed",
            },
        )


STATS = """\
Block size:               4096
Inodes per group:         8192
Inode size:\t          256
First block:              0
Blocks per group:         32768
Reserved GDT blocks:      1023
Group descriptor size:    64
Inode blocks per group:   512
Directories:              2
 Group  0: block bitmap at 1027, inode bitmap at 1043, inode table at 1059
           5318 free blocks, 2036 free inodes, 2 used directories
 Group  1: block bitmap at 1028, inode bitmap at 1044, inode table at 1571
           [Inode not init, Checksum 0x0e58]
 Group  2: block bitmap at 1029, inode bitmap at 1045, inode table at 2083
 Group  3: block bitmap at 1030, inode bitmap at 1046, inode table at 2595
"""


class Ext4(unittest.TestCase):
    def test_the_layout_names_each_metadata_area(self) -> None:
        layout = blockwrites.parse_stats(STATS)
        assert layout is not None
        self.assertEqual(blockwrites.classify(layout, 0).area, "superblock of group 0")
        self.assertEqual(
            blockwrites.classify(layout, 2).area, "group descriptors of group 0"
        )
        self.assertEqual(
            blockwrites.classify(layout, 32768).area, "superblock of group 1"
        )
        self.assertEqual(
            blockwrites.classify(layout, 1044).area, "inode bitmap of group 1"
        )
        self.assertEqual(
            blockwrites.classify(layout, 98304).area, "superblock of group 3"
        )
        self.assertEqual(
            blockwrites.classify(layout, 1024).area, "group descriptors of group 0"
        )
        self.assertEqual(blockwrites.classify(layout, 65536), blockwrites.BlockKind())
        self.assertEqual(blockwrites.classify(layout, 1059).inodes, (1, 16))
        self.assertEqual(blockwrites.classify(layout, 1572).inodes, (8209, 8224))
        self.assertEqual(blockwrites.classify(layout, 40000), blockwrites.BlockKind())

    def test_no_layout_without_the_header(self) -> None:
        self.assertIsNone(blockwrites.parse_stats("nothing"))

    def test_icheck_and_ncheck_output(self) -> None:
        self.assertEqual(
            blockwrites.parse_icheck(
                "Block\tInode number\n40000\t12\n40001\t<block not found>\n"
            ),
            {40000: 12, 40001: None},
        )
        self.assertEqual(
            blockwrites.parse_ncheck(
                "Inode\tPathname\n12\t/var/lib/systemd/random-seed\n"
            ),
            {12: "/var/lib/systemd/random-seed"},
        )


if __name__ == "__main__":
    unittest.main()
