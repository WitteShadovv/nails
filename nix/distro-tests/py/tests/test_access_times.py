"""Unit tests for the access-time scenario's two halves.

``access_times`` decides which reads of the decoy disk are NAILS' own, and
``atime_walk`` ages and lists the disk in the guest. A rule that drifts here
would let a read through as the decoy's own, a false pass, or flag one a plain
soft-reboot makes. ``atime_walk`` runs here on a temporary tree; the
directory's own filesystem decides whether reads update access times, so the
tests set the times themselves.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest

import access_times as at
import atime_walk as walk

REF = 1_000_000_000_000

# What the driver's console does to an output while the driver does not read:
# the guest writes the output's base64 text 2048 characters at a time, the
# socket takes 49 such writes, and QEMU drops the ones after them.
CONSOLE_WRITE = 2048
CONSOLE_HOLDS = 49


def stamp(path: str, atime: int, ctime: int = REF - 5, kind: str = "f") -> at.Stamp:
    return at.Stamp(path=path, atime=atime, ctime=ctime, mtime=0, kind=kind)


def receipt_of(text: str) -> at.Receipt:
    data = text.encode()
    return at.Receipt(size=len(data), sha256=hashlib.sha256(data).hexdigest())


def read_late(text: str, back_after: int) -> str:
    """What reaches a driver of a command's output when it reads nothing
    until the guest has written ``back_after`` writes of the output's base64
    text: the console keeps the first :data:`CONSOLE_HOLDS` writes and drops
    the rest of them, and everything after them arrives."""
    encoded = base64.b64encode(text.encode())
    kept = encoded[: CONSOLE_HOLDS * CONSOLE_WRITE]
    rest = encoded[max(back_after, CONSOLE_HOLDS) * CONSOLE_WRITE :]
    return base64.b64decode(kept + rest).decode()


class ParseTest(unittest.TestCase):
    def test_a_listing_reads_back_as_its_stamps(self) -> None:
        text = json.dumps(
            {
                "walked": 12,
                "ref": REF,
                "entries": [["/usr/bin/ip", REF + 7, REF - 9, 0, "f"]],
            }
        )
        listing = at.parse_listing(text)
        self.assertEqual(listing.walked, 12)
        self.assertEqual(listing.ref, REF)
        self.assertEqual(listing.stamps, (stamp("/usr/bin/ip", REF + 7, REF - 9),))

    def test_an_entry_without_its_five_fields_is_an_error_that_shows_it(self) -> None:
        text = json.dumps(
            {
                "walked": 12,
                "ref": REF,
                "entries": [
                    ["/usr/bin/ip", REF + 7, REF - 9, 0, "f"],
                    ["/usr/bin/nft", REF + 8],
                ],
            }
        )
        with self.assertRaises(ValueError) as caught:
            at.parse_listing(text)
        self.assertEqual(
            str(caught.exception),
            "entry 1 of 2 of the listing has not its five fields: "
            f"['/usr/bin/nft', {REF + 8}] after "
            f"['/usr/bin/ip', {REF + 7}, {REF - 9}, 0, 'f']",
        )
        first = json.dumps({"walked": 1, "ref": REF, "entries": ["/usr"]})
        with self.assertRaisesRegex(ValueError, r"entry 0 of 1 .*: '/usr'$"):
            at.parse_listing(first)

    def test_a_text_that_is_not_json_is_an_error_that_shows_where(self) -> None:
        text = '{"walked": 1, "ref": 5, "entries": [["/usr/bin/ip", 7, 3'
        with self.assertRaises(ValueError) as caught:
            at.parse_listing(text)
        message = str(caught.exception)
        self.assertIn(f"at character {len(text)} of {len(text)}", message)
        self.assertIn('[["/usr/bin/ip", 7, 3', message)

    def test_the_shell_clock_reads_with_either_decimal_point(self) -> None:
        self.assertEqual(at.parse_epoch_ns("1731700000.123456\n"), 1731700000123456000)
        self.assertEqual(at.parse_epoch_ns("1731700000,000001"), 1731700000000001000)

    def test_busctl_microseconds_become_nanoseconds(self) -> None:
        self.assertEqual(
            at.parse_busctl_times("t 1731700000123456\nt 7\nx 9\n"),
            [1731700000123456000, 7000],
        )

    def test_a_failed_trigger_s_output_is_read_from_its_copy_on_the_console(
        self,
    ) -> None:
        lines = [
            "[   37.6] audit: type=1131",
            f"echo {at.OUTPUT_BEGIN}; cat /run/out; echo {at.OUTPUT_END}",
            at.OUTPUT_BEGIN,
            "Pre-flight checks failed:",
            "[   38.1] audit: type=1130",
            "  lsm-status: refused",
            f"{at.OUTPUT_END} ",
            "nails-trigger-exit=4 degraded",
            at.OUTPUT_BEGIN,
            "a later copy",
        ]
        self.assertEqual(
            at.trigger_output(lines),
            "Pre-flight checks failed:\n"
            "[   38.1] audit: type=1130\n"
            "  lsm-status: refused",
        )

    def test_a_copy_cut_short_reads_to_the_last_line_and_none_is_none(self) -> None:
        self.assertEqual(at.trigger_output([at.OUTPUT_BEGIN, "Error"]), "Error")
        self.assertEqual(at.trigger_output([at.OUTPUT_BEGIN]), "")
        self.assertIsNone(at.trigger_output(["nails-trigger-exit=4 degraded"]))


class PiecesTest(unittest.TestCase):
    """How a listing reaches the host: in pieces, checked against a receipt."""

    def listing_text(self, entries: int, longer: dict[int, int] | None = None) -> str:
        # Entries of 96 bytes each, so that a hole of dropped console writes
        # (1536 bytes, 16 entries) leaves whole entries on both sides.
        # ``longer`` gives single entries a path that many characters longer.
        longer = longer or {}
        rows = [
            [
                f"/usr/lib/file-{n:08d}" + "x" * longer.get(n, 0),
                REF + 10**18 + n,
                REF + 10**18,
                10**18,
                "f",
            ]
            for n in range(entries)
        ]
        text = json.dumps({"walked": entries, "ref": REF, "entries": rows}) + "\n"
        self.assertEqual(len(json.dumps(rows[-1]) + ", "), 96)
        return text

    def test_a_file_is_cut_into_pieces_in_its_order(self) -> None:
        self.assertEqual(at.pieces_of(0), [])
        self.assertEqual(at.pieces_of(10, 4), [(0, 4), (4, 4), (8, 2)])
        self.assertEqual(at.pieces_of(8, 4), [(0, 4), (4, 4)])
        self.assertEqual(
            at.pieces_of(at.PIECE_BYTES + 1),
            [(0, at.PIECE_BYTES), (at.PIECE_BYTES, 1)],
        )

    def test_a_receipt_reads_back_as_its_size_and_digest(self) -> None:
        text = json.dumps({"file": "/run/l.json", "bytes": 3, "sha256": "ab"}) + "\n"
        self.assertEqual(at.parse_receipt(text), at.Receipt(size=3, sha256="ab"))

    def test_the_pieces_of_a_file_join_to_its_text(self) -> None:
        text = self.listing_text(40)
        pieces = [text[o : o + n] for o, n in at.pieces_of(len(text), 1000)]
        self.assertGreater(len(pieces), 3)
        self.assertEqual(at.join_pieces(receipt_of(text), pieces), text)
        self.assertEqual(at.join_pieces(receipt_of(""), []), "")

    def test_a_piece_is_a_third_of_what_the_console_holds(self) -> None:
        writes = -(-len(base64.b64encode(bytes(at.PIECE_BYTES))) // CONSOLE_WRITE)
        self.assertLessEqual(3 * writes, CONSOLE_HOLDS)
        # A piece that a driver reads late arrives whole.
        piece = "x" * at.PIECE_BYTES
        self.assertEqual(read_late(piece, back_after=10**6), piece)

    def test_a_listing_read_late_as_one_output_can_lose_entries_unseen(self) -> None:
        # What the pieces are for. The listing is larger than the console
        # holds; the driver comes back three writes late. What arrives is a
        # listing that lacks 48 entries, and nothing but the receipt says so.
        text = self.listing_text(1000)
        self.assertGreater(len(text), CONSOLE_HOLDS * 1536)
        arrived = read_late(text, back_after=CONSOLE_HOLDS + 3)
        self.assertEqual(len(text) - len(arrived), 3 * 1536)
        self.assertEqual(len(at.parse_listing(text).stamps), 1000)
        self.assertEqual(len(at.parse_listing(arrived).stamps), 1000 - 48)
        with self.assertRaises(ValueError) as caught:
            at.join_pieces(receipt_of(text), [arrived])
        message = str(caught.exception)
        self.assertIn(f"{len(arrived)} bytes", message)
        self.assertIn(f"{len(text)} bytes", message)
        self.assertIn(receipt_of(text).sha256, message)
        # The same listing in pieces, each read as late, arrives whole.
        pieces = [
            read_late(text[o : o + n], back_after=10**6)
            for o, n in at.pieces_of(len(text))
        ]
        self.assertEqual(at.join_pieces(receipt_of(text), pieces), text)

    def test_a_hole_whose_ends_meet_in_one_entry_leaves_it_two_fields(self) -> None:
        # The driver comes back one write late, and the hole runs from two
        # digits into an entry's access time to the bracket that closes a
        # later one. What arrives is JSON in which that entry is its path and
        # the number 10: the unpacking of it into five fields is what failed
        # as "not enough values to unpack (expected 5, got 2)".
        hold = CONSOLE_HOLDS * 1536
        start = self.listing_text(1000).index("[[") + 1
        first = (hold - start - 29) % 96
        cut = (hold - start - first) // 96
        text = self.listing_text(1000, longer={0: first, cut + 3: 32})
        self.assertTrue(text[:hold].endswith(f'["/usr/lib/file-{cut:08d}", 10'))
        self.assertEqual(text[hold + 1536], "]")
        arrived = read_late(text, back_after=CONSOLE_HOLDS + 1)
        self.assertEqual(len(text) - len(arrived), 1536)
        entries = json.loads(arrived)["entries"]
        self.assertEqual(entries[cut], [f"/usr/lib/file-{cut:08d}", 10])
        self.assertEqual(len(entries), 1000 - 15)
        with self.assertRaises(ValueError) as caught:
            at.parse_listing(arrived)
        self.assertTrue(
            str(caught.exception).startswith(
                f"entry {cut} of 985 of the listing has not its five fields: "
                f"['/usr/lib/file-{cut:08d}', 10] after "
                f"['/usr/lib/file-{cut - 1:08d}', "
            ),
            str(caught.exception),
        )
        with self.assertRaisesRegex(ValueError, "not the file of the receipt"):
            at.join_pieces(receipt_of(text), [arrived])

    def test_a_piece_with_the_right_size_and_other_bytes_is_refused(self) -> None:
        text = self.listing_text(40)
        other = text.replace("file-00000007", "file-00000008")
        self.assertEqual(len(other), len(text))
        with self.assertRaisesRegex(ValueError, "not the file of the receipt"):
            at.join_pieces(receipt_of(text), [other])


class ReadsTest(unittest.TestCase):
    def test_only_an_entry_read_and_not_changed_since_the_reference_is_a_read(
        self,
    ) -> None:
        read = stamp("/usr/bin/nft", REF + 1)
        written = stamp("/var/lib/x", REF + 1, ctime=REF + 1)
        before = stamp("/usr/bin/env", REF)
        listing = at.Listing(walked=3, ref=REF, stamps=(read, written, before))
        self.assertEqual(at.reads_since(listing), [read])


class JudgeTest(unittest.TestCase):
    def setUp(self) -> None:
        reads = [
            stamp("/usr/bin/lvm", REF + 10),
            stamp("/usr/lib/systemd/systemd", REF + 19),
            stamp("/usr/lib/systemd/system-generators/g", REF + 30),
        ]
        self.control = at.control_of(reads, userspace=REF + 20)

    def test_a_control_splits_at_its_userspace_start(self) -> None:
        self.assertEqual(
            self.control.stop, {"/usr/bin/lvm", "/usr/lib/systemd/systemd"}
        )
        self.assertEqual(self.control.start, {"/usr/lib/systemd/system-generators/g"})

    def test_every_read_of_check_is_a_finding(self) -> None:
        self.assertEqual(
            at.judge_check([stamp("/usr/bin/busctl", REF + 1)]),
            [at.Finding(at.CHECK, "/usr/bin/busctl", REF + 1, "f")],
        )

    def test_the_way_in_may_read_only_what_the_decoy_s_stop_reads(self) -> None:
        reads = [
            stamp("/usr/bin/lvm", REF + 2),
            stamp("/usr/bin/ip", REF + 3),
            # A generator the decoy's start runs is no stop's read: run before
            # the switch it dates a reload to the activation.
            stamp("/usr/lib/systemd/system-generators/g", REF + 4),
        ]
        self.assertEqual(
            at.judge_flow(reads, end=REF + 100, control=self.control),
            [
                at.Finding(at.WAY_IN, "/usr/bin/ip", REF + 3, "f"),
                at.Finding(
                    at.WAY_IN, "/usr/lib/systemd/system-generators/g", REF + 4, "f"
                ),
            ],
        )

    def test_the_end_may_read_what_the_decoy_s_stop_or_start_reads(
        self,
    ) -> None:
        reads = [
            stamp("/usr/lib/systemd/systemd", REF + 101),
            stamp("/usr/lib/systemd/system-generators/g", REF + 102),
            stamp("/usr/sbin/nft", REF + 103),
        ]
        self.assertEqual(
            at.judge_flow(reads, end=REF + 100, control=self.control),
            [at.Finding(at.END, "/usr/sbin/nft", REF + 103, "f")],
        )

    def test_controls_merge_by_point(self) -> None:
        other = at.Control(stop=frozenset({"/a"}), start=frozenset({"/b"}))
        merged = at.merge([self.control, other])
        self.assertIn("/a", merged.stop)
        self.assertIn("/b", merged.start)
        self.assertNotIn("/a", merged.start)

    def test_links_are_findings_of_their_own(self) -> None:
        link = at.Finding(at.CHECK, "/etc/os-release", REF + 1, "l")
        program = at.Finding(at.WAY_IN, "/usr/bin/nft", REF + 2, "f")
        folder = at.Finding(at.WAY_IN, "/etc/modprobe.d", REF + 3, "d")
        self.assertEqual(
            at.split_links([link, program, folder]), ([program, folder], [link])
        )

    def test_udevd_s_listings_are_findings_of_their_own(self) -> None:
        rules = at.Finding(at.CHECK, "/usr/lib/udev/rules.d", REF + 1, "d")
        links = at.Finding(at.CHECK, "/etc/systemd/network", REF + 1, "d")
        rule = at.Finding(at.CHECK, "/usr/lib/udev/rules.d/60-block.rules", REF, "f")
        other = at.Finding(at.WAY_IN, "/etc/udev", REF + 2, "d")
        self.assertEqual(
            at.split_udevd([rules, links, rule, other]),
            ([rule, other], [rules, links]),
        )

    def test_a_finding_names_the_step_before_it(self) -> None:
        finding = at.Finding(at.WAY_IN, "/usr/bin/ip", REF + 3, "f")
        text = at.describe([finding], [("stop", REF + 9), ("activate", REF + 1)])
        self.assertIn("/usr/bin/ip (f)", text)
        self.assertTrue(text.endswith("after activate"), text)
        self.assertEqual(
            at.as_json([finding]),
            [
                {
                    "window": "way in",
                    "path": "/usr/bin/ip",
                    "atime": REF + 3,
                    "kind": "f",
                }
            ],
        )


class WalkTest(unittest.TestCase):
    def test_mountinfo_fields_are_unescaped(self) -> None:
        line = "36 1 254:1 / /mnt/a\\040b rw,relatime shared:1 - ext4 /dev/vd\\134a1 rw"
        self.assertEqual(
            walk.parse_mountinfo(line + "\nbroken\n"),
            [("/mnt/a b", "ext4", "/dev/vd\\a1")],
        )

    def test_a_walk_lists_its_root_and_stays_out_of_covered_directories(self) -> None:
        with tempfile.TemporaryDirectory() as top:
            os.makedirs(os.path.join(top, "a", "b"))
            os.makedirs(os.path.join(top, "covered", "inside"))
            open(os.path.join(top, "a", "b", "f"), "w").close()
            os.symlink("a", os.path.join(top, "link"))
            seen = {
                path: walk.kind(st.st_mode)
                for path, st in walk.walk(
                    top, frozenset({os.path.join(top, "covered")})
                )
            }
        self.assertEqual(seen[top], "d")
        self.assertEqual(seen[os.path.join(top, "a", "b", "f")], "f")
        self.assertEqual(seen[os.path.join(top, "link")], "l")
        self.assertNotIn(os.path.join(top, "covered"), seen)
        self.assertNotIn(os.path.join(top, "covered", "inside"), seen)

    def test_a_skipped_directory_is_neither_aged_nor_listed(self) -> None:
        with tempfile.TemporaryDirectory() as top:
            tools = os.path.join(top, "tools")
            os.makedirs(tools)
            open(os.path.join(tools, "helper"), "w").close()
            aged = walk.age(2 * 86400, [top], frozenset({tools}))
            self.assertEqual(aged["aged"], 1)
            listed = walk.listing(0, [top], frozenset({tools}))
        self.assertEqual(listed["walked"], 1)

    def test_an_aged_tree_lists_only_what_was_read_after_the_reference(self) -> None:
        with tempfile.TemporaryDirectory() as top:
            old = os.path.join(top, "old")
            new = os.path.join(top, "new")
            for path in (old, new):
                with open(path, "w") as handle:
                    handle.write("x")
            os.symlink("old", os.path.join(top, "link"))
            mtime = os.lstat(old).st_mtime_ns
            aged = walk.age(2 * 86400, [top])
            self.assertEqual((aged["aged"], aged["failed"]), (4, 0))
            self.assertEqual(os.lstat(old).st_mtime_ns, mtime)
            ref = os.lstat(old).st_atime_ns + 1
            os.utime(new, ns=(ref + 5, os.lstat(new).st_mtime_ns))
            listed = at.parse_listing(json.dumps(walk.listing(ref, [top])))
        self.assertEqual(listed.walked, 4)
        self.assertEqual([s.path for s in listed.stamps], [new])

    def test_a_listing_written_to_a_file_comes_back_whole_in_pieces(self) -> None:
        with tempfile.TemporaryDirectory() as top, tempfile.TemporaryDirectory() as run:
            for n in range(30):
                open(os.path.join(top, f"file-{n}"), "w").close()
            out = os.path.join(run, "listing.json")
            printed = io.StringIO()
            with contextlib.redirect_stdout(printed):
                status = walk.main(
                    ["--skip", os.path.join(top, "file-7"), "--out", out]
                    + ["list", "0", top]
                )
            self.assertEqual(status, 0)
            receipt = at.parse_receipt(printed.getvalue())
            self.assertEqual(json.loads(printed.getvalue())["file"], out)
            self.assertEqual(receipt.size, os.path.getsize(out))
            pieces = []
            for offset, length in at.pieces_of(receipt.size, 100):
                answer = io.TextIOWrapper(io.BytesIO(), encoding="ascii")
                with contextlib.redirect_stdout(answer):
                    status = walk.main(["piece", out, str(offset), str(length)])
                self.assertEqual(status, 0)
                answer.flush()
                pieces.append(answer.buffer.getvalue().decode("ascii"))
            self.assertGreater(len(pieces), 10)
            listed = at.parse_listing(at.join_pieces(receipt, pieces))
            direct = at.parse_listing(json.dumps(walk.listing(0, [top])))
        self.assertEqual(listed.walked, 30)
        self.assertEqual(
            [s.path for s in listed.stamps],
            [s.path for s in direct.stamps if not s.path.endswith("file-7")],
        )

    def test_a_piece_is_the_bytes_asked_for_and_ends_with_the_file(self) -> None:
        with tempfile.TemporaryDirectory() as run:
            path = os.path.join(run, "file")
            with open(path, "wb") as handle:
                handle.write(b"0123456789")
            self.assertEqual(walk.piece(path, 0, 4), b"0123")
            self.assertEqual(walk.piece(path, 8, 4), b"89")
            self.assertEqual(walk.piece(path, 10, 4), b"")

    def test_a_receipt_names_the_file_s_size_and_digest(self) -> None:
        with tempfile.TemporaryDirectory() as run:
            out = os.path.join(run, "out.json")
            receipt = walk.write_out({"mounts": ["/"]}, out)
            with open(out, "rb") as handle:
                data = handle.read()
        self.assertEqual(data, b'{"mounts": ["/"]}\n')
        self.assertEqual(
            receipt,
            {
                "file": out,
                "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            },
        )


if __name__ == "__main__":
    unittest.main()
