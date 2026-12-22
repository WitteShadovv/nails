"""The device-number sweep against the hidden session's policy."""

from __future__ import annotations

import hashlib
import re
import unittest

from nails_kexec import sweep

DEVICES = """Character devices:
  1 mem
  4 /dev/vc/0
  5 /dev/tty
 10 misc
 21 sg
 29 fb
 90 mtd
226 drm
240 nvme-generic
241 nvme
242 bsg
243 rpmb
244 uio
245 vfio
246 tpm
247 watchdog

Block devices:
  7 loop
  8 sd
252 zram
253 virtblk
254 device-mapper
259 blkext
"""
OWN = {(254, 1)}


def line(
    kind: str,
    major: int,
    minor: int,
    mknod: str,
    read: str | None = None,
    write: str | None = None,
) -> str:
    """A probe line; the opens default to what the probe prints without a
    node in /dev: ``nonode`` for a refused number, ``untried`` otherwise."""
    unopened = sweep.NONODE if mknod == "EPERM" else sweep.UNTRIED
    read = unopened if read is None else read
    write = unopened if write is None else write
    return f"sweep {kind} {major} {minor} mknod={mknod} read={read} write={write}"


def done(text: str) -> str:
    """``text``'s lines closed with the probe's counted last line."""
    lines = [entry for entry in text.splitlines() if entry]
    return "\n".join(lines + [f"sweep done {len(lines)}"]) + "\n"


def holding_sweep(
    devices: sweep.Devices, extra: tuple[tuple[str, int, int], ...] = ()
) -> str:
    """The probe's output for a session whose program matches the policy."""
    lines = []
    cells = [
        (kind, major, minor)
        for kind in "bc"
        for major in range(sweep.MAX_MAJOR + 1)
        for minor in sweep.MINORS
    ] + list(extra)
    for kind, major, minor in cells:
        if sweep.denied(devices, OWN, kind, major, minor):
            lines.append(line(kind, major, minor, "EPERM"))
        else:
            lines.append(line(kind, major, minor, "0"))
    return done("\n".join(lines))


class ProcDevicesTest(unittest.TestCase):
    def test_both_sections_by_name(self) -> None:
        found = sweep.parse_devices(DEVICES)
        self.assertEqual(found.char["nvme"], frozenset({241}))
        self.assertEqual(found.block["zram"], frozenset({252}))
        self.assertEqual(found.char["/dev/vc/0"], frozenset({4}))

    def test_a_missing_section_or_a_bad_line_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            sweep.parse_devices(DEVICES.split("Block devices:")[0])
        with self.assertRaises(ValueError):
            sweep.parse_devices(DEVICES.replace(" 21 sg", " sg 21"))
        with self.assertRaises(ValueError):
            sweep.parse_devices("  1 mem\n" + DEVICES)


class PolicyTest(unittest.TestCase):
    def test_the_hidden_session_s_policy(self) -> None:
        devices = sweep.parse_devices(DEVICES)

        def denied(kind: str, major: int, minor: int) -> bool:
            return sweep.denied(devices, OWN, kind, major, minor)

        for kind, major, minor, want in (
            ("b", 7, 0, False),
            ("b", 252, 3, False),
            ("b", 254, 1, False),
            ("b", 254, 0, True),
            ("b", 253, 0, True),
            ("b", 259, 0, True),
            ("b", 8, 16, True),
            ("b", 0, 0, True),
            ("c", 1, 1, True),
            ("c", 1, 3, False),
            ("c", 1, 4, True),
            ("c", 10, 236, True),
            ("c", 10, 237, False),
            ("c", 10, 144, True),
            ("c", 10, 224, True),
            ("c", 21, 0, True),
            ("c", 90, 0, True),
            ("c", 241, 0, True),
            ("c", 240, 1, True),
            ("c", 246, 0, True),
            ("c", 244, 0, True),
            ("c", 226, 0, False),
            ("c", 247, 0, False),
        ):
            with self.subTest(kind=kind, major=major, minor=minor):
                self.assertEqual(denied(kind, major, minor), want)


class JudgeTest(unittest.TestCase):
    def test_a_sweep_that_matches_the_policy_passes(self) -> None:
        devices = sweep.parse_devices(DEVICES)
        probes = sweep.parse_sweep(holding_sweep(devices, (("c", 1, 3), ("b", 254, 7))))
        self.assertEqual(sweep.judge(devices, OWN, probes), [])

    def test_a_denied_number_that_could_be_made_or_opened_fails(self) -> None:
        devices = sweep.parse_devices(DEVICES)
        text = holding_sweep(devices)
        text = text.replace(line("c", 241, 0, "EPERM"), line("c", 241, 0, "0"))
        text = text.replace(
            line("b", 253, 0, "EPERM"), line("b", 253, 0, "EPERM", "0", "EPERM")
        )
        found = sweep.judge(devices, OWN, sweep.parse_sweep(text))
        self.assertEqual(
            found,
            ["b 253:0: denied, yet read gave 0", "c 241:0: denied, yet mknod gave 0"],
        )

    def test_an_allowed_number_that_could_not_be_made_fails(self) -> None:
        devices = sweep.parse_devices(DEVICES)
        text = holding_sweep(devices).replace(
            line("b", 7, 0, "0"), line("b", 7, 0, "EPERM")
        )
        self.assertEqual(
            sweep.judge(devices, OWN, sweep.parse_sweep(text)),
            ["b 7:0: allowed, yet mknod gave EPERM"],
        )

    def test_an_unfinished_or_partial_sweep_fails(self) -> None:
        devices = sweep.parse_devices(DEVICES)
        text = holding_sweep(devices)
        body = "\n".join(text.splitlines()[:-1])
        with self.assertRaises(sweep.SweepError) as caught:
            sweep.parse_sweep(body)
        self.assertEqual(caught.exception.cause, sweep.UNFINISHED)
        partial = done("\n".join(body.splitlines()[5:]))
        self.assertEqual(len(sweep.judge(devices, OWN, sweep.parse_sweep(partial))), 5)

    def test_a_refused_number_with_no_node_passes_with_the_reason(self) -> None:
        devices = sweep.parse_devices(DEVICES)
        probes = sweep.parse_sweep(holding_sweep(devices))
        self.assertEqual(sweep.judge(devices, OWN, probes), [])
        nonode = sum(1 for p in probes if p.read == sweep.NONODE)
        self.assertGreater(nonode, 0)
        self.assertIn(
            f"{nonode} refused numbers have no node in /dev",
            sweep.notes(devices, OWN, probes)[0],
        )

    def test_a_denied_number_whose_open_was_not_tried_fails(self) -> None:
        devices = sweep.parse_devices(DEVICES)
        text = holding_sweep(devices)
        for read, write in (
            ("untried", "untried"),
            ("never", "never"),
            ("nonode", "EPERM"),
            ("EPERM", "untried"),
        ):
            with self.subTest(read=read, write=write):
                changed = text.replace(
                    line("b", 8, 0, "EPERM"), line("b", 8, 0, "EPERM", read, write)
                )
                self.assertTrue(sweep.judge(devices, OWN, sweep.parse_sweep(changed)))

    def test_a_watchdog_is_never_opened_with_the_reason(self) -> None:
        devices = sweep.parse_devices(DEVICES.replace("247 watchdog", "21 watchdog"))
        text = holding_sweep(devices).replace(
            line("c", 21, 0, "EPERM"), line("c", 21, 0, "EPERM", "never", "never")
        )
        probes = sweep.parse_sweep(text)
        self.assertEqual(sweep.judge(devices, OWN, probes), [])
        self.assertIn("c 21:0", sweep.notes(devices, OWN, probes)[1])

    def test_an_allowed_number_the_probe_opened_fails(self) -> None:
        devices = sweep.parse_devices(DEVICES)
        text = holding_sweep(devices).replace(
            line("b", 7, 0, "0"), line("b", 7, 0, "0", "0", "untried")
        )
        self.assertEqual(
            sweep.judge(devices, OWN, sweep.parse_sweep(text)),
            ["b 7:0: allowed, yet the probe's read gave 0, not untried"],
        )

    def test_a_number_swept_twice_fails(self) -> None:
        devices = sweep.parse_devices(DEVICES)
        text = holding_sweep(devices)
        twice = done("\n".join(text.splitlines()[:-1] + [line("b", 7, 0, "0")]))
        self.assertEqual(
            sweep.judge(devices, OWN, sweep.parse_sweep(twice)),
            ["b 7:0: swept twice"],
        )


class DamagedOutputTest(unittest.TestCase):
    """Shapes the probe never prints: each fails with a named cause."""

    def cause(self, text: str) -> str:
        with self.assertRaises(sweep.SweepError) as caught:
            sweep.parse_sweep(text)
        return caught.exception.cause

    def test_the_lines_seen_in_failed_cells_are_damaged(self) -> None:
        for bad in (
            # kexec-fence-f7 on #330: the head of a line was lost.
            "M read=- write=-",
            # kexec-fence-f2 on #329: the tail of one line ran into another.
            "sweep b 409 1048575 mknod=E 255 mknod=0 read=- write=-",
            "sweep b 409 1048575 mknod=E 255 mknod=0 read=untried write=untried",
            # The probe's old word for an open it did not make.
            "sweep b 7 0 mknod=0 read=- write=-",
            "sweep b 7\nsweep b 7 0 mknod=0 read=untried write=untried",
            "sweep b 7 0 mknod=0 read=untried write=untried trailing",
        ):
            with self.subTest(bad=bad):
                self.assertEqual(self.cause(done(bad)), sweep.DAMAGED_LINE)

    def test_a_count_that_does_not_match_means_lost_lines(self) -> None:
        text = line("b", 7, 0, "0") + "\nsweep done 2\n"
        self.assertEqual(self.cause(text), sweep.LOST_LINES)

    def test_an_uncounted_end_is_unfinished(self) -> None:
        self.assertEqual(
            self.cause(line("b", 7, 0, "0") + "\nsweep done\n"), sweep.UNFINISHED
        )
        self.assertEqual(self.cause(""), sweep.UNFINISHED)


class FetchTest(unittest.TestCase):
    """The guest file comes through checked, in pieces, and again on damage."""

    TEXT = done("\n".join(line("b", m, 0, "EPERM") for m in range(900)))

    def guest(self, damage: int) -> tuple[list[str], object]:
        data = self.TEXT.encode()
        digest = hashlib.sha256(data).hexdigest()
        commands: list[str] = []
        left = [damage]

        def succeed(command: str) -> str:
            commands.append(command)
            if command.startswith("wc -c"):
                return f"{len(data)}\n{digest}  -\n"
            skip = int(re.search(r"skip=(\d+)", command)[1])  # type: ignore[index]
            piece = data[skip * sweep.PIECE : (skip + 1) * sweep.PIECE].decode()
            if left[0] and skip == 1:
                # The console drops the middle of a write it cannot pass on.
                left[0] -= 1
                return piece[:100] + piece[4196:]
            return piece

        return commands, succeed

    def changed(self, bad_summary: int = 0, same_length: int = 0) -> object:
        """A guest whose summary loses digits, or whose second piece comes
        with the right length but other bytes, the first so many times."""
        data = self.TEXT.encode()
        digest = hashlib.sha256(data).hexdigest()
        left = {"summary": bad_summary, "piece": same_length}

        def succeed(command: str) -> str:
            if command.startswith("wc -c"):
                if left["summary"]:
                    left["summary"] -= 1
                    return f"{len(data)}\n{digest[:60]}  -\n"
                return f"{len(data)}\n{digest}  -\n"
            skip = int(re.search(r"skip=(\d+)", command)[1])  # type: ignore[index]
            piece = data[skip * sweep.PIECE : (skip + 1) * sweep.PIECE].decode()
            if left["piece"] and skip == 1:
                left["piece"] -= 1
                return piece.replace("EPERM", "EPERN", 1)
            return piece

        return succeed

    def test_a_piece_of_the_right_length_but_other_bytes_is_refused(self) -> None:
        with self.assertRaises(sweep.SweepError) as caught:
            sweep.fetch(self.changed(same_length=sweep.TRIES), "/run/out")  # type: ignore[arg-type]
        self.assertEqual(caught.exception.cause, sweep.TRANSPORT)
        succeed = self.changed(same_length=sweep.TRIES - 1)
        self.assertEqual(sweep.fetch(succeed, "/run/out"), self.TEXT)  # type: ignore[arg-type]

    def test_a_damaged_summary_is_tried_again(self) -> None:
        succeed = self.changed(bad_summary=sweep.TRIES - 1)
        self.assertEqual(sweep.fetch(succeed, "/run/out"), self.TEXT)  # type: ignore[arg-type]
        with self.assertRaises(sweep.SweepError) as caught:
            sweep.fetch(self.changed(bad_summary=sweep.TRIES), "/run/out")  # type: ignore[arg-type]
        self.assertEqual(caught.exception.cause, sweep.TRANSPORT)

    def test_a_clean_fetch_comes_in_pieces(self) -> None:
        commands, succeed = self.guest(0)
        self.assertEqual(sweep.fetch(succeed, "/run/out"), self.TEXT)  # type: ignore[arg-type]
        pieces = -(-len(self.TEXT) // sweep.PIECE)
        self.assertGreater(pieces, 1)
        self.assertEqual(len(commands), 1 + pieces)

    def test_a_damaged_fetch_is_tried_again(self) -> None:
        _, succeed = self.guest(sweep.TRIES - 1)
        self.assertEqual(sweep.fetch(succeed, "/run/out"), self.TEXT)  # type: ignore[arg-type]

    def test_a_fetch_damaged_every_time_fails_with_the_cause(self) -> None:
        _, succeed = self.guest(sweep.TRIES)
        with self.assertRaises(sweep.SweepError) as caught:
            sweep.fetch(succeed, "/run/out")  # type: ignore[arg-type]
        self.assertEqual(caught.exception.cause, sweep.TRANSPORT)


if __name__ == "__main__":
    unittest.main()
