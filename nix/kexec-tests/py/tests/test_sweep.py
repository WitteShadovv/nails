"""The device-number sweep against the hidden session's policy."""

from __future__ import annotations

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
    kind: str, major: int, minor: int, mknod: str, read: str = "-", write: str = "-"
) -> str:
    return f"sweep {kind} {major} {minor} mknod={mknod} read={read} write={write}"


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
    return "\n".join(lines + ["sweep done"]) + "\n"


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
        probes = sweep.parse_sweep(holding_sweep(devices, (("b", 254, 1),)))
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
        with self.assertRaisesRegex(ValueError, "did not finish"):
            sweep.parse_sweep(text.replace("sweep done\n", ""))
        partial = "\n".join(text.splitlines()[5:])
        self.assertEqual(len(sweep.judge(devices, OWN, sweep.parse_sweep(partial))), 5)
        with self.assertRaisesRegex(ValueError, "a bad sweep line"):
            sweep.parse_sweep("sweep b 7\nsweep done\n")


if __name__ == "__main__":
    unittest.main()
