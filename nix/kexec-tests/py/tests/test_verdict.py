"""The strict verdict, fed by the window over stand-ins for QEMU and qemu-img."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from nails_e2e import blockwrites
from nails_kexec import bitmaps, layout, verdict
from nails_kexec.bitmaps import Image, Reads
from nails_kexec.layout import Extent

from .fakes import FakeQmp, FakeTools, drive

LAYOUT = layout.load()
EXTENT = LAYOUT.data_area("shared", "luks2")
BEFORE, AFTER = LAYOUT.breach_sectors("shared", "luks2")
CANARIES = verdict.Canaries(("tok",), frozenset({"hidden"}), frozenset({"hidden"}))


def run_window(
    blocks: list[dict[str, object]],
    images: list[Image],
    writes: list[tuple[str, int, int]],
    breach: list[tuple[str, int, int]] | None = None,
    reason: str = "guest-shutdown",
) -> tuple[Reads, list[str]]:
    """A run of a window: the drives QEMU lists, the guest's writes in the
    strict phase and in the breach phase, and its power-off."""
    qmp = FakeQmp(blocks)
    tools = FakeTools(qmp)
    log: list[str] = []
    window = bitmaps.Window("qemu-img", log.append, tools, sleep=lambda _s: None)
    paused = window.prepare(images)
    assert not paused
    for block in blocks:
        inserted = block["inserted"]
        assert isinstance(inserted, dict)
        if not inserted.get("ro"):
            qmp.offline(str(inserted["node-name"]), bitmaps.FIRST)
    window.start(qmp)
    for node, offset, length in writes:
        qmp.write(node, offset, length)
    if breach is not None:
        window.cut(qmp, verdict.BREACH_PHASE)
        for node, offset, length in breach:
            qmp.write(node, offset, length)
    qmp.power_off(reason)
    window.wait_for_power_off(qmp, timeout=5)
    return window.finish(qmp), log


class EveryWritableDriveIsJudgedTest(unittest.TestCase):
    """No drive is set aside by its file name or its serial."""

    def test_a_write_to_an_extra_disk_outside_the_extent_fails(self) -> None:
        # The landed oracle counts an empty<N>.qcow2 as the hidden volume's
        # until a session names it; the strict verdict judges it.
        blocks = [
            drive("hidden", "#h", "/run/vm-state/hidden.qcow2"),
            drive("drive2", "#e", "/run/vm-state/empty0.qcow2"),
        ]
        images = [
            Image("hidden", Path("hidden.qcow2"), "qcow2"),
            Image("drive2", Path("empty0.qcow2"), "qcow2"),
        ]
        reads, _log = run_window(
            blocks,
            images,
            [("#h", EXTENT.offset, 4096), ("#e", 1 << 20, 512)],
        )
        found = verdict.judge(
            reads, verdict.Expect("hidden", EXTENT), canaries=CANARIES
        )
        self.assertFalse(found.passed)
        self.assertEqual(
            found.findings,
            [
                "drive2: strict: 512 bytes in 1 ranges, sectors 2048 outside the "
                "allowed extent"
            ],
        )

    def test_the_hidden_volume_s_drive_is_judged_outside_its_data_area(self) -> None:
        blocks = [drive("hidden", "#h", "/s/hidden.qcow2")]
        reads, _log = run_window(
            blocks,
            [Image("hidden", Path("hidden.qcow2"), "qcow2")],
            # The LUKS header's last sector and the data area's first.
            [("#h", EXTENT.offset - 512, 1024)],
        )
        found = verdict.judge(
            reads, verdict.Expect("hidden", EXTENT), canaries=CANARIES
        )
        self.assertEqual(
            found.findings,
            [
                "hidden: strict: 512 bytes in 1 ranges, sectors "
                f"{EXTENT.offset // 512 - 1} outside the allowed extent"
            ],
        )

    def test_the_oracle_core_sets_no_drive_aside_with_an_empty_hidden_set(self) -> None:
        blocks = [
            drive("a", "#a", "/s/empty0.qcow2"),
            drive("b", "#b", "/s/empty1.qcow2"),
            drive("c", "#c", "/s/ro.qcow2", ro=True),
        ]
        self.assertEqual([d.device for d in bitmaps.writable(blocks)], ["a", "b"])
        # The landed oracle's own default sets them aside: the reason the
        # window passes an empty hidden set.
        _judged, aside = blockwrites.drives(blocks)
        self.assertEqual([d.device for d in aside], ["a", "b"])

    def test_a_clean_run_passes_and_names_what_the_data_area_took(self) -> None:
        blocks = [drive("hidden", "#h", "/s/hidden.qcow2")]
        reads, log = run_window(
            blocks,
            [Image("hidden", Path("hidden.qcow2"), "qcow2")],
            [("#h", EXTENT.offset, 8192), ("#h", EXTENT.end - 512, 512)],
            breach=[
                ("#h", BEFORE, 512),
                ("#h", AFTER, 512),
                ("#h", EXTENT.offset, 512),
            ],
        )
        found = verdict.judge(
            reads,
            verdict.Expect("hidden", EXTENT, breach=(BEFORE, AFTER)),
            canaries=CANARIES,
        )
        self.assertTrue(found.passed, found)
        self.assertEqual(found.notes, ["the hidden data area took 8704 bytes"])
        self.assertEqual(log[0], "kexec oracle: window opened on hidden")


class RuleTest(unittest.TestCase):
    """Each rule on Reads made by hand."""

    def reads(self, **ranges: list[tuple[int, int]]) -> Reads:
        found = Reads(drives=["hidden", "other"], phases=["strict"])
        found.ranges = {
            ("hidden", "strict"): [(EXTENT.offset, 512)],
            ("other", "strict"): [],
        }
        for key, value in ranges.items():
            drive_, phase = key.split("__")
            found.ranges[(drive_, phase)] = value
        found.end = "guest-shutdown"
        found.unmaps_before = {"hidden": (0, 0), "other": (0, 0)}
        found.unmaps_after = {"hidden": (0, 0), "other": (0, 0)}
        return found

    def judge(
        self, reads: Reads, expect: verdict.Expect, **kwargs: object
    ) -> verdict.Verdict:
        kwargs.setdefault("canaries", CANARIES)
        return verdict.judge(reads, expect, **kwargs)  # type: ignore[arg-type]

    def test_the_verdict_is_strict_and_has_no_report_mode(self) -> None:
        self.assertEqual(verdict.KEXEC_VERDICT, blockwrites.STRICT)

    def test_a_data_area_with_no_write_means_the_bitmap_was_not_live(self) -> None:
        found = self.judge(
            self.reads(hidden__strict=[]), verdict.Expect("hidden", EXTENT)
        )
        self.assertIn("the data area took no write", found.findings[0])

    def test_a_run_that_must_stop_may_not_touch_the_data_area(self) -> None:
        expect = verdict.Expect("hidden", EXTENT, reaches_hidden=False)
        self.assertIn("must stop before", self.judge(self.reads(), expect).findings[0])
        self.assertTrue(self.judge(self.reads(hidden__strict=[]), expect).passed)

    def test_a_run_with_no_hidden_drive_judges_every_drive_without_an_extent(
        self,
    ) -> None:
        expect = verdict.Expect("", Extent(0, 0), reaches_hidden=False)
        found = self.judge(self.reads(), expect)
        self.assertEqual(
            found.findings,
            [
                f"hidden: strict: 512 bytes in 1 ranges, sectors {EXTENT.offset // 512}"
                " outside the allowed extent"
            ],
        )

    def test_the_breach_must_show_exactly_its_two_sectors(self) -> None:
        expect = verdict.Expect("hidden", EXTENT, breach=(BEFORE, AFTER))
        good = self.reads(
            hidden__breach=[(BEFORE, 512), (AFTER, 512)], other__breach=[]
        )
        good.phases = ["strict", "breach"]
        self.assertTrue(self.judge(good, expect).passed)
        for hidden_breach, other_breach in (
            ([(BEFORE, 512)], []),
            ([(BEFORE, 512), (AFTER, 1024)], []),
            ([(BEFORE - 512, 1024), (AFTER, 512)], []),
            ([(BEFORE, 512), (AFTER, 512)], [(0, 512)]),
        ):
            with self.subTest(hidden=hidden_breach, other=other_breach):
                bad = self.reads(
                    hidden__breach=hidden_breach, other__breach=other_breach
                )
                bad.phases = ["strict", "breach"]
                self.assertFalse(self.judge(bad, expect).passed)

    def test_a_missing_phase_or_read_is_an_oracle_error(self) -> None:
        expect = verdict.Expect("hidden", EXTENT, breach=(BEFORE, AFTER))
        found = self.judge(self.reads(), expect)
        self.assertIn("the window had the phases ['strict']", found.errors[0])
        reads = self.reads()
        del reads.ranges[("other", "strict")]
        found = self.judge(reads, verdict.Expect("hidden", EXTENT))
        self.assertEqual(found.errors, ["other: the strict phase was not read"])

    def test_the_end_must_be_the_expected_one(self) -> None:
        for end in ("guest-reset", "guest-panic", None):
            with self.subTest(end=end):
                reads = self.reads()
                reads.end = end
                found = self.judge(reads, verdict.Expect("hidden", EXTENT))
                self.assertFalse(found.passed)
        reads = self.reads(hidden__strict=[])
        reads.end = "panic"
        expect = verdict.Expect("hidden", EXTENT, reaches_hidden=False, end="panic")
        self.assertTrue(self.judge(reads, expect).passed)

    def test_an_unmap_in_the_window_fails_and_missing_counters_are_errors(self) -> None:
        reads = self.reads()
        reads.unmaps_after = {"hidden": (1, 4096), "other": (0, 0)}
        found = self.judge(reads, verdict.Expect("hidden", EXTENT))
        self.assertIn(
            "unmap operations and bytes went from (0, 0) to (1, 4096)",
            found.findings[0],
        )
        reads.unmaps_after = {"hidden": (0, 0)}
        found = self.judge(reads, verdict.Expect("hidden", EXTENT))
        self.assertEqual(found.errors, ["other: no unmap counters"])
        # A reply without the counters is no reply of zeros.
        reads.unmaps_after = bitmaps.unmaps(
            [{"device": "hidden", "stats": {}}, {"device": "other"}]
        )
        found = self.judge(reads, verdict.Expect("hidden", EXTENT))
        self.assertEqual(
            found.errors, ["hidden: no unmap counters", "other: no unmap counters"]
        )

    def test_canaries_found_or_not_scanned_fail(self) -> None:
        reads = self.reads()
        expect = verdict.Expect("hidden", EXTENT)
        self.assertEqual(verdict.judge(reads, expect).errors, ["no canary scan ran"])
        hit = verdict.Canaries(
            ("tok",), frozenset({"hidden"}), frozenset({"hidden"}), (("hidden", "tok"),)
        )
        self.assertEqual(
            verdict.judge(reads, expect, canaries=hit).findings,
            ["hidden: holds the canary token tok"],
        )
        partial = verdict.Canaries(
            ("tok",), frozenset({"hidden", "plain:decoy"}), frozenset({"hidden"})
        )
        self.assertEqual(
            verdict.judge(reads, expect, canaries=partial).errors,
            ["the canary scan left out plain:decoy"],
        )

    def test_the_decoy_down_phase_is_judged_by_the_control(self) -> None:
        reads = self.reads(root__strict=[], **{"root__decoy-down": [(0, 4096)]})
        reads.drives = ["hidden", "other", "root"]
        reads.phases = ["decoy-up", "decoy-down", "strict"]
        for each in reads.drives:
            # The decoy's own boot writes anywhere, and is never judged.
            reads.ranges[(each, "decoy-up")] = [(0, 1 << 20)]
        reads.ranges[("hidden", "decoy-down")] = []
        reads.ranges[("other", "decoy-down")] = []
        reads.unmaps_before["root"] = reads.unmaps_after["root"] = (0, 0)
        expect = verdict.Expect("hidden", EXTENT)
        ok = verdict.DecoyDown("root", frozenset({"a"}), frozenset({"a", "b"}))
        self.assertTrue(self.judge(reads, expect, decoy_down=ok).passed)
        extra = verdict.DecoyDown("root", frozenset({"a", "c"}), frozenset({"a"}))
        self.assertIn(
            "beyond the control run: c",
            self.judge(reads, expect, decoy_down=extra).findings[0],
        )
        none = verdict.DecoyDown("root", frozenset(), None)
        self.assertIn(
            "no control run", self.judge(reads, expect, decoy_down=none).errors[0]
        )
        atime = verdict.DecoyDown("root", frozenset(), frozenset(), ("/etc/x",))
        self.assertIn("/etc/x", self.judge(reads, expect, decoy_down=atime).findings[0])
        reads.ranges[("root", "decoy-down")] = []
        self.assertIn(
            "was not live", self.judge(reads, expect, decoy_down=ok).errors[0]
        )
        reads.phases = ["decoy-down", "strict"]
        self.assertIn("phases", self.judge(reads, expect, decoy_down=ok).errors[0])

    def test_window_errors_fail_the_run(self) -> None:
        reads = self.reads()
        reads.errors = ["the window could not be read: boom"]
        found = self.judge(reads, verdict.Expect("hidden", EXTENT))
        self.assertEqual(found.errors, ["the window could not be read: boom"])


class RebootedTest(unittest.TestCase):
    """The verdict of a run in which the decoy restarts as usual into an
    image an entry left loaded."""

    def reads(self, strict: list[tuple[int, int]]) -> Reads:
        found = Reads(
            drives=["flow", "pflash1"], phases=["decoy-up", "decoy-down", "strict"]
        )
        # The decoy's boot, the entry up to the kill and the decoy's own
        # restart write anywhere: none of it is judged.
        found.ranges = {
            ("flow", "decoy-up"): [(0, 1 << 20)],
            ("flow", "decoy-down"): [(0, 4096), (EXTENT.offset, 512)],
            ("flow", "strict"): strict,
            ("pflash1", "decoy-up"): [(0, 512)],
            ("pflash1", "decoy-down"): [(0, 512)],
            ("pflash1", "strict"): [],
        }
        found.end = "guest-shutdown"
        found.unmaps_before = {"flow": (0, 0), "pflash1": (0, 0)}
        found.unmaps_after = {"flow": (0, 0), "pflash1": (0, 0)}
        return found

    def judge(self, reads: Reads, reaches: bool) -> verdict.Verdict:
        drives = frozenset({"flow", "pflash1"})
        canaries = verdict.Canaries(("tok",), drives, drives)
        expect = verdict.Expect("flow", EXTENT, reaches_hidden=reaches)
        return verdict.judge(reads, expect, canaries=canaries, rebooted=True)

    def test_a_stale_image_writes_nothing_in_the_strict_phase(self) -> None:
        found = self.judge(self.reads([]), reaches=False)
        self.assertTrue(found.passed, found)
        inside = self.judge(self.reads([(EXTENT.offset, 4096)]), reaches=False)
        self.assertIn("must stop before the hidden system", inside.findings[0])
        outside = self.judge(self.reads([(0, 4096)]), reaches=False)
        self.assertIn("outside the allowed extent", outside.findings[0])

    def test_the_control_writes_only_inside_the_data_area(self) -> None:
        found = self.judge(self.reads([(EXTENT.offset, 4096)]), reaches=True)
        self.assertTrue(found.passed, found)
        self.assertIn("not live", self.judge(self.reads([]), reaches=True).findings[0])

    def test_the_phases_must_be_the_decoys_two_then_the_strict_one(self) -> None:
        reads = self.reads([])
        reads.phases = ["decoy-up", "strict"]
        self.assertIn("the window had the phases", self.judge(reads, False).errors[0])
        reads = self.reads([])
        expect = verdict.Expect("flow", EXTENT, reaches_hidden=False)
        drives = frozenset({"flow", "pflash1"})
        canaries = verdict.Canaries(("tok",), drives, drives)
        plain = verdict.judge(reads, expect, canaries=canaries)
        self.assertIn("the window had the phases", plain.errors[0])


class PowerOffTest(unittest.TestCase):
    """The verdict of a run that ends in the decoy's own power-off."""

    def reads(self) -> Reads:
        found = Reads(drives=["flow", "pflash1"], phases=["decoy-up", "decoy-down"])
        # The decoy's boot, and its power-off with no unmount, write anywhere:
        # neither is judged.
        found.ranges = {
            ("flow", "decoy-up"): [(0, 1 << 20)],
            ("flow", "decoy-down"): [(0, 4096), (EXTENT.offset, 512)],
            ("pflash1", "decoy-up"): [(0, 512)],
            ("pflash1", "decoy-down"): [],
        }
        found.end = "guest-shutdown"
        found.unmaps_before = {"flow": (0, 0), "pflash1": (0, 0)}
        found.unmaps_after = {"flow": (0, 0), "pflash1": (0, 0)}
        return found

    def canaries(self, *hits: tuple[str, str]) -> verdict.Canaries:
        drives = frozenset({"flow", "pflash1"})
        return verdict.Canaries(("tok",), drives, drives, tuple(hits))

    def test_a_power_off_passes_whatever_the_decoy_wrote(self) -> None:
        found = verdict.judge_power_off(self.reads(), self.canaries())
        self.assertTrue(found.passed, found)
        self.assertEqual((found.findings, found.errors), ([], []))

    def test_a_control_bounds_what_the_decoy_wrote(self) -> None:
        ordinary = frozenset({"a", "b"})
        within = verdict.DecoyDown("flow", frozenset({"a"}), ordinary)
        found = verdict.judge_power_off(self.reads(), self.canaries(), within)
        self.assertTrue(found.passed, found)
        beyond = verdict.DecoyDown("flow", frozenset({"a", "c"}), ordinary)
        found = verdict.judge_power_off(self.reads(), self.canaries(), beyond)
        self.assertEqual(len(found.findings), 1, found)
        self.assertIn("beyond the control run: c", found.findings[0])

    def test_the_end_must_be_the_guests_power_off(self) -> None:
        for end in ("guest-reset", "panic", "host-qmp-quit", None):
            with self.subTest(end=end):
                reads = self.reads()
                reads.end = end
                found = verdict.judge_power_off(reads, self.canaries())
                self.assertEqual(
                    found.findings,
                    [f"QEMU ended with {end or 'no shutdown'}, not guest-shutdown"],
                )

    def test_the_phases_must_be_the_decoys_and_each_read(self) -> None:
        reads = self.reads()
        reads.phases = ["decoy-up", "decoy-down", "strict"]
        found = verdict.judge_power_off(reads, self.canaries())
        self.assertIn("the window had the phases", found.errors[0])
        reads = self.reads()
        del reads.ranges[("pflash1", "decoy-down")]
        found = verdict.judge_power_off(reads, self.canaries())
        self.assertEqual(found.errors, ["pflash1: the decoy-down phase was not read"])

    def test_an_unmap_a_canary_or_an_oracle_error_fails(self) -> None:
        reads = self.reads()
        reads.unmaps_after = {"flow": (2, 8192), "pflash1": (0, 0)}
        found = verdict.judge_power_off(reads, self.canaries())
        self.assertIn("unmap operations and bytes went from", found.findings[0])
        reads.unmaps_after = {"flow": (0, 0)}
        found = verdict.judge_power_off(reads, self.canaries())
        self.assertEqual(found.errors, ["pflash1: no unmap counters"])
        found = verdict.judge_power_off(self.reads(), self.canaries(("flow", "tok")))
        self.assertEqual(found.findings, ["flow: holds the canary token tok"])
        found = verdict.judge_power_off(self.reads(), None)
        self.assertEqual(found.errors, ["no canary scan ran"])
        reads = self.reads()
        reads.errors = ["the window could not be read: boom"]
        found = verdict.judge_power_off(reads, self.canaries())
        self.assertEqual(found.errors, ["the window could not be read: boom"])


class RaiseTest(unittest.TestCase):
    def test_every_line_starts_with_the_oracle_mark_and_a_failure_raises(self) -> None:
        log: list[str] = []
        failing = verdict.Verdict(findings=["x"], errors=["y"], notes=["z"])
        with self.assertRaises(AssertionError):
            verdict.raise_on_kexec_findings(failing, log.append)
        self.assertEqual(
            log,
            [
                "kexec oracle: z",
                "kexec oracle: finding: x",
                "kexec oracle: error: y",
                "kexec oracle: verdict: fail",
            ],
        )
        log.clear()
        verdict.raise_on_kexec_findings(verdict.Verdict(), log.append)
        self.assertEqual(log, ["kexec oracle: verdict: pass"])


class ScanTest(unittest.TestCase):
    def test_finds_tokens_anywhere_in_a_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "disk.raw"
            image.write_bytes(b"\0" * 9000 + b"secret-1" + b"\0" * 100)
            self.assertEqual(
                verdict.scan(image, ["secret-1", "secret-2"]), {"secret-1"}
            )
            empty = Path(tmp) / "empty.raw"
            empty.write_bytes(b"")
            with self.assertRaises(ValueError):
                verdict.scan(empty, ["secret-1"])


class CrashTest(unittest.TestCase):
    """The verdict of a run that crashes the decoy kernel after the mute."""

    def reads(self, store: list[tuple[int, int]]) -> Reads:
        found = Reads(drives=["flow", "pflash1"], phases=["decoy-up", "decoy-down"])
        found.ranges = {
            ("flow", "decoy-up"): [(0, 1 << 20)],
            ("flow", "decoy-down"): [(0, 4096)],
            ("pflash1", "decoy-up"): [(0, 512)],
            ("pflash1", "decoy-down"): store,
        }
        found.end = None
        found.unmaps_before = {"flow": (0, 0), "pflash1": (0, 0)}
        found.unmaps_after = {"flow": (0, 0), "pflash1": (0, 0)}
        return found

    def canaries(self, *hits: tuple[str, str]) -> verdict.Canaries:
        drives = frozenset({"flow", "pflash1"})
        return verdict.Canaries(("tok",), drives, drives, tuple(hits))

    def test_muted_the_store_takes_no_byte_whatever_else_was_written(self) -> None:
        found = verdict.judge_crash(self.reads([]), "pflash1", True, self.canaries())
        self.assertTrue(found.passed, found)
        found = verdict.judge_crash(
            self.reads([(8192, 1024)]), "pflash1", True, self.canaries()
        )
        self.assertEqual(len(found.findings), 1)
        self.assertIn(
            "pflash1: the crash after the mute wrote 1024 bytes", found.findings[0]
        )

    def test_the_control_must_write_the_store(self) -> None:
        found = verdict.judge_crash(
            self.reads([(8192, 1024)]), "pflash1", False, self.canaries()
        )
        self.assertTrue(found.passed, found)
        found = verdict.judge_crash(self.reads([]), "pflash1", False, self.canaries())
        self.assertEqual(found.findings, [])
        self.assertIn("not live", found.errors[0])

    def test_phases_store_unmaps_and_canaries_are_held(self) -> None:
        reads = self.reads([])
        del reads.ranges[("pflash1", "decoy-down")]
        found = verdict.judge_crash(reads, "pflash1", False, self.canaries())
        self.assertEqual(found.errors, ["pflash1: the decoy-down phase was not read"])
        reads = self.reads([])
        reads.phases = ["decoy-up", "decoy-down", "strict"]
        found = verdict.judge_crash(reads, "pflash1", True, self.canaries())
        self.assertIn("the window had the phases", found.errors[0])
        found = verdict.judge_crash(self.reads([]), "vars", True, self.canaries())
        self.assertIn("vars: the variable store is not among the drives", found.errors)
        reads = self.reads([])
        reads.unmaps_after = {"flow": (1, 512), "pflash1": (0, 0)}
        found = verdict.judge_crash(reads, "pflash1", True, self.canaries())
        self.assertIn("unmap operations and bytes went from", found.findings[0])
        found = verdict.judge_crash(
            self.reads([]), "pflash1", True, self.canaries(("tok", "flow"))
        )
        self.assertFalse(found.passed)
        found = verdict.judge_crash(self.reads([]), "pflash1", True, None)
        self.assertEqual(found.errors, ["no canary scan ran"])


if __name__ == "__main__":
    unittest.main()
