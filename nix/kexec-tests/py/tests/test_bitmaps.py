"""The window over a run's drives: offline bitmaps, the QMP way for raw
drives, the liveness checks, the cut and the reads."""

from __future__ import annotations

import json
import queue
import unittest
from pathlib import Path
from typing import Any

from nails_kexec import bitmaps
from nails_kexec.bitmaps import Image

from .fakes import FakeQmp, FakeTools, drive

COUNTERS = ("unmap_operations", "unmap_bytes")


def window(tools: FakeTools, log: list[str]) -> bitmaps.Window:
    ticks = iter(range(10_000))
    return bitmaps.Window(
        "qemu-img",
        log.append,
        tools,
        clock=lambda: float(next(ticks)),
        sleep=lambda _s: None,
    )


class PrepareTest(unittest.TestCase):
    def test_qcow2_drives_get_an_offline_bitmap_of_one_sector_grain(self) -> None:
        qmp = FakeQmp([])
        tools = FakeTools(qmp)
        log: list[str] = []
        paused = window(tools, log).prepare(
            [Image("hidden", Path("/s/hidden.qcow2"), "qcow2")]
        )
        self.assertFalse(paused)
        self.assertEqual(
            tools.calls,
            [
                [
                    "qemu-img",
                    "bitmap",
                    "--add",
                    "--enable",
                    "-g",
                    "512",
                    "/s/hidden.qcow2",
                    "kexec-strict",
                ]
            ],
        )

    def test_the_window_line_comes_before_any_bitmap(self) -> None:
        events: list[str] = []
        qmp = FakeQmp([])
        tools = FakeTools(qmp)

        def runner(argv: list[str]) -> str:
            events.append("tool")
            return tools(argv)

        found = bitmaps.Window("qemu-img", events.append, runner)
        found.prepare([Image("a", Path("a.qcow2"), "qcow2")])
        self.assertEqual(events, ["kexec oracle: window opened on a", "tool"])

    def test_a_raw_drive_asks_for_a_paused_start(self) -> None:
        tools = FakeTools(FakeQmp([]))
        paused = window(tools, []).prepare([Image("vars", Path("vars.fd"), "raw")])
        self.assertTrue(paused)
        self.assertEqual(tools.calls, [])

    def test_an_unknown_format_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            window(FakeTools(FakeQmp([])), []).prepare([Image("a", Path("a"), "vmdk")])


class StartTest(unittest.TestCase):
    def test_a_raw_drive_gets_its_bitmap_at_prelaunch_then_qemu_runs(self) -> None:
        qmp = FakeQmp(
            [drive("vars", "#v", "/s/vars.fd"), drive("d", "#d", "/s/d.qcow2")],
            "prelaunch",
        )
        qmp.offline("#d", bitmaps.FIRST)
        tools = FakeTools(qmp)
        found = window(tools, [])
        self.assertTrue(
            found.prepare(
                [
                    Image("vars", Path("/s/vars.fd"), "raw"),
                    Image("d", Path("/s/d.qcow2"), "qcow2"),
                ]
            )
        )
        found.start(qmp)
        self.assertEqual(qmp.status, "running")
        self.assertIn(("#v", bitmaps.FIRST), qmp.bitmaps)
        self.assertEqual(qmp.sent[-1], "cont")

    def test_a_raw_drive_with_qemu_already_running_is_refused(self) -> None:
        qmp = FakeQmp([drive("vars", "#v", "/s/vars.fd")], "running")
        found = window(FakeTools(qmp), [])
        found.prepare([Image("vars", Path("/s/vars.fd"), "raw")])
        with self.assertRaisesRegex(RuntimeError, "not paused"):
            found.start(qmp)

    def test_a_bitmap_qemu_did_not_load_is_refused(self) -> None:
        # snapshot=on keeps the image's bitmap out of use: it records nothing.
        qmp = FakeQmp([drive("d", "#d", "/s/d.qcow2")])
        qmp.offline("#d", bitmaps.FIRST)
        found = window(FakeTools(qmp, flags=["auto"]), [])
        found.prepare([Image("d", Path("/s/d.qcow2"), "qcow2")])
        with self.assertRaisesRegex(RuntimeError, "did not load its bitmap"):
            found.start(qmp)

    def test_a_drive_without_a_recording_bitmap_is_refused(self) -> None:
        qmp = FakeQmp([drive("d", "#d", "/s/d.qcow2")])
        found = window(FakeTools(qmp), [])
        found.prepare([Image("d", Path("/s/d.qcow2"), "qcow2")])
        with self.assertRaisesRegex(RuntimeError, "no recording kexec-strict"):
            found.start(qmp)

    def test_a_writable_drive_the_harness_did_not_make_is_refused(self) -> None:
        qmp = FakeQmp([drive("d", "#d", "/s/d.qcow2"), drive("x", "#x", "/s/x.qcow2")])
        qmp.offline("#d", bitmaps.FIRST)
        found = window(FakeTools(qmp), [])
        found.prepare([Image("d", Path("/s/d.qcow2"), "qcow2")])
        with self.assertRaisesRegex(
            RuntimeError, r"lists the writable drives \['d', 'x'\]"
        ):
            found.start(qmp)

    def test_a_read_only_drive_is_not_judged(self) -> None:
        qmp = FakeQmp(
            [drive("d", "#d", "/s/d.qcow2"), drive("iso", "#i", "/s/i.iso", ro=True)]
        )
        qmp.offline("#d", bitmaps.FIRST)
        found = window(FakeTools(qmp), [])
        found.prepare([Image("d", Path("/s/d.qcow2"), "qcow2")])
        found.start(qmp)
        self.assertEqual(found.reads.drives, ["d"])


class EndTest(unittest.TestCase):
    def started(self) -> tuple[FakeQmp, bitmaps.Window, list[str]]:
        qmp = FakeQmp([drive("d", "#d", "/s/d.qcow2")])
        qmp.offline("#d", bitmaps.FIRST)
        log: list[str] = []
        found = window(FakeTools(qmp), log)
        found.prepare([Image("d", Path("/s/d.qcow2"), "qcow2")])
        found.start(qmp)
        return qmp, found, log

    def test_the_cut_starts_a_phase_on_every_drive_at_once(self) -> None:
        qmp, found, _log = self.started()
        qmp.write("#d", 0, 512)
        found.cut(qmp, "breach")
        qmp.write("#d", 4096, 512)
        qmp.power_off()
        found.wait_for_power_off(qmp)
        reads = found.finish(qmp)
        self.assertEqual(reads.phases, ["strict", "breach"])
        self.assertEqual(reads.ranges[("d", "strict")], [(0, 512)])
        self.assertEqual(reads.ranges[("d", "breach")], [(4096, 512)])
        self.assertEqual(reads.end, "guest-shutdown")
        self.assertEqual(reads.unmaps_after, {"d": (0, 0)})

    def test_after_the_exit_the_offline_bitmap_must_be_stored_back_clean(
        self,
    ) -> None:
        qmp, found, _log = self.started()
        tools = found.runner
        assert isinstance(tools, FakeTools)
        # Disabled at the read, the bitmap is stored with no flag at all.
        for flags in ([], ["auto"]):
            tools.flags = flags
            found.closed()
            self.assertEqual(found.reads.errors, [])
        tools.flags = ["in-use", "auto"]
        found.closed()
        self.assertEqual(len(found.reads.errors), 1)
        self.assertIn("was not stored back clean", found.reads.errors[0])
        self.assertEqual(tools.calls[-1][:3], ["qemu-img", "info", "--output=json"])

    def test_a_power_off_without_its_event_is_an_oracle_error(self) -> None:
        qmp, found, log = self.started()
        qmp.status = "shutdown"
        found.wait_for_power_off(qmp)
        self.assertEqual(
            found.reads.errors, ["QEMU paused at a power-off without a SHUTDOWN event"]
        )
        self.assertIn("kexec oracle: error: QEMU paused", log[-1])

    def test_no_power_off_runs_out_of_time(self) -> None:
        qmp, found, _log = self.started()
        with self.assertRaises(TimeoutError):
            found.wait_for_power_off(qmp, timeout=3)

    def test_a_panic_stops_qemu_and_is_the_end(self) -> None:
        qmp, found, _log = self.started()
        found.stop_at_panic(qmp)
        self.assertEqual(qmp.status, "paused")
        self.assertEqual(found.reads.end, "panic")

    def test_a_bitmap_that_is_gone_is_an_oracle_error(self) -> None:
        qmp, found, _log = self.started()
        qmp.write("#d", 0, 512)
        qmp.power_off()
        found.wait_for_power_off(qmp)
        del qmp.bitmaps[("#d", bitmaps.FIRST)]
        qmp.bitmaps[("#d", "other")] = {"recording": False, "ranges": []}
        original = qmp.send

        def send(command: str, args: dict[str, Any] | None = None) -> Any:
            if command == "transaction":
                return {}
            return original(command, args)

        qmp.send = send  # type: ignore[method-assign]
        reads = found.finish(qmp)
        self.assertEqual(len(reads.errors), 1)
        self.assertIn("bitmap kexec-strict is gone", reads.errors[0])
        self.assertNotIn(("d", "strict"), reads.ranges)


class ParseTest(unittest.TestCase):
    def test_offline_bitmaps(self) -> None:
        text = json.dumps(
            {
                "format-specific": {
                    "data": {
                        "bitmaps": [
                            {"name": "kexec-strict", "flags": ["in-use", "auto"]}
                        ]
                    }
                }
            }
        )
        self.assertEqual(
            bitmaps.offline_bitmaps(text), {"kexec-strict": ["in-use", "auto"]}
        )
        self.assertEqual(bitmaps.offline_bitmaps("{}"), {})

    def test_unmaps(self) -> None:
        stats = [
            {"device": "d", "stats": {"unmap_operations": 2, "unmap_bytes": 8192}},
            {"device": "", "node-name": "#n", "stats": dict.fromkeys(COUNTERS, 0)},
            {"device": "", "stats": {}},
        ]
        self.assertEqual(bitmaps.unmaps(stats), {"d": (2, 8192), "#n": (0, 0)})

    def test_a_drive_without_both_counters_is_left_out(self) -> None:
        # The verdict then fails the run with an oracle error for it, where
        # a counter read as 0 would let a discard pass unseen.
        stats: list[dict[str, Any]] = [
            {"device": "hidden", "stats": {"unmap_operations": 0}},
            {"device": "other", "stats": {"unmap_bytes": 0}},
            {"device": "third"},
        ]
        self.assertEqual(bitmaps.unmaps(stats), {})


class DriverQmpTest(unittest.TestCase):
    def test_sends_through_the_machine_s_client_and_drains_its_events(self) -> None:
        class Client:
            def __init__(self) -> None:
                self.pending_events: queue.Queue[dict[str, Any]] = queue.Queue()

            def send(self, command: str, args: dict[str, Any]) -> dict[str, Any]:
                return {"return": {"command": command, "args": args}}

        class Machine:
            qmp_client = Client()

        machine = Machine()
        machine.qmp_client.pending_events.put({"event": "SHUTDOWN"})
        qmp = bitmaps.DriverQmp(machine)
        self.assertEqual(qmp.send("x"), {"command": "x", "args": {}})
        self.assertEqual(qmp.events(), [{"event": "SHUTDOWN"}])
        self.assertEqual(qmp.events(), [])


if __name__ == "__main__":
    unittest.main()
