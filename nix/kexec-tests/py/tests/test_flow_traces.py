"""A handover cell's log shows the card's writes, and a failed one's traces."""

from __future__ import annotations

import inspect
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest import mock

from nails_kexec import flow

from .test_handover import RECORDED, SESSION_DOWN, lines

LINES = (
    "1@0.1 pci_cfg_write e1000e 00:02.0 @0x4 <- 0x402",
    "1@0.2 e1000e_core_ctrl_sw_reset",
    "1@0.3 pci_cfg_write e1000e 00:02.0 @0x4 <- 0x6",
)
WRITES = "kexec oracle: flow: the control's command writes of the card: 0x402 0x6"


class TraceLogTest(unittest.TestCase):
    def logged(self, traffic: bool, error: Exception | None) -> list[str]:
        said: list[str] = []

        def cell(*_: Any) -> None:
            work = Path(os.environ["TMPDIR"]) / "kexec-flow"
            work.mkdir()
            (work / "control.trace").write_text("\n".join(LINES) + "\n")
            if error is not None:
                raise error

        inputs = cast(flow.Inputs, SimpleNamespace(traffic=traffic))
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.dict(os.environ, {"TMPDIR": tmp}),
            mock.patch.object(flow, "_run", cell),
        ):
            if error is None:
                flow.run(mock.Mock(), inputs, said.append)
            else:
                with self.assertRaises(type(error)):
                    flow.run(mock.Mock(), inputs, said.append)
        return said

    def test_a_passed_cell_logs_the_command_writes_alone(self) -> None:
        self.assertEqual(self.logged(True, None), [WRITES])

    def test_a_failed_cell_logs_the_whole_trace(self) -> None:
        self.assertEqual(
            self.logged(True, AssertionError("judged")),
            [WRITES, *(f"control.trace: {line}" for line in LINES)],
        )

    def test_a_cell_without_traffic_logs_no_trace(self) -> None:
        self.assertEqual(self.logged(False, None), [])
        self.assertEqual(self.logged(False, AssertionError("judged")), [])


class DecoyPointTest(unittest.TestCase):
    def point(self, seen: list[str]) -> int:
        with tempfile.TemporaryDirectory() as tmp:
            trace = Path(tmp) / "entry.trace"
            trace.write_text("".join(f"{line}\n" for line in seen))
            return flow._decoy_point(trace, "entry", 0)

    def test_a_trace_too_short_for_the_decoys_card_fails(self) -> None:
        for name, part in RECORDED.items():
            up = lines(part["up"])
            reset = next(i for i, line in enumerate(up) if "sw_reset" in line)
            with self.subTest(firmware=name):
                self.assertEqual(self.point(up), len(up))
                for end in range(reset + 1):
                    with self.assertRaisesRegex(flow.FlowError, "the entry's trace"):
                        self.point(up[:end])

    def test_a_card_the_decoy_let_go_fails(self) -> None:
        for name, part in RECORDED.items():
            with self.subTest(firmware=name), self.assertRaises(flow.FlowError):
                self.point(lines(f"{part['up']} {SESSION_DOWN[name]}"))

    def test_both_runs_take_the_point_before_the_shutdown(self) -> None:
        for run, shutdown in (
            (flow.control, "systemctl kexec) <"),
            (flow._run, "_scoped(ACTIVATE)"),
        ):
            source = inspect.getsource(run)
            self.assertEqual(source.count("_decoy_point("), 1)
            self.assertLess(source.index("_decoy_point("), source.index(shutdown))


class WaitForResetTest(unittest.TestCase):
    def test_the_decoys_own_reset_does_not_end_the_wait(self) -> None:
        card = "1@0.1 pci_cfg_write e1000e 00:02.0 @0x4 <- "
        start = [card + "0x400", card + "0x0", card + "0x6", LINES[1]]
        after = [card + "0x2", card + "0x402", card + "0x2", card + "0x6", LINES[1]]
        with tempfile.TemporaryDirectory() as tmp:
            trace = Path(tmp) / "control.trace"
            trace.write_text("\n".join(start) + "\n")
            self.assertFalse(flow._wait_for_reset(trace, len(start), 0).reset)
            trace.write_text("\n".join(start + after) + "\n")
            self.assertTrue(flow._wait_for_reset(trace, len(start), 0).reset)


if __name__ == "__main__":
    unittest.main()
