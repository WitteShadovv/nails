"""Both runs' traffic goes only while the card's bus mastering is off."""

from __future__ import annotations

import ast
import inspect
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from nails_kexec import flow
from nails_kexec.flow import Traffic

CARD = "1@0.{} pci_cfg_write e1000e 00:02.0 @0x4 <- {}\n"


class GateTest(unittest.TestCase):
    def test_the_gate_follows_the_trace_as_it_grows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            trace = Path(tmp) / "control.trace"
            traffic = Traffic(0, trace)
            # No trace yet, then the decoy's driver with bus mastering on.
            self.assertFalse(traffic._card_off())
            trace.write_text(CARD.format(1, "0x7"))
            self.assertFalse(traffic._card_off())
            # The shutdown's write, cut in two: half a line changes nothing.
            line = CARD.format(2, "0x3")
            with trace.open("a") as f:
                f.write(line[:20])
            self.assertFalse(traffic._card_off())
            with trace.open("a") as f:
                f.write(line[20:] + "1@0.3 e1000e_rx_descr\n")
            self.assertTrue(traffic._card_off())
            # The next kernel's enumeration keeps it off, its driver's bus
            # mastering closes the gate.
            with trace.open("a") as f:
                f.write(CARD.format(4, "0x403"))
            self.assertTrue(traffic._card_off())
            with trace.open("a") as f:
                f.write(CARD.format(5, "0x407"))
            self.assertFalse(traffic._card_off())


class _Listener:
    """A local port that counts the connects it accepts."""

    def __init__(self) -> None:
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.sock.settimeout(0.05)
        self.port = int(self.sock.getsockname()[1])
        self.accepted = 0
        self.done = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        while not self.done.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            conn.close()
            self.accepted += 1

    def close(self) -> None:
        self.done.set()
        self.thread.join()
        self.sock.close()


def _until(check: object, timeout: float = 10.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if check():  # type: ignore[operator]
            return True
        time.sleep(0.02)
    return False


class SendLoopTest(unittest.TestCase):
    def test_the_send_loop_connects_only_through_the_gate(self) -> None:
        listener = _Listener()
        self.addCleanup(listener.close)
        with tempfile.TemporaryDirectory() as tmp:
            trace = Path(tmp) / "control.trace"
            trace.write_text(CARD.format(1, "0x7"))
            with Traffic(listener.port, trace) as traffic:
                # Bus mastering on: the loop reads the trace and sends nothing.
                self.assertTrue(_until(lambda: traffic._read > 0))
                time.sleep(0.5)
                self.assertEqual((listener.accepted, traffic.sent_off), (0, 0))
                with trace.open("a") as f:
                    f.write(CARD.format(2, "0x3"))
                self.assertTrue(_until(lambda: traffic.sent_off >= 3))
                with trace.open("a") as f:
                    f.write(CARD.format(3, "0x7"))
                self.assertTrue(_until(lambda: traffic._master is True))
                time.sleep(0.2)
                sent = traffic.sent_off
                time.sleep(0.5)
                self.assertEqual(traffic.sent_off, sent)
            self.assertTrue(_until(lambda: listener.accepted >= sent))


class SentTest(unittest.TestCase):
    def test_no_frame_fails_the_run_and_every_count_is_an_oracle_line(self) -> None:
        lines: list[str] = []
        self.assertEqual(flow.traffic_sent("entry", 12, lines.append), [])
        self.assertEqual(
            flow.traffic_sent("control", 0, lines.append),
            [
                "the control's traffic sent no frame while the card's bus "
                "mastering was off"
            ],
        )
        self.assertTrue(all(line.startswith("kexec oracle: flow: ") for line in lines))
        self.assertIn("sent 12 frames", lines[0])

    def test_both_runs_send_gated_traffic(self) -> None:
        tree = ast.parse(inspect.getsource(flow))
        calls = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "Traffic"
        ]
        self.assertEqual(len(calls), 2)
        for call in calls:
            self.assertEqual(len(call.args), 2, ast.unparse(call))

    def test_both_runs_add_the_zero_frame_failure_to_their_failures(self) -> None:
        # Each run's count must reach its judgment: a call whose list is
        # dropped would let a run with no frame in the span pass.
        tree = ast.parse(inspect.getsource(flow))
        sites = []
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "traffic_sent"
            ):
                sites.append(node)
        added = [
            node.value
            for node in ast.walk(tree)
            if isinstance(node, ast.AugAssign)
            and isinstance(node.op, ast.Add)
            and isinstance(node.target, ast.Name)
            and node.target.id == "failures"
        ]
        self.assertEqual(len(sites), 2)
        for site in sites:
            self.assertIn(site, added, ast.unparse(site))
        runs = sorted(ast.literal_eval(site.args[0]) for site in sites)
        self.assertEqual(runs, ["control", "entry"])


if __name__ == "__main__":
    unittest.main()
