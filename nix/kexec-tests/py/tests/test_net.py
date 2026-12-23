"""The network cells' run: its pure parts, with a fake machine."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from nails_kexec import net, wire

CELLS = Path(__file__).resolve().parents[2] / "cells.json"


class FakeMachine:
    """As the NixOS test driver's machine: ``execute`` returns the
    command's status only when asked to check it, and -1 otherwise."""

    def __init__(self, status: int = 0) -> None:
        self.commands: list[str] = []
        self.logs: list[str] = []
        self.status = status

    def execute(self, command: str, check_return: bool = True) -> tuple[int, str]:
        self.commands.append(command)
        return (self.status if check_return else -1), "net-tcp4-80 errno=0\n"

    def log(self, text: str) -> None:
        self.logs.append(text)


class NetTest(unittest.TestCase):
    def test_cells_are_like_a_fence_cell(self) -> None:
        nets = json.loads(CELLS.read_text(encoding="utf-8"))["nets"]
        self.assertEqual(
            set(nets),
            {
                "kexec-fence-n1",
                "kexec-fence-n1-newest",
                "kexec-fence-n2",
                "kexec-fence-n0",
            },
        )
        self.assertIs(nets["kexec-fence-n2"]["networkmanager"], True)
        self.assertEqual(nets["kexec-fence-n2"]["network"], "tor")
        self.assertEqual(nets["kexec-fence-n1-newest"]["kernel"], "newest")
        self.assertEqual(nets["kexec-fence-n1"]["network"], "tor")
        self.assertEqual(nets["kexec-fence-n0"]["network"], "none")
        self.assertEqual(net.like(CELLS, "kexec-fence-n1"), "kexec-fence-f1")

    def test_net_args_restrict_and_dump(self) -> None:
        args = net.net_args(Path("/w/wire.pcap"))
        self.assertIn("user,id=net0,restrict=on", args)
        self.assertIn(f"virtio-net-pci,netdev=net0,mac={wire.GUEST_MAC}", args)
        self.assertIn("filter-dump,id=dump0,netdev=net0,file=/w/wire.pcap", args)

    def test_round_command_per_user(self) -> None:
        self.assertEqual(
            net.round_command("boot", "root", 40000),
            "kexec-probe net nn-boot-root 40000",
        )
        self.assertTrue(
            net.round_command("boot", "u1000", 40020).startswith(
                "setpriv --reuid=1000 "
            )
        )
        self.assertIn("--reuid=nobody", net.round_command("boot", "nobody", 1))

    def test_rounds_get_their_own_ports(self) -> None:
        machine = FakeMachine()
        rounds = net.Rounds(machine)
        rounds.run("boot")
        rounds.run("running")
        self.assertEqual(
            rounds.ports,
            {
                "nn-boot-root": 40000,
                "nn-boot-u1000": 40020,
                "nn-boot-nobody": 40040,
                "nn-running-root": 40100,
                "nn-running-u1000": 40120,
                "nn-running-nobody": 40140,
            },
        )
        self.assertEqual(len(machine.commands), 6)

    def test_marks_stop_a_retry(self) -> None:
        # ci/e2e/run.py never retries a log with these (KEXEC_WINDOW_MARKS).
        self.assertTrue(net.WINDOW_OPENED.startswith("kexec oracle: window opened"))
        self.assertTrue(net.FINDING.startswith("kexec oracle: finding"))

    def test_rules_hold_reads_the_real_status(self) -> None:
        failures: list[str] = []
        net._rules_hold(FakeMachine(0), failures, "s")
        self.assertEqual(failures, [])
        net._rules_hold(FakeMachine(1), failures, "s")
        self.assertEqual(len(failures), len(net.POLICIES))

    def test_routes_pin_the_gateway(self) -> None:
        joined = " && ".join(net.ROUTES)
        self.assertIn("ip route replace default via 10.0.2.2", joined)
        self.assertIn("ip -6 route replace default via fec0::2", joined)
        self.assertIn(net.GATEWAY_MAC, joined)
        self.assertIn("nameserver 10.0.2.3", net.RESOLVER)

    def test_inputs_load(self) -> None:
        raw: dict[str, Any] = {
            "cell": "kexec-fence-n1",
            "qemu": "q",
            "qemu_img": "qi",
            "kernel": "k",
            "initrd": "i",
            "images": {"hidden": "h"},
            "network": "tor",
            "layout": "l",
            "cells": "c",
        }
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "inputs.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            got = net.Inputs.load(path)
        self.assertEqual((got.network, got.images), ("tor", {"hidden": "h"}))
        self.assertFalse(got.networkmanager)
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "inputs.json"
            path.write_text(
                json.dumps({**raw, "networkmanager": True}), encoding="utf-8"
            )
            self.assertTrue(net.Inputs.load(path).networkmanager)

    def test_policies_check_the_fence_tables(self) -> None:
        joined = "\n".join(net.POLICIES)
        self.assertIn("nft list chain bridge nails-tor forward", joined)
        self.assertIn("nft list chain inet nails-tor forward", joined)


if __name__ == "__main__":
    unittest.main()
