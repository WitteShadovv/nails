"""The network cells' run: its pure parts, with a fake machine."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from nails_kexec import net, wire

CELLS = Path(__file__).resolve().parents[2] / "cells.json"


class FakeMachine:
    """As the NixOS test driver's machine: ``execute`` returns the
    command's status only when asked to check it, and -1 otherwise. The probe
    says what came of all its tries but ``silent``."""

    def __init__(self, status: int = 0, silent: tuple[str, ...] = ()) -> None:
        self.commands: list[str] = []
        self.logs: list[str] = []
        self.status = status
        self.said = "".join(
            f"net-{name} errno=0 at=connect\n"
            for name, *_ in wire.NET_PROBES
            if name not in silent
        )

    def execute(self, command: str, check_return: bool = True) -> tuple[int, str]:
        self.commands.append(command)
        return (self.status if check_return else -1), self.said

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
        failures: list[str] = []
        rounds = net.Rounds(machine, failures)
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
        self.assertEqual(failures, [])

    def test_a_probe_that_did_not_run_through_fails_its_round(self) -> None:
        # Without a frame on the wire its round would look like a tight fence.
        for silent in (("tcp6", "icmp6-mc"), tuple(p[0] for p in wire.NET_PROBES)):
            failures: list[str] = []
            net.Rounds(FakeMachine(silent=silent), failures).run("killed")
            self.assertEqual(
                failures,
                [
                    f"killed {user}: the probe says nothing of {', '.join(silent)}"
                    for user in wire.USERS
                ],
            )

    def test_only_a_look_that_found_none_says_that_tor_is_gone(self) -> None:
        for status, failed in ((1, 0), (0, 1), (2, 1), (127, 1)):
            with self.subTest(status=status):
                failures: list[str] = []
                net._no_tor(FakeMachine(status), failures, "tor came back")
                self.assertEqual(len(failures), failed)

    def test_tor_is_looked_for_before_and_after_the_round_without_it(self) -> None:
        for statuses, words in (
            ((1, 1), None),
            ((0, 1), "a tor process still runs"),
            ((1, 2), "tor came back during the round"),
        ):
            looks = iter(statuses)

            def execute(command: str, _looks: Any = looks) -> tuple[int, str]:
                return (next(_looks) if command == "pgrep -x tor" else 0), ""

            machine = mock.Mock(execute=execute)
            machine.succeed.return_value = "active\n"
            failures: list[str] = []
            with (
                self.subTest(statuses=statuses),
                mock.patch.object(net.fence, "_wait_for_nails_init", return_value=None),
            ):
                net._session(machine, True, mock.Mock(), failures)
                self.assertEqual(len(failures), 0 if words is None else 1)
                self.assertIn(words or "", "".join(failures))

    def test_the_tor_cell_ends_by_rules_that_do_not_load(self) -> None:
        # Its own power-off would hide a failed unit that does nothing.
        for broken in (True, False):
            machine = mock.Mock()
            net._end(machine, broken)
            sent = " ".join(str(call) for call in machine.mock_calls)
            with self.subTest(broken=broken):
                self.assertEqual("systemctl restart ferm.service" in sent, broken)
                self.assertEqual("mount --bind" in sent, broken)
                self.assertEqual("poweroff" in sent, not broken)
                # The guest is asked whether the rules' file was found.
                self.assertEqual(machine.succeed.called, broken)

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
