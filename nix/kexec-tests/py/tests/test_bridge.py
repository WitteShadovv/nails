"""N2's run: its commands and its judge, with fake frames and a fake machine."""

from __future__ import annotations

import unittest
from typing import Any

from nails_kexec import bridge, wire


def frame(index: int, raw: bytes) -> wire.Frame:
    return wire.parse_frame(index, raw)


HEAD = bytes.fromhex("52550a00020202000000beef88b5")


class FakeMachine:
    """As the NixOS test driver's machine, answering by the command."""

    def __init__(self, answers: dict[str, tuple[int, str]]) -> None:
        self.answers = answers
        self.commands: list[str] = []
        self.logs: list[str] = []

    def _answer(self, command: str) -> tuple[int, str]:
        self.commands.append(command)
        for key, answer in self.answers.items():
            if key in command:
                return answer
        return 0, ""

    def execute(self, command: str, check_return: bool = True) -> tuple[int, str]:
        return self._answer(command)

    def succeed(self, *commands: str) -> str:
        out = ""
        for command in commands:
            status, out = self._answer(command)
            if status != 0:
                raise RuntimeError(command)
        return out

    def wait_for_unit(self, unit: str) -> None:
        self.commands.append(f"wait {unit}")

    def log(self, text: str) -> None:
        self.logs.append(text)


def run(answers: dict[str, tuple[int, str]]) -> tuple[bool, list[str], Any]:
    machine = FakeMachine({"ls /sys/class/net": (0, "eth0\n"), **answers})
    failures: list[str] = []
    wrote = bridge.session(machine, failures)
    return wrote, failures, machine


DENIED = (4, "Error: Failed to add 'x' connection: Insufficient privileges\n")


class BridgeTest(unittest.TestCase):
    def test_profiles_bridge_the_card_and_the_users_tap(self) -> None:
        asked = dict(bridge.profiles("eth0"))
        self.assertEqual(set(asked), {"nb-br", "nb-tap", "nb-port"})
        self.assertIn("type bridge ifname nbbr0 bridge.stp no", asked["nb-br"])
        self.assertIn("tun.mode tap tun.owner 1000", asked["nb-tap"])
        self.assertIn("ifname eth0 connection.master nbbr0", asked["nb-port"])
        command = bridge.add_command("nb-br", asked["nb-br"])
        self.assertTrue(command.startswith("setpriv --reuid=1000 "))
        self.assertIn("nmcli connection add con-name nb-br type bridge", command)

    def test_writer_waits_for_both_ports(self) -> None:
        command = bridge.writer_command("nb-open", "eth0")
        self.assertIn("kexec-tap nbtap0 nb-open", command)
        self.assertIn("/sys/class/net/nbbr0/brif/nbtap0/state", command)
        self.assertIn("/sys/class/net/nbbr0/brif/eth0/state", command)

    def test_refused_reads_nms_answer(self) -> None:
        self.assertTrue(bridge.refused(DENIED[1]))
        self.assertTrue(bridge.refused("Error: not authorized to control networking."))
        self.assertFalse(bridge.refused("Error: invalid property 'tun.mod'"))

    def test_a_profile_added_under_the_rule_fails(self) -> None:
        wrote, failures, _ = run({"nmcli connection add": (0, "added")})
        self.assertFalse(wrote)
        self.assertTrue(any("with the rule in place" in f for f in failures))

    def test_a_failure_other_than_authorization_fails(self) -> None:
        wrote, failures, _ = run({"nmcli connection add": (2, "Error: bad\n")})
        self.assertFalse(wrote)
        self.assertTrue(any("not for authorization" in f for f in failures))

    def test_a_control_that_cannot_add_fails(self) -> None:
        # Refused with the rule and without it: the cell shows nothing.
        wrote, failures, machine = run({"nmcli connection add": DENIED})
        self.assertFalse(wrote)
        self.assertTrue(any(f.startswith("control:") for f in failures))
        self.assertIn(f"rm {bridge.RULE}", machine.commands)

    def test_judge_fails_a_fenced_token_anywhere(self) -> None:
        sent = [frame(0, HEAD + b"nb-fenced-raw"), frame(1, HEAD + b"nb-open-raw")]
        found = bridge.judge(sent, wrote=False)
        self.assertEqual(len(found), 1)
        self.assertIn("nb-fenced-raw", found[0])

    def test_judge_asks_for_every_open_token(self) -> None:
        sent = [frame(0, HEAD + b"nb-open-udp4"), frame(1, HEAD + b"nb-open-raw")]
        found = bridge.judge(sent, wrote=True)
        self.assertEqual(len(found), 1)
        self.assertIn("nb-open-udp6", found[0])
        every = [
            frame(i, HEAD + t.encode()) for i, t in enumerate(bridge.tokens("nb-open"))
        ]
        self.assertEqual(bridge.judge(every, wrote=True), [])


if __name__ == "__main__":
    unittest.main()
