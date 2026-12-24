"""The access-time comparison around ``check`` and ``activate``."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from nails_kexec import atimes

CONTROL = {atimes.PROBE, "/nix/store/x/bin/nsenter"}


class FakeMachine:
    """A decoy whose every scan answers the next of ``scans``."""

    def __init__(
        self, scans: list[set[str]], options: str = "rw,relatime", said: str = "ok"
    ) -> None:
        self.scans = list(scans)
        self.options = options
        self.said = said

    def succeed(self, *commands: str, timeout: int | None = None) -> str:
        if commands[0].startswith("findmnt"):
            return self.options + "\n"
        if "awk" in commands[0]:
            return "\n".join(sorted(self.scans.pop(0)))
        return ""

    def execute(self, command: str, timeout: int | None = None) -> tuple[int, str]:
        return 0, self.said

    def wait_until_succeeds(self, command: str, timeout: int) -> None:
        pass

    def log(self, text: str) -> None:
        pass


def scan(machine: FakeMachine) -> list[str]:
    def detached(_machine: Any, _unit: str, _command: str) -> None:
        pass

    return atimes.scan(machine, detached, {"check": ("check", "ok")})


class AtimesTest(unittest.TestCase):
    def test_a_command_that_stamps_nothing_of_its_own_passes(self) -> None:
        self.assertEqual(scan(FakeMachine([CONTROL, CONTROL])), [])

    def test_a_path_stamped_every_time_fails(self) -> None:
        runs = [CONTROL | {"/etc/x"}] * atimes.TRIES
        found = scan(FakeMachine([CONTROL, *runs]))
        self.assertEqual(found, ["check changed 1 access times: /etc/x"])

    def test_another_programs_read_does_not_count(self) -> None:
        self.assertEqual(scan(FakeMachine([CONTROL, CONTROL | {"/a"}, {"/b"}])), [])

    def test_a_blind_or_hiding_control_fails(self) -> None:
        self.assertIn("does not show", scan(FakeMachine([set(), set()]))[0])
        hiding = CONTROL | {"/etc/systemd/system.conf"}
        self.assertIn("system.conf", scan(FakeMachine([hiding, set()]))[0])

    def test_a_command_that_ended_early_fails(self) -> None:
        found = scan(FakeMachine([CONTROL, CONTROL], said="refused"))
        self.assertIn("did not say 'ok'", found[0])

    def test_a_root_without_relatime_breaks_off(self) -> None:
        with self.assertRaises(atimes.AtimeError):
            scan(FakeMachine([], options="rw,noatime"))

    def test_the_comparison_names_the_changed_paths_alone(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            before, after = Path(tmp, "before"), Path(tmp, "after")
            before.write_text("1.0 /\n1.0 /a b\n1.0 /c\n")
            after.write_text("1.0 /\n2.5 /a b\n1.0 /c\n3.0 /new\n")
            compare = atimes.CHANGED.split("; ", 1)[1]
            compare = compare.replace(atimes.BEFORE, str(before))
            compare = compare.replace(atimes.AFTER, str(after))
            out = subprocess.run(
                ["sh", "-c", compare], check=True, capture_output=True, text=True
            )
        self.assertEqual(out.stdout.splitlines(), ["/a b"])


if __name__ == "__main__":
    unittest.main()
