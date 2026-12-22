"""Tests for hook_reboot, the power-off hook's reboot cell."""

from __future__ import annotations

import unittest

import hook_reboot as hr

FAILED = (
    "[   12.3] (system-shutdown)[546]: "
    "'/usr/lib/systemd/system-shutdown/nails-power-off' failed with exit status 2."
)


class HookFailures(unittest.TestCase):
    def test_a_failed_nails_init_hook_is_found(self) -> None:
        self.assertEqual(hr.hook_failures(["a", FAILED, "b"]), [FAILED])

    def test_a_killed_or_timed_out_hook_is_found(self) -> None:
        for how in ("terminated by signal KILL.", "timed out, killing."):
            line = f"'/usr/lib/systemd/system-shutdown/nails-power-off' {how}"
            self.assertEqual(hr.hook_failures([line]), [line])

    def test_the_verb_hook_and_other_lines_are_not_failures(self) -> None:
        lines = [
            "'/usr/lib/systemd/system-shutdown/nails-verb' failed with exit status 1.",
            "reboot: Power down",
            "nails-hook-verb=[reboot] n=1",
        ]
        self.assertEqual(hr.hook_failures(lines), [])


class Verbs(unittest.TestCase):
    def test_every_verb_shape_is_read(self) -> None:
        lines = [
            "[ 1.0] nails-hook-verb=[reboot] n=1",
            "[ 1.1] nails-hook-verb=[] n=1",
            "nails-hook-verb=[] n=0",
            "nothing here",
        ]
        self.assertEqual(
            hr.verbs(lines),
            [
                {"args": "reboot", "count": 1},
                {"args": "", "count": 1},
                {"args": "", "count": 0},
            ],
        )


class InstallScript(unittest.TestCase):
    def test_both_hooks_are_installed_and_labelled(self) -> None:
        script = hr.install_script("/run/tools/nails-init")
        self.assertIn(f"install -D -m 0755 /run/tools/nails-init {hr.HOOK}", script)
        self.assertIn(f"chmod 0755 {hr.VERB_HOOK}", script)
        self.assertIn(f"restorecon -F {hr.HOOK} {hr.VERB_HOOK}", script)
        self.assertIn('"<2>nails-hook-verb=[$*] n=$#" > /dev/kmsg', script)
        self.assertTrue(script.startswith("set -eu;"))


if __name__ == "__main__":
    unittest.main()
