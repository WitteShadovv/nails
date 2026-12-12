"""The init cell's pure parts."""

from __future__ import annotations

import unittest

from nails_kexec import bitmaps, init_cell, verdict


class InitCellTest(unittest.TestCase):
    def test_settings_name_the_cache_alone(self) -> None:
        text = init_cell.settings("/nix/store/abc-binary-cache")
        self.assertEqual(
            text.splitlines(),
            [
                "substituters = file:///nix/store/abc-binary-cache",
                "require-sigs = false",
                "always-allow-substitutes = true",
            ],
        )

    def test_done_line_takes_the_last(self) -> None:
        out = "evaluating\ndone: /nix/store/a\nnoise\ndone: /nix/store/b\n"
        self.assertEqual(init_cell.done_line(out), "/nix/store/b")
        self.assertIsNone(init_cell.done_line("cannot build\n"))

    def test_answers_type_each_password_twice(self) -> None:
        self.assertEqual(init_cell.answers("p", ("a", "b")), "p\np\np\np\n")

    def test_changed_groups(self) -> None:
        self.assertEqual(
            init_cell.changed_groups(["0:1:2", "1:5:6"], ["0:1:2", "1:4:6"]),
            ["1:5:6 -> 1:4:6"],
        )

    def test_beyond_idle(self) -> None:
        self.assertEqual(init_cell.beyond_idle({"a"}, {"a", "b"}), [])
        self.assertEqual(
            init_cell.beyond_idle({"a", "c"}, {"a"}),
            ["setup: written beyond the idle control: c"],
        )

    def test_strict_only_keeps_the_strict_phase(self) -> None:
        reads = bitmaps.Reads(
            drives=["flow"],
            phases=["decoy-up", "decoy-down", verdict.STRICT_PHASE],
            ranges={
                ("flow", "decoy-up"): [(0, 1)],
                ("flow", verdict.STRICT_PHASE): [(2, 1)],
            },
        )
        kept = init_cell.strict_only(reads)
        self.assertEqual(kept.phases, [verdict.STRICT_PHASE])
        self.assertEqual(kept.ranges, {("flow", verdict.STRICT_PHASE): [(2, 1)]})
        self.assertEqual(reads.phases[0], "decoy-up")


if __name__ == "__main__":
    unittest.main()
