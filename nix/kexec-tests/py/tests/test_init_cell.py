"""The init cell's pure parts."""

from __future__ import annotations

import unittest

from nails_kexec import bitmaps, init_cell, verdict


class InitCellTest(unittest.TestCase):
    def test_done_is_a_line_of_its_own(self) -> None:
        self.assertTrue(init_cell.said_done("3/3 Installing the start files\nDone.\n"))
        self.assertFalse(init_cell.said_done("cannot build: not Done.\n"))

    def test_each_failed_unit_is_named(self) -> None:
        self.assertEqual(init_cell.failed_units("\n"), [])
        listed = "a.service loaded failed failed A\nb.mount loaded failed failed B\n"
        self.assertEqual(
            init_cell.failed_units(listed),
            [
                "the first session's a.service failed",
                "the first session's b.mount failed",
            ],
        )

    def test_answers_type_each_password_twice(self) -> None:
        self.assertEqual(init_cell.answers("p", ("a", "b")), "p\np\np\np\n")

    def test_changed_groups(self) -> None:
        self.assertEqual(
            init_cell.changed_groups(["0:1:2", "1:5:6"], ["0:1:2", "1:4:6"]),
            ["1:5:6 -> 1:4:6"],
        )

    def test_marked_reads_the_reports_mark(self) -> None:
        output = (
            "ready    hidden-volume: fine\n"
            "refused  suspicious-nails-reference: /etc/nixos names it\n"
            "         fix: take suspicious-nails-reference: out\n"
        )
        self.assertEqual(init_cell.marked(output, init_cell.REFERENCE), "refused")
        self.assertEqual(init_cell.marked(output, "hidden-volume"), "ready")
        self.assertEqual(init_cell.marked(output, "swap"), "")
        self.assertTrue(init_cell.CHECK.endswith("/nails check"))

    def test_beyond_idle(self) -> None:
        self.assertEqual(init_cell.beyond_idle({"a"}, {"a", "b"}), [])
        self.assertEqual(
            init_cell.beyond_idle({"a", "c"}, {"a"}),
            ["setup: written beyond the idle control: c"],
        )

    def test_the_identity_rows_name_each_difference(self) -> None:
        output = "".join(f"{key}=v-{key}\n" for key in init_cell.IDENTITY_KEYS)
        decoy = init_cell.identity("noise\n" + output)
        self.assertEqual(tuple(decoy), init_cell.IDENTITY_KEYS)
        self.assertEqual(init_cell.identity_wrong(decoy, dict(decoy)), [])
        for key in init_cell.IDENTITY_KEYS:
            wrong = init_cell.identity_wrong(decoy, {**decoy, key: "other"})
            self.assertEqual(len(wrong), 1)
            self.assertIn(f"identity: {key} is 'other'", wrong[0])
            # Two empty answers are no match.
            both = {**decoy, key: ""}
            self.assertEqual(
                init_cell.identity_wrong(both, both),
                [f"identity: the decoy gave no {key}"],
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
