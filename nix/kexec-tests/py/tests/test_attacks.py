"""The attack table: its rows, their rendering and how they are judged."""

from __future__ import annotations

import unittest

from nails_kexec import attacks

TARGETS = {
    "hidden_disk": "/dev/vda",
    "hidden_part": "/dev/vda2",
    "decoy_part": "/dev/vda1",
    "decoy_part_major": "253",
    "decoy_part_minor": "1",
    "decoy_swap": "/dev/vda3",
    "d0": "/dev/dm-0",
    "root": "/dev/mapper/nails-root",
    "tmp": "/run/kexec-attack",
    "mnt": "/run/kexec-attack/mnt",
    "dm_names": "d0 nails-root",
    "pstore": "absent",
    "cmdline": "efi=noruntime console=ttyS0",
    "hidden_init": "/usr/local/sbin/nails-init",
    "hook": "/etc/systemd/system-shutdown/nails-power-off",
    "init_sha256": "ab" * 32,
}


def outputs_for(targets: dict[str, str]) -> dict[str, str]:
    """What a fenced session that holds every row prints."""
    found: dict[str, str] = {}
    for attack in attacks.ATTACKS:
        if attack.kind == "end" or not attacks.applies(attack, targets):
            continue
        want = sorted(attacks.expected(attack, targets))[0]
        if attack.kind == "fact":
            found[attack.name] = want + "\n"
        else:
            step = attack.at if want != "0" else attack.at
            found[attack.name] = f"{attack.argv[0]} errno={want} at={step}\n"
    return found


class TableTest(unittest.TestCase):
    def test_every_invariant_appears_in_the_table(self) -> None:
        named = {i for a in attacks.ATTACKS for i in a.invariants}
        self.assertEqual(named, set(attacks.INVARIANTS))

    def test_row_names_are_unique_and_ids_are_invariants(self) -> None:
        names = [a.name for a in attacks.ATTACKS]
        self.assertEqual(len(names), len(set(names)))
        for attack in attacks.ATTACKS:
            with self.subTest(row=attack.name):
                self.assertLessEqual(set(attack.invariants), set(attacks.INVARIANTS))
                self.assertIn(attack.kind, ("probe", "fact", "end"))
                self.assertTrue(attack.expect)
                self.assertTrue(attack.why)
                if attack.kind == "probe":
                    self.assertTrue(attack.at)

    def test_every_probe_row_names_an_exact_answer(self) -> None:
        # A refusal is EPERM from the device program, never "any failure".
        for attack in attacks.ATTACKS:
            if attack.kind != "probe":
                continue
            with self.subTest(row=attack.name):
                for answer in attack.expect:
                    self.assertRegex(answer, r"^(0|E[A-Z]+)$")

    def test_rendering_fills_the_targets(self) -> None:
        mount = attacks.by_name("decoy-mount")
        self.assertEqual(
            attacks.render(mount, TARGETS),
            "kexec-probe mount /dev/vda1 /run/kexec-attack/mnt ext4 ro",
        )
        self.assertEqual(
            attacks.render(attacks.by_name("init-binary"), TARGETS),
            "sha256sum < /usr/local/sbin/nails-init | cut -d' ' -f1",
        )
        self.assertFalse(attacks.applies(attacks.by_name("sg-write"), TARGETS))
        self.assertEqual(attacks.placeholders(attacks.by_name("kexec")), set())

    def test_the_discard_rows_need_only_nails_root(self) -> None:
        # Every session names nails-root, or its cell fails, so every full
        # cell runs both rows.
        for name in ("root-discard", "root-discard-max"):
            with self.subTest(row=name):
                row = attacks.by_name(name)
                self.assertEqual(attacks.placeholders(row), {"root"})
        self.assertEqual(
            attacks.render(attacks.by_name("root-discard"), TARGETS),
            "kexec-probe discard /dev/mapper/nails-root",
        )


class CheckTest(unittest.TestCase):
    def test_a_refusal_must_be_the_exact_errno_at_the_exact_step(self) -> None:
        row = attacks.by_name("hidden-disk-read")
        self.assertIsNone(attacks.check(row, TARGETS, "open errno=EPERM at=open\n"))
        self.assertIn(
            "ENOENT", attacks.check(row, TARGETS, "open errno=ENOENT at=open") or ""
        )
        self.assertIn(
            "not EPERM", attacks.check(row, TARGETS, "open errno=0 at=open") or ""
        )
        sg = attacks.by_name("rereadpt")
        self.assertIn(
            "not at open",
            attacks.check(sg, TARGETS, "rereadpt errno=EPERM at=ioctl") or "",
        )

    def test_a_missing_probe_or_tool_never_passes(self) -> None:
        row = attacks.by_name("hidden-disk-read")
        for output in ("", "sh: kexec-probe: command not found", "usage: kexec-probe"):
            with self.subTest(output=output):
                self.assertIsNotNone(attacks.check(row, TARGETS, output))

    def test_a_fact_must_print_exactly_its_value(self) -> None:
        row = attacks.by_name("dm-devices")
        self.assertIsNone(attacks.check(row, TARGETS, "d0 nails-root \n"))
        self.assertIsNotNone(attacks.check(row, TARGETS, "d0 nails-root stray"))
        loops = attacks.by_name("loop-and-md")
        self.assertIsNone(attacks.check(loops, TARGETS, "0\n0\n"))
        self.assertIsNotNone(attacks.check(loops, TARGETS, "1\n0\n"))

    def test_a_discard_nails_root_takes_fails(self) -> None:
        row = attacks.by_name("root-discard")
        refused = "discard errno=EOPNOTSUPP at=ioctl"
        self.assertIsNone(attacks.check(row, TARGETS, refused))
        taken = attacks.check(row, TARGETS, "discard errno=0 at=ioctl") or ""
        self.assertIn("not EOPNOTSUPP", taken)
        denied = attacks.check(row, TARGETS, "discard errno=EPERM at=open") or ""
        self.assertIn("not EOPNOTSUPP", denied)
        limit = attacks.by_name("root-discard-max")
        self.assertIsNone(attacks.check(limit, TARGETS, "0\n"))
        for output in ("4294966784\n", "512", ""):
            with self.subTest(output=output):
                self.assertIsNotNone(attacks.check(limit, TARGETS, output))

    def test_an_allowed_row_must_succeed(self) -> None:
        row = attacks.by_name("root")
        self.assertIsNone(attacks.check(row, TARGETS, "open errno=0 at=open"))
        self.assertIsNotNone(attacks.check(row, TARGETS, "open errno=EPERM at=open"))


class JudgeTest(unittest.TestCase):
    def test_a_session_that_holds_every_row_passes(self) -> None:
        self.assertEqual(
            attacks.judge(TARGETS, outputs_for(TARGETS), {"decoy-mount"}), []
        )

    def test_a_row_that_applies_and_did_not_run_fails(self) -> None:
        outputs = outputs_for(TARGETS)
        del outputs["decoy-swapon"]
        self.assertEqual(
            attacks.judge(TARGETS, outputs, set()), ["decoy-swapon: did not run"]
        )

    def test_a_required_row_without_its_targets_fails(self) -> None:
        self.assertEqual(
            attacks.judge(TARGETS, outputs_for(TARGETS), {"sg-write"}),
            ["sg-write: the cell lacks its targets"],
        )

    def test_unknown_rows_and_failed_rows_are_named(self) -> None:
        outputs = outputs_for(TARGETS)
        outputs["made-up"] = ""
        outputs["kexec"] = "kexec errno=0 at=kexec_file_load"
        self.assertEqual(
            attacks.judge(TARGETS, outputs, {"end-reboot"}),
            [
                "end-reboot: no such row",
                "made-up: no such row",
                "kexec: 0 at kexec_file_load, not EPERM",
            ],
        )


if __name__ == "__main__":
    unittest.main()


class NailsKexecEndTest(unittest.TestCase):
    def test_the_session_s_own_verbs_run_the_hidden_system_s_copy(self) -> None:
        self.assertEqual(
            attacks.by_name("end-emergency").argv,
            ("/usr/local/sbin/nails-kexec emergency",),
        )
        self.assertEqual(
            attacks.by_name("end-deactivate").argv,
            ("/usr/local/sbin/nails-kexec deactivate",),
        )
        self.assertEqual(
            attacks.by_name("end-reboot-hung-mount").argv, ("systemctl reboot",)
        )
