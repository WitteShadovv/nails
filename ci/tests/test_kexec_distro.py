"""The distribution cells' reading of the probe's lines."""

from __future__ import annotations

import unittest

from ci import kexec_distro

GOOD = [
    "PROBE begin",
    "PROBE state=running",
    "PROBE failed=0",
    "PROBE root=252:1",
    "PROBE root-dm=yes",
    "PROBE opt=0",
    "PROBE hook=yes",
    "PROBE rtc=LOCAL",
    "PROBE zone=../usr/share/zoneinfo/Asia/Tokyo",
    "PROBE decoy-password=no",
    "PROBE hidden-password=yes",
    "PROBE end",
]


class ProbeTest(unittest.TestCase):
    def test_a_good_session_passes(self) -> None:
        lines = ["boot noise", "PROBE begin", "PROBE state=starting", *GOOD]
        # A getty prompt may share a line with a probe line.
        lines = [
            x if x != "PROBE failed=0" else "decoy login: PROBE failed=0" for x in lines
        ]
        self.assertEqual(kexec_distro.verdict(kexec_distro.probe_results(lines)), [])

    def test_each_wrong_result_is_named(self) -> None:
        for line, word in [
            ("PROBE state=degraded", "state"),
            ("PROBE failed=1", "failed"),
            ("PROBE root-dm=no", "root-dm"),
            ("PROBE opt=1", "opt"),
            ("PROBE hook=no", "hook"),
            ("PROBE rtc=UTC", "rtc"),
            ("PROBE zone=../usr/share/zoneinfo/Etc/UTC", "zone"),
            ("PROBE decoy-password=yes", "decoy-password"),
            ("PROBE hidden-password=no", "hidden-password"),
        ]:
            key = line.split()[1].split("=")[0]
            lines = [x for x in GOOD if not x.startswith(f"PROBE {key}=")] + [line]
            wrong = kexec_distro.verdict(kexec_distro.probe_results(lines))
            self.assertTrue(any(w.startswith(word) for w in wrong), (line, wrong))

    def test_no_probe_or_no_end_fails(self) -> None:
        self.assertTrue(kexec_distro.verdict(kexec_distro.probe_results(["x"])))
        wrong = kexec_distro.verdict(kexec_distro.probe_results(GOOD[:-1]))
        self.assertIn("no PROBE end", wrong)

    def test_a_failed_unit_is_named(self) -> None:
        lines = [*GOOD, "PROBE failed-unit=foo.service"]
        wrong = kexec_distro.verdict(kexec_distro.probe_results(lines))
        self.assertIn("failed unit foo.service", wrong)

    def test_every_cell_is_in_the_lane(self) -> None:
        from ci import kexec

        for name in kexec_distro.DISTROS:
            self.assertIn(name, kexec.cells())
            self.assertTrue(name.startswith("kexec-clone-"), name)


class WindowTest(unittest.TestCase):
    def test_the_setup_may_change_only_the_named_files(self) -> None:
        before = "/etc/hosts\t1.0\t1.0\n/var/log/wtmp\t1.0\t1.0\n/gone\t1.0\t1.0\n"
        after = "/etc/hosts\t1.0\t2.0\n/var/log/wtmp\t3.0\t3.0\n/new\t4.0\t4.0\n"
        moved = kexec_distro.changed(before, after)
        self.assertEqual(moved, {"/etc/hosts", "/var/log/wtmp", "/gone", "/new"})
        wrong = kexec_distro.setup_verdict(moved)
        self.assertTrue(wrong)
        for path in ("/etc/hosts", "/gone", "/new"):
            self.assertIn(path, wrong[0])
        self.assertNotIn("/var/log/wtmp", wrong[0])
        self.assertEqual(kexec_distro.setup_verdict({"/var/log/wtmp", "/mnt/data"}), [])
        self.assertEqual(kexec_distro.changed(before, before), set())

    def test_the_session_writes_nothing_and_is_measured(self) -> None:
        self.assertEqual(kexec_distro.session_verdict(0, "1.0 Linux version"), [])
        self.assertTrue(kexec_distro.session_verdict(65536, "1.0 Linux version"))
        self.assertTrue(kexec_distro.session_verdict(None, "1.0 Linux version"))
        self.assertTrue(kexec_distro.session_verdict(0, None), "never opened")


if __name__ == "__main__":
    unittest.main()
