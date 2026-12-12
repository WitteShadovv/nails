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

    def test_selinux_cells_need_enforcing_no_denial_and_labelled_keys(self) -> None:
        good = [*GOOD, "PROBE selinux=Enforcing", "PROBE avc=0", "PROBE keys-relabel=0"]
        self.assertEqual(
            kexec_distro.verdict(kexec_distro.probe_results(good), True), []
        )
        # Without SELinux the extra lines are not asked for.
        self.assertEqual(kexec_distro.verdict(kexec_distro.probe_results(GOOD)), [])
        for line in [
            "PROBE selinux=Permissive",
            "PROBE avc=1",
            "PROBE keys-relabel=1",
        ]:
            key = line.split()[1].split("=")[0]
            lines = [x for x in good if not x.startswith(f"PROBE {key}=")] + [line]
            wrong = kexec_distro.verdict(kexec_distro.probe_results(lines), True)
            self.assertTrue(any(w.startswith(key) for w in wrong), (line, wrong))
        missing = kexec_distro.verdict(kexec_distro.probe_results(GOOD), True)
        self.assertEqual(len(missing), 3, missing)

    def test_the_newest_image_is_taken(self) -> None:
        pattern = kexec_distro.DISTROS["kexec-clone-f44"]["pattern"]
        listing = (
            '<a href="Fedora-Cloud-Base-Generic-44-1.6.x86_64.qcow2">x</a>'
            '<a href="Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2">x</a>'
            '<a href="Fedora-Cloud-Base-Generic-44-1.7.x86_64.raw.xz">x</a>'
        )
        self.assertEqual(
            kexec_distro.newest(listing, str(pattern)),
            "Fedora-Cloud-Base-Generic-44-1.7.x86_64.qcow2",
        )
        self.assertIsNone(kexec_distro.newest("nothing", str(pattern)))

    def test_every_cell_is_in_the_lane(self) -> None:
        from ci import kexec

        for name in kexec_distro.DISTROS:
            self.assertIn(name, kexec.cells())
            self.assertTrue(name.startswith("kexec-clone-"), name)


if __name__ == "__main__":
    unittest.main()
