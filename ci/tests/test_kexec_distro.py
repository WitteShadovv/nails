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


OOMD = (
    'avc:  denied  { sendto } for  pid=312 comm="systemd-oomd" '
    'path="/run/systemd/journal/socket" '
    "scontext=system_u:system_r:systemd_oomd_t:s0 "
    "tcontext=system_u:system_r:syslogd_t:s0 "
    "tclass=unix_dgram_socket permissive=0"
)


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
        self.assertEqual(len(missing), 3, missing)  # mode, keys, avc count

    def test_only_the_known_denials_pass(self) -> None:
        oomd = OOMD
        issue = oomd.replace("systemd_oomd_t", "systemd_ssh_issue_t").replace(
            "systemd-oomd", "systemd-ssh-iss"
        )
        base = [*GOOD, "PROBE selinux=Enforcing", "PROBE keys-relabel=0"]

        def judge(*lines: str) -> list[str]:
            probe = [*base, f"PROBE avc={len(lines)}"]
            probe += [f"PROBE avc-line=[    3.6] audit: {x}" for x in lines]
            return kexec_distro.verdict(kexec_distro.probe_results(probe), True)

        self.assertEqual(judge(oomd, issue), [])
        lost = [*base, "PROBE avc=0", "PROBE audit-lost=yes"]
        wrong = kexec_distro.verdict(kexec_distro.probe_results(lost), True)
        self.assertIn("audit lines were lost", wrong)
        for other in [
            oomd.replace("systemd_oomd_t", "systemd_hwdb_t"),
            oomd.replace("syslogd_t", "init_t"),
            oomd.replace("sendto", "write"),
            oomd.replace("unix_dgram_socket", "unix_stream_socket"),
            oomd.replace("/run/systemd/journal/socket", "/dev/log"),
            "something avc:  denied that does not read",
            "avc:  denied  { read } for comm=x " + oomd,
        ]:
            wrong = judge(oomd, other)
            self.assertTrue(any(w.startswith("denial") for w in wrong), other)
        self.assertTrue(
            any(
                w.startswith("avc=")
                for w in kexec_distro.verdict(
                    kexec_distro.probe_results(
                        [*base, "PROBE avc=2", f"PROBE avc-line={oomd}"]
                    ),
                    True,
                )
            )
        )

    def test_each_release_takes_only_its_own_denials(self) -> None:
        issue = OOMD.replace("systemd_oomd_t", "systemd_ssh_issue_t")
        base = [*GOOD, "PROBE selinux=Enforcing", "PROBE keys-relabel=0"]
        probe = [*base, "PROBE avc=1", f"PROBE avc-line={issue}"]
        f45 = kexec_distro.DISTROS["kexec-clone-f45"]["denials"]
        f44 = kexec_distro.DISTROS["kexec-clone-f44"]["denials"]
        found = kexec_distro.probe_results(probe)
        self.assertTrue(kexec_distro.verdict(found, True, f45))  # type: ignore[arg-type]
        self.assertEqual(kexec_distro.verdict(found, True, f44), [])  # type: ignore[arg-type]

    def test_a_journal_that_cannot_be_read_fails(self) -> None:
        probe = [*GOOD, "PROBE selinux=Enforcing", "PROBE keys-relabel=0"]
        probe += ["PROBE avc=0", "PROBE journal-failed=yes"]
        wrong = kexec_distro.verdict(kexec_distro.probe_results(probe), True)
        self.assertIn("the journal could not be read", wrong)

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
