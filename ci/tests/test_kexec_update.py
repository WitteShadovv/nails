"""The update cell of the distribution clones."""

from __future__ import annotations

import subprocess
import unittest

from ci import kexec_distro, kexec_update


class UpdateCellTest(unittest.TestCase):
    def test_a_session_that_tells_all_passes_and_another_does_not(self) -> None:
        want = kexec_update.wants("99.0.0", "later", False)
        found = {key: [value] for key, value in want.items()}
        self.assertEqual(kexec_update.wrong(found, want), [])
        found["update-version"] = ["0.4.0"]
        self.assertEqual(
            kexec_update.wrong(found, want),
            ["update-version=['0.4.0'] (want 99.0.0)"],
        )
        self.assertEqual(len(kexec_update.wrong({}, want)), len(want))

    def test_the_decoy_puts_a_version_in_place(self) -> None:
        def done(code: int, said: str) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess("", code, said)

        placed = "Version 99.0.0 is now in place."
        stopped = done(1, f"{placed}\nrefused  update-placed: this stops here")
        for command, good in (
            (kexec_update.CHECK, stopped),
            (kexec_update.UNDO, done(0, placed)),
        ):
            self.assertEqual(kexec_update.decoy_wrong(good, command, "99.0.0"), [])
            for bad in (done(0, ""), done(2, placed)):
                self.assertTrue(kexec_update.decoy_wrong(bad, command, "99.0.0"))
            self.assertTrue(kexec_update.decoy_wrong(good, command, "0.4.0"))

    def test_the_probe_reads_what_it_writes(self) -> None:
        # Every key the cell wants is one its script tells, in the probe's form.
        told = kexec_update.LAY + kexec_update.TOLD
        want = kexec_update.wants("1", "own", True) | kexec_update.LAID
        for key in want:
            self.assertIn(f"out {key}=", told)
            line = f"[ 1.0] PROBE {key}=1"
            self.assertIn(key, kexec_distro.probe_results(["PROBE begin", line]))
        status = "This is version 0.4.0-rc.1.\nThis is version 99.0.0."
        lines = [li for li in told.splitlines() if "version" in li]
        self.assertEqual(len(lines), 2)
        sed = lines[0] + "; " + lines[1].split("$(")[1].split(" /run")[0]
        ran = subprocess.run(
            sed, shell=True, input=status, capture_output=True, text=True, check=True
        )
        self.assertEqual(ran.stdout.split(), ["0.4.0-rc.1", "99.0.0"])

    def test_an_update_cell_needs_the_later_version(self) -> None:
        cells = [n for n, s in kexec_distro.DISTROS.items() if s.get("update")]
        self.assertEqual(cells, ["kexec-clone-f44-update"])
        unpack = kexec_distro.unpack_command("nails-1.tar.gz", window=True)
        self.assertIn("nails-1/nails-init nails-1/gui;", unpack)


if __name__ == "__main__":
    unittest.main()
