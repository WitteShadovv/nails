"""The checks cell's reading of ``check``, ``activate`` and ``verify``."""

from __future__ import annotations

import unittest

from ci import kexec_decoy as decoy
from ci import kexec_distro

SWAP = next(f for f in decoy.FAULTS if f.name == "a swap file")
JOURNAL = next(f for f in decoy.FAULTS if f.name == "a persistent journal")

CHECK = """\
ready    binary-location: the program runs from the volume
refused  decoy-persistence: decoy keeps a persistent record of the hidden session: \
systemd-journald keeps a persistent journal on the decoy disk.
         fix: Make the decoy amnesic (Storage=volatile for journald). See docs.
refused  swap: swap can leak memory: file-backed swap /swapfile writes memory
         fix: Disable the active disk swap: sudo swapoff /swapfile.
And read this line too.
refused  log-journal: systemd-journald (process 9) keeps the journal on a disk
         fix: make the journal volatile
skipped  stack, disk and kernel: not checked, since init-missing refused
Not ready: 3 refused, 1 not checked. Fix the first refusal, then check again.

ended=1
"""


class ReportTest(unittest.TestCase):
    def test_the_report_is_read_by_identifier(self) -> None:
        checked = decoy.report(CHECK)
        self.assertEqual(checked["binary-location"][0].mark, "ready")
        self.assertIn("And read this line too.", checked["swap"][0].fix)
        self.assertNotIn("fix:", checked["swap"][0].text)
        self.assertEqual(checked["stack, disk and kernel"][0].mark, "skipped")
        self.assertEqual(
            decoy.refused_by(CHECK), {"decoy-persistence", "swap", "log-journal"}
        )
        self.assertEqual(decoy.status(CHECK), 1)
        self.assertEqual(decoy.status("no status"), -1)

    def test_a_present_fault_needs_its_refusal_remedy_and_window(self) -> None:
        checked = decoy.report(CHECK)
        self.assertEqual(decoy.fault_wrong(checked, SWAP, True), [])
        self.assertEqual(decoy.fault_wrong(checked, JOURNAL, True), [])
        for old, new in (
            ("refused  swap", "warning  swap"),
            ("/swapfile writes", "/other writes"),
            ("sudo swapoff /swapfile", "turn it off"),
        ):
            broken = decoy.report(CHECK.replace(old, new))
            self.assertTrue(decoy.fault_wrong(broken, SWAP, True), old)
        silent = decoy.report(CHECK.replace("log-journal", "log-other"))
        self.assertTrue(decoy.fault_wrong(silent, JOURNAL, True))

    def test_an_undone_fault_must_be_gone(self) -> None:
        self.assertTrue(decoy.fault_wrong(decoy.report(CHECK), SWAP, False))
        self.assertTrue(decoy.fault_wrong(decoy.report(CHECK), JOURNAL, False))
        self.assertEqual(decoy.fault_wrong({}, SWAP, False), [])

    def test_activate_is_refused_by_exactly_the_faults_left(self) -> None:
        good = (
            "decoy-persistence: refused: x\nswap: refused: y\n"
            "refused by decoy-persistence, swap (kept-check)\n\nended=1\n"
        )
        self.assertEqual(decoy.activate_wrong(good, (JOURNAL, SWAP)), [])
        self.assertTrue(decoy.activate_wrong(good, (SWAP,)))
        self.assertTrue(decoy.activate_wrong(good, ()))
        self.assertTrue(
            decoy.activate_wrong(good.replace("ended=1", "ended=0"), (JOURNAL, SWAP))
        )
        later = "the volume has a header (visible-header)\n\nended=1\n"
        self.assertEqual(decoy.activate_wrong(later, ()), [])
        self.assertTrue(decoy.activate_wrong(later, (SWAP,)))

    def test_a_set_up_is_refused_as_check_refuses_before_it_asks(self) -> None:
        run = next(f for f in decoy.FAULTS if f.check == decoy.AT_THE_ENTRY)
        good = (
            CHECK.partition("Not ready: ")[0]
            + f"warning  {run.check}: {run.says} (this stops `activate`)\n"
            + "nothing was asked. Type `unset HISTFILE`. This system's logs hold "
            "the unlock already (init-not-ready)\n\nended=1\n"
        )
        faults = (JOURNAL, SWAP, run)
        self.assertEqual(decoy.set_up_wrong(good, faults), [])
        for old, new in (
            ("ended=1", "ended=0"),
            ("(init-not-ready)", "(clone-busy)"),
            ("nothing was asked", "new password for the copy's accounts: "),
            ("refused  swap", "warning  swap"),
            (f"warning  {run.check}", f"refused  {run.check}"),
            ("logs hold the unlock", "logs"),
            ("unset HISTFILE", "exit"),
        ):
            self.assertIn(old, good)
            self.assertTrue(decoy.set_up_wrong(good.replace(old, new), faults), old)

    def test_a_recorded_terminal_gets_one_refusal_that_names_nothing(self) -> None:
        text = (
            "sudo is set to record this terminal (log_output); take that out of "
            "/etc/sudoers and /etc/sudoers.d, delete the records in "
            "/var/log/sudo-io (or iolog_dir), and run this in a new terminal"
        )
        fix = (
            "fix: take the setting the text names out of sudo's configuration, or "
            "end the recording program, then use a new terminal\n"
        )
        good = {
            "activate": f"{text} (terminal-recorded)\n  {fix}\nended=1\n",
            "check": f"refused  terminal-recorded: {text}\n         {fix}"
            "Not ready: 1 refused, 0 not checked. Fix the first refusal, then "
            "check again.\n\nended=1\n",
        }
        for verb, output in good.items():
            self.assertEqual(decoy.recorded_wrong(verb, output), [])
            for bad in (
                output.replace("ended=1", "ended=0"),
                output.replace("log_output", "log_input"),
                output.replace("terminal-recorded", "kept-check"),
                output.replace("run this", "run nails"),
                "ready    root: the program runs as root\n" + output,
            ):
                self.assertTrue(decoy.recorded_wrong(verb, bad), bad)
        self.assertTrue(decoy.recorded_wrong("check", good["activate"]))
        more = good["check"].replace("1 refused", "2 refused")
        self.assertTrue(decoy.recorded_wrong("check", more))

    def test_the_retired_options_are_found(self) -> None:
        self.assertTrue(decoy.GONE.findall("or pass --allow-persistent-decoy"))
        self.assertTrue(decoy.GONE.findall("run nails recover"))
        self.assertFalse(decoy.GONE.findall("nails check, --deep"))


class FindingsTest(unittest.TestCase):
    def test_every_row_must_be_proved_and_never_fail(self) -> None:
        found = decoy.Findings()
        found.expect(True, "", *decoy.ROWS)
        self.assertEqual(found.verdict(), [])
        found.expect(False, "gone", "auditd")
        self.assertEqual(found.verdict(), ["gone", "catalog row auditd was not proved"])
        self.assertEqual(len(decoy.Findings().verdict()), len(decoy.ROWS))

    def test_every_row_a_step_names_is_a_row_of_the_cell(self) -> None:
        named = {f.row for f in decoy.FAULTS} | {w.row for w in decoy.WARNINGS}
        named |= set(decoy.EXAMINED) | set(decoy.SESSION)
        named |= {"nails-artifacts", "sudo-io-log"}
        self.assertEqual(named, set(decoy.ROWS))
        self.assertEqual(len(decoy.ROWS), len(set(decoy.ROWS)))

    def test_the_cell_is_in_the_lane(self) -> None:
        spec = kexec_distro.DISTROS["kexec-clone-d13-checks"]
        self.assertTrue(spec["checks"])
        self.assertNotIn("pending", spec)

    def test_verify_payloads_are_read(self) -> None:
        payload: dict[str, object] = {
            "findings": [{"severity": "Warn", "message": "x [auditd]"}],
            "examiner": {"groups": [{"findings": [{"catalog_id": "luks-headers"}]}]},
        }
        self.assertEqual(decoy.messages(payload), "Warn: x [auditd]")
        self.assertEqual(decoy.examined(payload), {"luks-headers"})
        self.assertEqual((decoy.messages({}), decoy.examined({})), ("", set()))


if __name__ == "__main__":
    unittest.main()
