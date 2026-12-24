"""What must pass before release.yml attests anything.

The scripts of the result jobs run here as the runner runs them, with bash and
jq, over every result a job can end with.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[2] / ".github" / "workflows"
NOT_PASSED = ("failure", "cancelled", "skipped", "")


def workflow(name: str) -> str:
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def job(name: str, of: str) -> str:
    """The text of job ``name`` of the workflow ``of``, to the next job."""
    found = re.search(
        rf"^  {re.escape(name)}:\n((?:(?:    .*)?\n)+)", workflow(of), re.M
    )
    if found is None:
        raise AssertionError(f"{of} has no job {name}")
    return found[1]


def script(text: str, step: str) -> str:
    """The ``run: |`` script of the step called ``step`` in a job's text."""
    after = text.split(f"      - name: {step}\n", 1)[1]
    found = re.search(r"^ {8}run: \|\n((?: {10}.*\n|\n)+)", after, re.M)
    if found is None:
        raise AssertionError(f"{step} has no run: | script")
    return textwrap.dedent(found[1])


def bash(text: str, **env: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", text],
        env={**os.environ, **env},
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


class AttestTest(unittest.TestCase):
    """attest runs only after every gate: a needed job that failed, was
    skipped or was cancelled skips it, unless it has an ``if:`` of its own."""

    GATES = ("build", "rebuild", "e2e", "fence", "clone", "oracle", "sbom")

    def test_it_needs_every_gate_and_sets_no_condition(self) -> None:
        for name, needs in (
            ("attest", self.GATES),
            ("verify-attestations", ("attest",)),
            ("draft-release", ("attest", "verify-attestations")),
        ):
            text = job(name, "release.yml")
            listed = re.search(r"^    needs: \[(.*)\]$", text, re.M)
            assert listed, name
            for needed in needs:
                self.assertIn(needed, listed[1].split(", "), name)
            self.assertNotRegex(text, r"(?m)^    if:", name)

    def test_no_gate_can_be_left_out_or_pass_red(self) -> None:
        for name in self.GATES:
            text = job(name, "release.yml")
            self.assertNotRegex(text, r"(?m)^    (if|continue-on-error):", name)

    def test_the_oracle_runs_here_without_a_cache_over_this_runs_archive(self) -> None:
        text = job("oracle", "release.yml")
        self.assertIn("uses: ./.github/workflows/oracle-real-nightly.yml\n", text)
        self.assertIn("fresh: true\n", text)
        self.assertIn("release-artifact: release-bundle\n", text)
        self.assertNotIn("secrets:", text)

    def test_a_fresh_oracle_run_reads_no_cache(self) -> None:
        tools = job("tools", "oracle-real-nightly.yml")
        cache = tools.split("- name: Set up Rust cache\n", 1)[1]
        self.assertTrue(cache.startswith("        if: ${{ !inputs.fresh }}\n"))
        produce = job("produce-kexec", "oracle-real-nightly.yml")
        self.assertIn("cache: ${{ inputs.fresh && 'false' || 'true' }}\n", produce)
        text = workflow("oracle-real-nightly.yml")
        self.assertEqual(text.count("rust-cache@"), 1)
        self.assertEqual(text.count("actions/setup-nix"), 1)


class OracleResultTest(unittest.TestCase):
    JOBS = ("tools", "scan-btrfs", "produce-kexec", "scan-kexec")

    def run_result(self, results: dict[str, str]) -> int:
        text = job("oracle-result", "oracle-real-nightly.yml")
        needs = {name: {"result": result} for name, result in results.items()}
        done = bash(script(text, "Check the outcome"), NEEDS=json.dumps(needs))
        return done.returncode

    def test_it_always_runs_and_waits_for_every_job(self) -> None:
        text = job("oracle-result", "oracle-real-nightly.yml")
        self.assertIn(f"    needs: [{', '.join(self.JOBS)}]\n", text)
        self.assertIn("    if: always()\n", text)
        for name in self.JOBS:
            self.assertNotIn(
                "continue-on-error", job(name, "oracle-real-nightly.yml"), name
            )

    def test_only_four_passed_jobs_pass(self) -> None:
        good = dict.fromkeys(self.JOBS, "success")
        self.assertEqual(self.run_result(good), 0)
        for name in self.JOBS:
            for result in NOT_PASSED:
                with self.subTest(job=name, result=result):
                    self.assertNotEqual(self.run_result({**good, name: result}), 0)
        self.assertNotEqual(self.run_result({}), 0, "no job at all")

    def test_both_decoys_are_run_and_examined(self) -> None:
        produce = job("produce-kexec", "oracle-real-nightly.yml")
        scan = job("scan-kexec", "oracle-real-nightly.yml")
        self.assertIn("cell: [kexec-clone-d13, kexec-clone-f44]\n", produce)
        self.assertEqual(
            re.findall(r"- cell: (\S+)\n +verdict: (\S+)\n", scan),
            [("kexec-clone-d13", "clean"), ("kexec-clone-f44", "partial")],
        )


class KexecResultTest(unittest.TestCase):
    """A call that asks for cells and gets none is no pass."""

    def run_result(self, **changed: str) -> int:
        env = {
            "PLAN_RESULT": "success",
            "RUN": "true",
            "CELLS_INPUT": "all",
            "ARCHIVE_RESULT": "success",
            "CELL_RESULT": "success",
            **changed,
        }
        text = script(job("kexec-result", "kexec.yml"), "Check the outcome")
        return bash(text, **env).returncode

    def test_the_result_job_always_runs(self) -> None:
        self.assertIn("    if: always()\n", job("kexec-result", "kexec.yml"))

    def test_asked_for_cells_must_have_run_and_passed(self) -> None:
        self.assertEqual(self.run_result(), 0)
        self.assertEqual(self.run_result(ARCHIVE_RESULT="skipped"), 0)
        for result in NOT_PASSED:
            with self.subTest(result=result):
                self.assertNotEqual(self.run_result(PLAN_RESULT=result), 0)
                self.assertNotEqual(self.run_result(CELL_RESULT=result), 0)
        for run in ("false", ""):
            for cells in ("all", "rotating", "kexec-fence-f1"):
                with self.subTest(run=run, cells=cells):
                    code = self.run_result(
                        RUN=run, CELLS_INPUT=cells, CELL_RESULT="skipped"
                    )
                    self.assertNotEqual(code, 0)

    def test_a_change_that_needs_no_cell_still_passes(self) -> None:
        for cells in ("", "secure-boot"):
            code = self.run_result(
                RUN="false", CELLS_INPUT=cells, CELL_RESULT="skipped"
            )
            self.assertEqual(code, 0, cells)

    def test_an_empty_plan_fails_unless_it_is_secure_boots(self) -> None:
        text = script(job("plan", "kexec.yml"), "Select the cells")
        with tempfile.TemporaryDirectory() as tmp:
            fake = Path(tmp) / "python3"
            fake.write_text("#!/bin/sh\necho '{\"include\":[]}'\n", encoding="utf-8")
            fake.chmod(0o755)
            for cells, code in (("all", 1), ("rotating", 1), ("secure-boot", 0)):
                output = Path(tmp) / f"{cells}.out"
                done = bash(
                    text,
                    PATH=f"{tmp}:{os.environ['PATH']}",
                    EVENT_NAME="push",
                    LABELLED="false",
                    CELLS_INPUT=cells,
                    GROUP_INPUT="clone",
                    RUN_NUMBER="1",
                    MERGE_GROUP_BASE="",
                    GITHUB_OUTPUT=str(output),
                    GITHUB_STEP_SUMMARY=str(Path(tmp) / "summary.md"),
                )
                self.assertEqual(done.returncode, code, done.stdout + done.stderr)
                if code == 0:
                    self.assertEqual(output.read_text(), "run=false\n")


if __name__ == "__main__":
    unittest.main()
