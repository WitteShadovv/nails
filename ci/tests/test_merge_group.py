"""Tests for the merge queue of next: the merge_group runs of the required checks.

The queue waits for every required check of the ruleset, so each workflow that
reports one must run on merge_group. A merge group is the queue's own commit:
its HEAD^1 is the previous commit of a rebased pull request, not next, so the
planners compare it with ``github.event.merge_group.base_sha`` instead. The
select steps of e2e.yml, kexec.yml and distro-e2e.yml run here as the runner
runs them, in a scratch repository where a relevant change lies two commits
below HEAD and the commit on top changes only documentation.
"""

from __future__ import annotations

import contextlib
import io
import os
import re
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

from ci import changes

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
# The workflows that report a required check of next, or the code scanning
# results its ruleset requires.
REQUIRED = ("ci", "pr-title", "e2e", "kexec", "distro-e2e", "codeql")


def text(name: str) -> str:
    return (WORKFLOWS / f"{name}.yml").read_text(encoding="utf-8")


def select_script(name: str) -> str:
    """The ``run: |`` script of the plan job's step with ``id: select``."""
    found = re.search(
        r"^ {8}id: select\n(?: {8}.*\n)*? {8}run: \|\n((?: {10}.*\n|\n)+)",
        text(name),
        re.M,
    )
    if found is None:
        raise AssertionError(f"{name}.yml has no select step script")
    return textwrap.dedent(found[1])


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        [
            "git",
            "-c",
            "user.name=CI Test",
            "-c",
            "user.email=ci-test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            *args,
        ],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


class QueueRepo(unittest.TestCase):
    """A scratch repository: next, then a group of two rebased commits."""

    def setUp(self) -> None:
        self.environ = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("GIT_")
        }
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = tmp / "repo"
        self.repo.mkdir()
        self.output = tmp / "output"
        git(self.repo, "init", "--quiet")
        self.write("README.md")
        git(self.repo, "add", "--all")
        git(self.repo, "commit", "--quiet", "-m", "next")
        self.base = git(self.repo, "rev-parse", "HEAD")

    def write(self, path: str) -> None:
        target = self.repo / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"{path}\n", encoding="utf-8")

    def group(self, relevant: str) -> None:
        """A relevant commit, then one on top that changes only docs."""
        for path in (relevant, "docs/notes.md"):
            self.write(path)
            git(self.repo, "add", "--all")
            git(self.repo, "commit", "--quiet", "-m", path)

    def run_select(self, workflow: str, **env: str) -> dict[str, str]:
        self.output.write_text("", encoding="utf-8")
        result = subprocess.run(
            [
                "bash",
                "--noprofile",
                "--norc",
                "-eo",
                "pipefail",
                "-c",
                select_script(workflow),
            ],
            cwd=self.repo,
            env={
                **self.environ,
                "GITHUB_OUTPUT": str(self.output),
                "GITHUB_STEP_SUMMARY": str(self.output.with_name("summary")),
                "PYTHONPATH": str(REPO_ROOT),
                **env,
            },
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        lines = self.output.read_text(encoding="utf-8").splitlines()
        return dict(line.partition("=")[::2] for line in lines)


class TriggerTest(unittest.TestCase):
    def test_every_required_workflow_runs_on_a_merge_group(self) -> None:
        for name in REQUIRED:
            with self.subTest(workflow=name):
                on = text(name).partition("\non:\n")[2].partition("\n\n")[0]
                self.assertRegex(
                    on, r"(?m)^  merge_group:\n    types: \[checks_requested\]$"
                )

    def test_no_merge_group_shares_a_concurrency_group_with_a_pull_request(
        self,
    ) -> None:
        # The pull request number is empty in a merge group, so each group
        # falls back to github.ref, the queue's own branch.
        for name in REQUIRED:
            with self.subTest(workflow=name):
                group = re.search(r"(?m)^  group: (.+)$", text(name))
                assert group is not None
                self.assertIn(
                    "github.event.pull_request.number || github.ref", group[1]
                )

    def test_pr_title_passes_a_merge_group_under_its_check_name(self) -> None:
        workflow = text("pr-title")
        self.assertRegex(workflow, r"(?m)^  pr-title:\n    name: pr-title$")
        self.assertIn("if: github.event_name == 'merge_group'", workflow)
        self.assertRegex(
            workflow,
            r"if: github\.event_name == 'pull_request'\n\s+uses: amannn/",
        )

    def test_the_planners_fetch_the_history_of_a_merge_group(self) -> None:
        depth = "fetch-depth: ${{ github.event_name != 'merge_group' && 2 || 0 }}"
        for name in ("ci", "kexec", "distro-e2e"):
            with self.subTest(workflow=name):
                self.assertIn(depth, text(name))
        self.assertIn("fetch-depth: 0", text("e2e"))

    def test_ci_compares_a_merge_group_with_its_base(self) -> None:
        workflow = text("ci")
        base = "github.event_name == 'merge_group' && github.event.merge_group.base_sha"
        pull = "github.event_name == 'pull_request' && 'HEAD^1'"
        self.assertIn(f"BASE: ${{{{ {pull} || {base} || '' }}}}", workflow)
        before = f"BEFORE: ${{{{ {pull} || {base} || github.event.before }}}}"
        self.assertIn(before, workflow)


class ChangesTest(QueueRepo):
    """ci/changes.py with the merge group's base, as ci.yml passes it."""

    def outputs(self, base: str) -> dict[str, str]:
        out = io.StringIO()
        old = Path.cwd()
        os.chdir(self.repo)
        try:
            with (
                contextlib.redirect_stdout(out),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                changes.main(["--base", base])
        finally:
            os.chdir(old)
        return dict(line.partition("=")[::2] for line in out.getvalue().splitlines())

    def test_a_change_below_the_top_commit_runs_its_jobs(self) -> None:
        self.group("nails-core/src/lib.rs")
        self.assertEqual(self.outputs(self.base)["rust"], "true")
        # HEAD^1, the pull request's base, would miss it.
        self.assertEqual(self.outputs("HEAD^1")["rust"], "false")

    def test_an_unknown_base_runs_everything(self) -> None:
        self.group("docs/x.md")
        self.assertTrue(all(v == "true" for v in self.outputs("0" * 40).values()))


class E2eSelectTest(QueueRepo):
    def select(self, base: str) -> dict[str, str]:
        return self.run_select(
            "e2e",
            EVENT_NAME="merge_group",
            MODE_INPUT="",
            RUNNER_INPUT="",
            MAX_SHARDS_INPUT="",
            TESTS_INPUT="",
            CACHE_INPUT="",
            FULL_LABEL="false",
            PUSH_BEFORE="",
            MERGE_GROUP_BASE=base,
        )

    def test_a_merge_group_runs_the_affected_tests_against_its_base(self) -> None:
        self.group("nails-core/src/lib.rs")
        outputs = self.select(self.base)
        self.assertEqual(outputs["mode"], "affected")
        self.assertEqual(outputs["base"], self.base)

    def test_a_merge_group_outside_the_paths_tests_nothing(self) -> None:
        self.group("docs/x.md")
        self.assertEqual(self.select(self.base)["mode"], "skip")

    def test_without_a_known_base_it_runs_everything(self) -> None:
        self.group("docs/x.md")
        for base in ("", "0" * 40):
            with self.subTest(base=base):
                outputs = self.select(base)
                self.assertEqual(outputs["mode"], "all")
                self.assertEqual(outputs["base"], "")


class KexecSelectTest(QueueRepo):
    def select(self, base: str) -> str:
        return self.run_select(
            "kexec",
            EVENT_NAME="merge_group",
            LABELLED="false",
            CELLS_INPUT="",
            RUN_NUMBER="1",
            MERGE_GROUP_BASE=base,
        )["run"]

    def test_a_change_to_the_lane_below_the_top_runs_every_cell(self) -> None:
        self.group("nails-init/src/main.rs")
        self.assertEqual(self.select(self.base), "true")

    def test_another_change_runs_none(self) -> None:
        self.group("docs/x.md")
        self.assertEqual(self.select(self.base), "false")

    def test_without_a_known_base_every_cell_runs(self) -> None:
        self.group("docs/x.md")
        self.assertEqual(self.select(""), "true")
        self.assertEqual(self.select("0" * 40), "true")


class DistroSelectTest(QueueRepo):
    def select(self, base: str) -> dict[str, str]:
        return self.run_select(
            "distro-e2e",
            EVENT_NAME="merge_group",
            EVENT_ACTION="checks_requested",
            EVENT_LABEL="",
            LABELLED="false",
            SUITE_INPUT="",
            RUNNER_INPUT="",
            MAX_JOBS_INPUT="",
            MERGE_GROUP_BASE=base,
        )

    def test_a_change_below_the_top_runs_the_gating_suites(self) -> None:
        self.group("nails-core/src/lib.rs")
        outputs = self.select(self.base)
        self.assertEqual(outputs["suites"], "records refusal")
        self.assertEqual(outputs["unchanged"], "false")

    def test_a_merge_group_outside_the_paths_tests_nothing(self) -> None:
        self.group("docs/x.md")
        outputs = self.select(self.base)
        self.assertEqual(outputs["suites"], "")
        self.assertEqual(outputs["unchanged"], "true")

    def test_without_a_known_base_the_gating_suites_run(self) -> None:
        self.group("docs/x.md")
        for base in ("", "0" * 40):
            with self.subTest(base=base):
                self.assertEqual(self.select(base)["suites"], "records refusal")


if __name__ == "__main__":
    unittest.main()
