"""Tests for ci/changes.py, the path filter of ci.yml, and for that of e2e.yml."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import tomllib
import unittest
from pathlib import Path
from unittest import mock

from ci import changes

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"
# The crates of the root workspace that neither the nails binary links nor the
# kexec cells boot (nails-init): the cells are built from their manifests
# alone, so their sources cannot change a VM test, and a change to them must
# not boot one.
NOT_IN_THE_BINARY = frozenset({"nails-oracle"})

NOTHING = {
    "rust": False,
    "testdata": False,
    "fuzz": False,
    "side": False,
    "deps": False,
    "lock": False,
    "nix": False,
    "workflows": False,
    "docs": False,
    "sbom": False,
}
EVERYTHING = {
    "rust": True,
    "testdata": True,
    "fuzz": True,
    "side": True,
    "deps": True,
    "lock": True,
    "nix": True,
    "workflows": True,
    "docs": True,
    "sbom": True,
}

# The filters each work job of ci.yml runs on, the || terms of the job's own
# if:, and none for a job without an if:, which runs on every change. A job that
# loses one is skipped on a change only that filter matches, and gate passes the
# change untested: without testdata, for one, a change to a file only the Rust
# tests read would skip the rust job. Each needs changes alone: a job that also
# needs another is skipped whenever that one is, whatever its own filters say.
JOB_FILTERS = {
    "lint": ("rust", "fuzz", "side"),
    "rust": ("rust", "testdata"),
    "shuffle": ("rust",),
    "side-tests": ("rust", "side"),
    "deps": ("rust", "deps"),
    "vet": ("rust", "side", "deps", "nix"),
    "privileged-mounts": ("rust",),
    "fence-kernel": ("rust",),
    "nix-build": ("rust", "nix", "side"),
    "lint-misc": ("nix", "workflows"),
    # Every change, whatever file it touches.
    "hooks": (),
    "docs-check": ("docs",),
    "sbom": ("sbom",),
}


def only(*names: str) -> dict[str, bool]:
    return {**NOTHING, **dict.fromkeys(names, True)}


def workspace_members() -> list[str]:
    """The members of the root Cargo workspace."""
    with (REPO_ROOT / "Cargo.toml").open("rb") as handle:
        members: list[str] = tomllib.load(handle)["workspace"]["members"]
    return members


def e2e_filter() -> re.Pattern[str] | None:
    """The path filter of kexec.yml's entry groups (flow and clone, which
    e2e.yml and distro-e2e.yml call), or None when it has none."""
    workflow = REPO_ROOT / ".github" / "workflows" / "kexec.yml"
    text = workflow.read_text(encoding="utf-8")
    match = re.search(
        r"^\s*flow \| clone \| ''\)\n\s*relevant='([^']+)'", text, re.MULTILINE
    )
    return re.compile(match[1]) if match else None


def ci_jobs() -> list[str]:
    """The names of the jobs of ci.yml."""
    jobs = CI_WORKFLOW.read_text(encoding="utf-8").partition("\njobs:\n")[2]
    return re.findall(r"^  ([\w-]+):$", jobs, re.M)


def ci_job(name: str) -> str:
    """The lines of job ``name`` in ci.yml, up to the comment or job after it."""
    jobs = CI_WORKFLOW.read_text(encoding="utf-8").partition("\njobs:\n")[2]
    match = re.search(rf"^  {re.escape(name)}:\n((?:    .*\n|\n)*)", jobs, re.M)
    if match is None:
        raise AssertionError(f"ci.yml has no job {name}")
    return match[1]


def ci_needs(name: str) -> list[str]:
    """The jobs that job ``name`` of ci.yml needs."""
    match = re.search(r"^ {4}needs: (.+)$", ci_job(name), re.M)
    if match is None:
        return []
    return [job.strip() for job in match[1].strip("[]").split(",")]


def ci_gated_jobs() -> list[str]:
    """The jobs of ci.yml that gate must wait for: all but gate and those after it."""
    return [job for job in ci_jobs() if job != "gate" and "gate" not in ci_needs(job)]


def ci_step(job: str, step_id: str) -> str:
    """The lines of the step with ``id: step_id`` among the lines of a job."""
    steps = re.split(r"^(?=      - )", job, flags=re.M)
    marker = re.compile(rf"^ {{8}}id: {re.escape(step_id)}$", re.M)
    found = [step for step in steps if marker.search(step)]
    if len(found) != 1:
        raise AssertionError(f"the job has {len(found)} steps with id {step_id}")
    return found[0]


class SelectTest(unittest.TestCase):
    def test_documentation_runs_the_docs_check(self) -> None:
        paths = [
            "CHANGELOG.md",
            "ROADMAP.md",
            "CONTRIBUTING.md",
            "docs/assets/architecture.png",
        ]
        self.assertEqual(changes.select(paths), only("docs"))
        self.assertEqual(changes.select(["docs/ci.md"]), only("docs", "testdata"))

    def test_every_image_a_doc_shows_runs_the_docs_check(self) -> None:
        # docs-check fails on a link to a file that is gone. A pull request that
        # moves or deletes an image alone must run it.
        shown = set()
        for doc in (REPO_ROOT / "README.md", *(REPO_ROOT / "docs").glob("*.md")):
            text = doc.read_text(encoding="utf-8")
            for link in re.findall(r"[\w./-]+\.(?:gif|jpe?g|png|svg)\b", text):
                image = (doc.parent / link).resolve()
                if image.is_file():
                    shown.add(str(image.relative_to(REPO_ROOT)))
        self.assertIn("docs/assets/banner-dark.svg", shown)
        for path in shown:
            with self.subTest(path=path):
                self.assertTrue(changes.select([path])["docs"])

    def test_no_change_runs_nothing(self) -> None:
        self.assertEqual(changes.select([]), NOTHING)

    def test_rust_source_runs_the_rust_jobs(self) -> None:
        for path in (
            "nails-api/src/exit.rs",
            "nails-base/src/lib.rs",
            "nails-core/src/lib.rs",
            "nails-forensics/src/lib.rs",
            "nails-oracle/src/verdict.rs",
            "nails-platform/src/lib.rs",
            "nails-cli/tests/cli_integration.rs",
            "nails-core/benches/performance.rs",
            "benches/performance.rs",
            ".cargo/config.toml",
            ".config/nextest.toml",
            ".config/coverage.toml",
            "rust-toolchain.toml",
            "clippy.toml",
            "justfile",
            "scripts/check-line-count.sh",
            "scripts/check-orphan-modules.sh",
        ):
            with self.subTest(path=path):
                self.assertTrue(changes.select([path])["rust"])

    def test_every_workspace_crate_runs_the_rust_jobs(self) -> None:
        # A crate the filter left out would let a pull request that changes
        # only that crate pass without building or testing anything.
        members = workspace_members()
        self.assertTrue(members)
        for member in members:
            with self.subTest(member=member):
                source = changes.select([f"{member}/src/lib.rs"])
                self.assertEqual(source, only("rust"))
                self.assertTrue(changes.select([f"{member}/Cargo.toml"])["rust"])

    def test_files_the_rust_tests_read_run_the_rust_job(self) -> None:
        # The tests read these from outside the crates: a change to one alone
        # must still run them, or it would pass without the test that checks it.
        for path in (
            "copy-lint.toml",
            "nails.1",
            "docs/schemas/status.schema.json",
            "docs/schemas/config.schema.json",
        ):
            with self.subTest(path=path):
                self.assertEqual(changes.select([path]), only("testdata"))
        for path in (
            "docs/residue-catalog.md",
            "docs/cli.md",
            "docs/configuration.md",
            "docs/decoy-requirements.md",
            "docs/operator-guide.md",
            "docs/threat-model.md",
            "docs/assets/screenshots/help.txt",
            "README.md",
        ):
            with self.subTest(path=path):
                self.assertEqual(changes.select([path]), only("testdata", "docs"))
        for path in (
            ".github/workflows/kexec.yml",
            ".github/workflows/next-nightly.yml",
        ):
            with self.subTest(path=path):
                self.assertEqual(changes.select([path]), only("testdata", "workflows"))
        for path in (
            "nix/e2e-tests/tests/session/session-lifecycle.nix",
            "nix/e2e-tests/fixtures/configs/unknown-key.toml",
            "nix/e2e-tests/fixtures/indicators.json",
            "nix/kexec-tests/py/nails_kexec/attacks.py",
            "nix/kexec-tests/py/nails_kexec/conf.py",
            "nix/kexec-tests/cells.json",
        ):
            with self.subTest(path=path):
                self.assertEqual(changes.select([path]), only("testdata", "nix"))

    def test_the_texts_a_rust_test_scans_run_the_rust_job(self) -> None:
        # nails-cli/tests/cli_reference.rs reads every text of these folders.
        test = REPO_ROOT / "nails-cli" / "tests" / "cli_reference.rs"
        source = test.read_text(encoding="utf-8")
        folders = re.search(r"for dir in \[([^]]+)\] \{\n +texts\(", source)
        ends = re.search(r"else if \[([^]]+)\]\n +\.iter\(\)", source)
        assert folders is not None and ends is not None
        for folder in re.findall(r'"([^"]+)"', folders[1]):
            for end in re.findall(r'"([^"]+)"', ends[1]):
                # No man page lies in these folders.
                if end == ".1" or (folder == "docs" and end in (".rs", ".slint")):
                    continue
                with self.subTest(folder=folder, end=end):
                    selected = changes.select([f"{folder}/a/b{end}"])
                    self.assertTrue(selected["rust"] or selected["testdata"])

    def test_files_no_rust_test_reads_leave_the_rust_job_alone(self) -> None:
        for path in (
            "CONTRIBUTING.md",
            "docs/assets/demo.gif",
            "gui/Cargo.lock",
            "nix/e2e-tests/README.md",
            "nix/e2e-tests/lib/helper.sh",
            "nix/e2e-tests/fixtures/forensics/fls-sample.txt",
            "nix/e2e-tests/fixtures/indicators.json.orig",
            "nix/kexec-tests/py/nails_kexec/verdict.py",
            "nix/kexec-tests/py/tests/test_attacks.py",
            "nix/kexec-tests/layout.json",
            "fuzz/copy-lint.toml",
            "nails.1.orig",
        ):
            with self.subTest(path=path):
                selected = changes.select([path])
                self.assertFalse(selected["rust"] or selected["testdata"])

    def test_fuzz_crate_runs_its_own_filter(self) -> None:
        for path in (
            "fuzz/fuzz_targets/mountinfo.rs",
            "fuzz/src/libmount.rs",
            "fuzz/Cargo.lock",
            "fuzz/seeds/mountinfo/odd-lines",
        ):
            with self.subTest(path=path):
                self.assertEqual(changes.select([path]), only("fuzz"))
        self.assertEqual(changes.select(["fuzz/Cargo.toml"]), only("fuzz", "deps"))
        self.assertFalse(changes.select(["docs/fuzz/notes.md"])["fuzz"])

    def test_side_workspaces_run_their_own_filter(self) -> None:
        for path in (
            "setup/nails-setup/src/wordlist.rs",
            "setup/nails-setup/data/eff_large_wordlist.txt",
            "setup/Cargo.lock",
            "gui/.config/coverage.toml",
            "gui/supply-chain/config.toml",
            "gui/supply-chain/imports.lock",
        ):
            with self.subTest(path=path):
                self.assertEqual(changes.select([path]), only("side"))
        for path in (
            "gui/nails-gui/src/main.rs",
            "gui/nails-gui/tests/client.rs",
            "gui/nails-gui/ui/window.slint",
        ):
            with self.subTest(path=path):
                self.assertEqual(changes.select([path]), only("side", "testdata"))
        for path in (
            "setup/Cargo.toml",
            "setup/nails-setup/Cargo.toml",
        ):
            with self.subTest(path=path):
                self.assertEqual(changes.select([path]), only("side", "deps"))
        # The window ships in the release, so its manifests are SBOM inputs.
        for path in ("gui/Cargo.toml", "gui/nails-gui/Cargo.toml"):
            with self.subTest(path=path):
                self.assertEqual(changes.select([path]), only("side", "deps", "sbom"))
        self.assertFalse(changes.select(["docs/setup/notes.md"])["side"])

    def test_the_files_the_side_workspaces_read_run_their_tests(self) -> None:
        # A test of setup/ or gui/ that reads a file from outside both must run
        # when that file alone changes.
        found = set()
        for folder in ("setup", "gui"):
            for source in (REPO_ROOT / folder).rglob("*.rs"):
                if "target" in source.relative_to(REPO_ROOT).parts:
                    continue
                for up, rest in re.findall(
                    r'"((?:\.\./)+)([\w./-]+)"', source.read_text(encoding="utf-8")
                ):
                    # include_str! starts at the file, a join at the crate.
                    crate = next(
                        d for d in source.parents if (d / "Cargo.toml").is_file()
                    )
                    for start in (source.parent, crate):
                        path = (start / up / rest).resolve()
                        if path.is_file() and path.is_relative_to(REPO_ROOT):
                            found.add(str(path.relative_to(REPO_ROOT)))
        self.assertIn("docs/kexec-refusals.md", found)
        for path in sorted(found):
            with self.subTest(path=path):
                selected = changes.select([path])
                self.assertTrue(selected["rust"] or selected["side"])

    def test_gui_graph_and_policy_are_dependency_changes(self) -> None:
        # gui/ has a cargo-deny policy of its own, which the advisory check
        # covers; setup/ has none, so its lock above is no dependency change.
        self.assertEqual(
            changes.select(["gui/Cargo.lock"]), only("side", "deps", "lock", "sbom")
        )
        self.assertEqual(
            changes.select(["gui/deny.toml"]), only("side", "deps", "lock")
        )

    def test_source_file_is_not_a_dependency_change(self) -> None:
        self.assertEqual(changes.select(["nails-core/src/state.rs"]), only("rust"))

    def test_manifests_and_lockfile_are_dependency_changes(self) -> None:
        for path in ("Cargo.toml", "nails-core/Cargo.toml"):
            with self.subTest(path=path):
                self.assertEqual(changes.select([path]), only("rust", "deps", "sbom"))
        self.assertEqual(
            changes.select(["Cargo.lock"]), only("rust", "deps", "lock", "sbom")
        )

    def test_deny_policy_is_only_a_dependency_change(self) -> None:
        self.assertEqual(changes.select(["deny.toml"]), only("deps", "lock"))
        for path in ("docs/deny.toml", "setup/deny.toml"):
            with self.subTest(path=path):
                self.assertFalse(changes.select([path])["deps"])

    def test_nix_files_run_the_nix_jobs(self) -> None:
        for path in (
            "flake.nix",
            "flake.lock",
            "nix/checks.nix",
            "nix/e2e-tests/README.md",
            ".github/actions/setup-nix/cache_plan.py",
        ):
            with self.subTest(path=path):
                self.assertTrue(changes.select([path])["nix"])
        self.assertEqual(changes.select(["flake.lock"]), only("nix", "sbom"))
        # The release archive carries it.
        self.assertEqual(changes.select(["LICENSE"]), only("nix"))
        self.assertTrue(changes.select(["prepare/volume.sh"])["nix"])

    def test_ci_tooling_runs_the_tooling_checks(self) -> None:
        for path in (
            ".github/workflows/e2e.yml",
            ".github/zizmor.yml",
            ".github/actions/report-status/report_status.py",
            "ci/e2e/plan.py",
            "scripts/run-e2e-tests.sh",
            "pyproject.toml",
            "nix/e2e-tests/lib/helper.sh",
            "justfile",
        ):
            with self.subTest(path=path):
                self.assertTrue(changes.select([path])["workflows"])
        self.assertEqual(changes.select(["ci/e2e/plan.py"]), only("workflows"))
        # The hooks job runs the first and reuse lint reads the others.
        for path in (".pre-commit-config.yaml", "REUSE.toml", "LICENSES/MIT.txt"):
            with self.subTest(path=path):
                self.assertEqual(changes.select([path]), only("workflows"))
        # scripts/tests checks the stub `just new-fuzz-target` writes against
        # the fuzz-target check, so a change to it must run them.
        self.assertEqual(changes.select(["justfile"]), only("rust", "workflows"))

    def test_lookalike_paths_match_only_docs(self) -> None:
        paths = ["docs/Cargo.toml.md", "docs/nails-core/notes.md", "docs/flake.nix.md"]
        self.assertEqual(changes.select(paths), only("docs", "testdata"))

    def test_ci_workflow_or_this_filter_runs_everything(self) -> None:
        for path in (".github/workflows/ci.yml", "ci/changes.py"):
            with self.subTest(path=path):
                self.assertEqual(
                    changes.select(["docs/ci.md", path]), {**EVERYTHING, "lock": False}
                )
                self.assertEqual(changes.select(["Cargo.lock", path]), EVERYTHING)

    def test_filters_combine_over_several_paths(self) -> None:
        paths = ["docs/ci.md", "nails-cli/src/main.rs", "flake.nix"]
        self.assertEqual(
            changes.select(paths), only("rust", "testdata", "nix", "docs", "sbom")
        )

    def test_what_the_sbom_is_made_from_runs_the_sbom_check(self) -> None:
        for path in (
            "Cargo.lock",
            "Cargo.toml",
            "nails-cli/Cargo.toml",
            "nails-core/Cargo.toml",
            "rust-toolchain.toml",
            "flake.nix",
            "flake.lock",
            "gui/Cargo.toml",
            "gui/Cargo.lock",
            "gui/nails-gui/Cargo.toml",
            "nix/gui-bundle/default.nix",
            "ci/release.py",
            ".github/workflows/release.yml",
            ".github/workflows/sbom.yml",
        ):
            with self.subTest(path=path):
                self.assertTrue(changes.select([path])["sbom"])
        self.assertEqual(changes.select(["ci/release.py"]), only("workflows", "sbom"))
        self.assertEqual(
            changes.select([".github/workflows/sbom.yml"]), only("workflows", "sbom")
        )

    def test_other_changes_leave_the_sbom_alone(self) -> None:
        for path in (
            "nails-cli/src/main.rs",
            "fuzz/Cargo.toml",
            "fuzz/Cargo.lock",
            "deny.toml",
            "gui/deny.toml",
            "nix/checks.nix",
            "ci/docs_check.py",
            "ci/e2e/plan.py",
            ".github/workflows/e2e.yml",
            ".github/actions/setup-nix/action.yml",
            "docs/flake.nix.md",
            "docs/ci.md",
        ):
            with self.subTest(path=path):
                self.assertFalse(changes.select([path])["sbom"])


class E2EFilterTest(unittest.TestCase):
    """The path filter of the entry's cells covers everything the binary and
    the nails-init they boot are built from."""

    def setUp(self) -> None:
        relevant = e2e_filter()
        if relevant is None:
            self.fail("kexec.yml has no path filter for its flow and clone groups")
        self.relevant = relevant

    def test_every_workspace_crate_of_the_binary_runs_the_suite(self) -> None:
        members = workspace_members()
        self.assertLessEqual(NOT_IN_THE_BINARY, set(members))
        for member in members:
            with self.subTest(member=member):
                # cargo reads every member's manifest to resolve the workspace,
                # so each one is part of the binary's source.
                self.assertTrue(self.relevant.search(f"{member}/Cargo.toml"))
                source = self.relevant.search(f"{member}/src/lib.rs")
                if member in NOT_IN_THE_BINARY:
                    self.assertIsNone(source)
                else:
                    self.assertTrue(source)

    def test_what_the_binary_is_built_from_runs_the_suite(self) -> None:
        for path in (
            "nails-api/src/exit.rs",
            "nails-oracle/Cargo.toml",
            ".cargo/config.toml",
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
        ):
            with self.subTest(path=path):
                self.assertTrue(self.relevant.search(path))

    def test_other_rust_sources_leave_the_suite_alone(self) -> None:
        for path in (
            "nails-oracle/src/verdict.rs",
            "setup/nails-setup/src/wordlist.rs",
            "gui/nails-gui/src/main.rs",
            "fuzz/Cargo.toml",
            "docs/ci.md",
        ):
            with self.subTest(path=path):
                self.assertIsNone(self.relevant.search(path))


class WorkflowTest(unittest.TestCase):
    """ci.yml acts on every filter that select() sets, and gate on every job.

    A filter the workflow drops, or a job that no longer reads one, passes the
    tests above and every check of the pull request: the job just never runs.
    """

    def test_the_changes_job_passes_on_every_filter(self) -> None:
        # The step that runs changes.py writes a line per filter to its
        # outputs, and the job passes each one on under its own name. Every
        # work job runs only on these, so a step that is skipped, that may fail
        # or that writes them anywhere else skips every work job, and gate
        # passes with nothing run. So does a BASE that compares HEAD with
        # itself, which no path differs from.
        job = ci_job("changes")
        self.assertNotRegex(job, r"(?m)^ {4}(if|continue-on-error):")
        step = ci_step(job, "filter")
        self.assertNotRegex(step, r"(?m)^ {8}(if|continue-on-error):")
        self.assertEqual(
            re.findall(r"^ {8}run:(.*)$", step, re.M),
            [' python3 -m ci.changes ${BASE:+--base "$BASE"} >> "$GITHUB_OUTPUT"'],
        )
        self.assertEqual(
            re.findall(r"^ {10}BASE:(.*)$", step, re.M),
            [
                " ${{ github.event_name == 'pull_request' && 'HEAD^1'"
                " || github.event_name == 'merge_group'"
                " && github.event.merge_group.base_sha || '' }}"
            ],
        )
        passed_on = re.findall(
            r"^ {6}(\w+): \$\{\{ steps\.filter\.outputs\.(\w+) \}\}$", job, re.M
        )
        self.assertCountEqual(passed_on, [(name, name) for name in changes.FILTERS])

    def test_each_job_runs_on_its_filters(self) -> None:
        # Only the job's own if: counts. Read over the whole file, the filter a
        # job dropped would still turn up where another job, or one of the
        # job's steps, reads it. Every job before gate but changes is a work
        # job, whatever it needs, so none can escape the table.
        work = [job for job in ci_gated_jobs() if job != "changes"]
        self.assertCountEqual(work, list(JOB_FILTERS))
        for job, filters in JOB_FILTERS.items():
            with self.subTest(job=job):
                self.assertEqual(ci_needs(job), ["changes"])
                condition = re.search(r"^ {4}if: (.+)$", ci_job(job), re.M)
                if not filters:
                    self.assertIsNone(condition)
                    continue
                if condition is None:
                    raise AssertionError(f"ci.yml's {job} job has no if:")
                self.assertCountEqual(
                    [term.strip() for term in condition[1].split("||")],
                    [f"needs.changes.outputs.{name} == 'true'" for name in filters],
                )

    def test_a_docs_only_change_runs_the_tests_that_read_the_docs(self) -> None:
        for suite in ("-s scripts/tests", "-s ci/tests -t ."):
            with self.subTest(suite=suite):
                self.assertIn(
                    f"          python3 -m unittest discover {suite}\n",
                    ci_job("docs-check"),
                )

    def test_a_rust_change_builds_the_flake_check_that_reads_the_crates(self) -> None:
        # nix/checks.nix gives kexec-helpers fixtures and rules files of
        # nails-fence and nails-kexec, which only the rust filter matches.
        self.assertRegex(
            ci_job("nix-build"), r"\.#checks\.x86_64-linux\.kexec-helpers\b"
        )

    def test_gate_waits_for_every_job(self) -> None:
        # gate never sees the result of a job it does not need, so that job
        # could fail and gate still pass. That holds for every job but those
        # that run after gate, whether it needs changes or not.
        self.assertCountEqual(ci_needs("gate"), ci_gated_jobs())

    def test_gate_always_runs_and_fails_on_what_it_finds(self) -> None:
        # Without always(), gate is skipped as soon as a job it needs was
        # skipped or failed, and a required check that was skipped counts as
        # passed. With continue-on-error, or with its step skipped, gate passes
        # whatever the step finds.
        job = ci_job("gate")
        self.assertEqual(re.findall(r"^ {4}if:(.*)$", job, re.M), [" always()"])
        self.assertNotRegex(job, r"(?m)^ +continue-on-error:")
        self.assertNotRegex(job, r"(?m)^ {8}if:")

    def test_the_jobs_read_the_filters_and_nothing_else(self) -> None:
        # An output that changes.py does not print is empty, so a job or a step
        # gated on it alone would never run. A filter that no job runs on gates
        # nothing.
        text = CI_WORKFLOW.read_text(encoding="utf-8")
        read = set(re.findall(r"\bneeds\.changes\.outputs\.(\w+)", text))
        self.assertLessEqual(read, set(changes.FILTERS))
        runs_on = {name for filters in JOB_FILTERS.values() for name in filters}
        # lock gates steps of the deps job, not a job.
        self.assertIn("needs.changes.outputs.lock == 'true'", text)
        self.assertEqual(runs_on | {"lock"}, set(changes.FILTERS))


def gate_needs(
    changes_result: str = "success",
    filters: dict[str, str] | None = None,
    work: str = "success",
) -> dict[str, dict[str, object]]:
    """The needs context of gate, as toJSON(needs) gives it.

    changes has the result ``changes_result`` and the outputs ``filters``, every
    filter true by default, and each work job has the result ``work``.
    """
    if filters is None:
        filters = dict.fromkeys(changes.FILTERS, "true")
    needs: dict[str, dict[str, object]] = {
        "changes": {"result": changes_result, "outputs": filters}
    }
    for job in JOB_FILTERS:
        needs[job] = {"result": work, "outputs": {}}
    return needs


class GateTest(unittest.TestCase):
    """gate passes only when changes set the filters and no job went red.

    The script of gate's step runs here as the runner runs it, with bash and jq.
    """

    NO_FILTERS = "::error::changes did not set the path filters the work jobs run on\n"

    def run_gate(
        self, needs: dict[str, dict[str, object]]
    ) -> subprocess.CompletedProcess[str]:
        if shutil.which("jq") is None:
            self.fail("jq, which gate runs, is not installed")
        found = re.search(r"^ {8}run: \|\n((?: {10}.*\n|\n)+)", ci_job("gate"), re.M)
        if found is None:
            raise AssertionError("ci.yml's gate job has no run: | script")
        script = textwrap.dedent(found[1])
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        env = {
            **os.environ,
            "NEEDS": json.dumps(needs),
            "GITHUB_STEP_SUMMARY": str(Path(tmp) / "summary.md"),
        }
        # The shell the runner starts for a run: step of shell bash.
        return subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )

    def test_passes_when_every_job_passed(self) -> None:
        result = self.run_gate(gate_needs())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_passes_when_the_filters_skipped_every_job(self) -> None:
        # A change no filter matches skips every job but hooks.
        filters = dict.fromkeys(changes.FILTERS, "false")
        result = self.run_gate(gate_needs(filters=filters, work="skipped"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_fails_when_a_job_failed_or_was_cancelled(self) -> None:
        for red in ("failure", "cancelled"):
            with self.subTest(result=red):
                needs = gate_needs()
                needs["rust"]["result"] = red
                result = self.run_gate(needs)
                self.assertEqual(result.returncode, 1)
                self.assertIn("::error::Failed or cancelled: rust\n", result.stdout)

    def test_fails_when_changes_set_no_filters(self) -> None:
        # Skipped, or passed without writing its outputs: every work job was
        # skipped then, so none could fail. The runner leaves an empty output
        # out of the context, and one it kept fails as well.
        empty = dict.fromkeys(changes.FILTERS, "")
        for result_of_changes, filters in (
            ("skipped", {}),
            ("success", {}),
            ("success", empty),
        ):
            with self.subTest(changes=result_of_changes, filters=filters):
                needs = gate_needs(result_of_changes, filters, work="skipped")
                result = self.run_gate(needs)
                self.assertEqual(result.returncode, 1)
                self.assertIn(self.NO_FILTERS, result.stdout)

    def test_fails_on_a_filter_that_is_neither_true_nor_false(self) -> None:
        filters = {**dict.fromkeys(changes.FILTERS, "false"), "rust": "yes"}
        result = self.run_gate(gate_needs(filters=filters, work="skipped"))
        self.assertEqual(result.returncode, 1)
        self.assertIn(self.NO_FILTERS, result.stdout)


class IgnoredTestsTest(unittest.TestCase):
    """The jobs that run ``--ignored`` tests fail when a binary has none.

    libtest passes when it runs no test, so a job whose tests lost their
    ``#[ignore]`` or moved would stay green and prove nothing.
    """

    def build(self, script: str, empty: str) -> subprocess.CompletedProcess[str]:
        """The build step's ``script``, with test binaries that list one
        ignored test each, but for the one named ``empty``."""
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        cargo = tmp / "cargo"
        cargo.write_text(
            '#!/bin/sh\nwhile [ "$1" != --test ]; do shift; done\n'
            'printf \'{"reason": "compiler-artifact", "target": {"name": "%s"}, \'\\\n'
            f'\'"executable": "{tmp}/bin-%s"}}\' "$2" "$2"\n'
        )
        for name in re.findall(r"--test (\w+)", script):
            listed = "" if name == empty else "refuses: test\\n"
            tests = tmp / f"bin-{name}"
            tests.write_text(
                '#!/bin/sh\n[ "$*" = "--ignored --list" ] || exit 9\n'
                f"printf '{listed}\\n%s tests, 0 benchmarks\\n' {int(bool(listed))}\n"
            )
            tests.chmod(0o755)
        cargo.chmod(0o755)
        env = {
            **os.environ,
            "PATH": f"{tmp}:{os.environ['PATH']}",
            "GITHUB_OUTPUT": str(tmp / "output"),
        }
        return subprocess.run(
            ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )

    def test_a_binary_without_an_ignored_test_fails_the_job(self) -> None:
        jobs = [job for job in ci_jobs() if '"$BIN" --ignored' in ci_job(job)]
        self.assertTrue(jobs)
        for job in jobs:
            step = ci_step(ci_job(job), "build")
            script = textwrap.dedent(step.partition("run: |\n")[2])
            names = re.findall(r"--test (\w+)", script)
            self.assertEqual(len(names), ci_job(job).count('"$BIN" --ignored'))
            with self.subTest(job=job):
                result = self.build(script, "")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            for name in names:
                with self.subTest(job=job, empty=name):
                    result = self.build(script, name)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(f"bin-{name} has no ignored test\n", result.stdout)

    def test_no_other_workflow_runs_ignored_tests(self) -> None:
        for workflow in CI_WORKFLOW.parent.glob("*.yml"):
            if workflow != CI_WORKFLOW:
                with self.subTest(workflow=workflow.name):
                    self.assertNotIn(" --ignored", workflow.read_text(encoding="utf-8"))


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


def write(repo: Path, path: str, text: str = "x\n") -> None:
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")


class DocsOnlyTest(unittest.TestCase):
    def test_markdown_and_the_docs_check_are_docs_only(self) -> None:
        paths = [
            "CHANGELOG.md",
            "docs/ci.md",
            "nails-core/README.md",
            "scripts/docs-check.sh",
            "docs/claims.toml",
            "docs/assets/banner-dark.svg",
        ]
        self.assertTrue(changes.docs_only(paths))

    def test_no_change_is_not_docs_only(self) -> None:
        self.assertFalse(changes.docs_only([]))

    def test_any_other_path_is_not_docs_only(self) -> None:
        # Each is analyzed by CodeQL or matches no filter at all.
        for other in [
            "nails-core/src/lib.rs",
            "ci/changes.py",
            "scripts/render-terminal-svg.py",
            ".github/workflows/codeql.yml",
            ".github/actions/setup-nix/action.yml",
            "nix/kexec-tests/py/nails_kexec/conf.py",
            "gui/src/main.rs",
            "Cargo.lock",
            "LICENSE",
            "docs/schemas/status.json",
            "docs/assets/render.py",
            "docs/md",
            "README.md.rs",
        ]:
            with self.subTest(other=other):
                self.assertFalse(changes.docs_only(["docs/ci.md", other]))

    def test_is_the_docs_filter(self) -> None:
        for path in ["docs/ci.md", "nails-core/src/lib.rs", "LICENSE"]:
            with self.subTest(path=path):
                self.assertEqual(
                    changes.docs_only([path]),
                    bool(changes.FILTERS["docs"].search(path)),
                )


class ChangedPathsTest(unittest.TestCase):
    def setUp(self) -> None:
        # A hook or an outer repository must not redirect git in the scratch repo.
        scrubbed = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("GIT_")
        }
        env = mock.patch.dict(os.environ, scrubbed, clear=True)
        env.start()
        self.addCleanup(env.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name)
        git(self.repo, "init", "--quiet")
        write(self.repo, "nails-core/src/lib.rs", "pub fn old() {}\n")
        write(self.repo, "docs/ci.md")
        git(self.repo, "add", "--all")
        git(self.repo, "commit", "--quiet", "-m", "base")
        self.base = git(self.repo, "rev-parse", "HEAD")

    def test_lists_added_modified_and_removed_paths(self) -> None:
        write(self.repo, "docs/ci.md", "changed\n")
        write(self.repo, "deny.toml")
        (self.repo / "nails-core/src/lib.rs").unlink()
        git(self.repo, "add", "--all")
        git(self.repo, "commit", "--quiet", "-m", "change")
        paths = changes.changed_paths(self.base, self.repo)
        self.assertEqual(
            sorted(paths or []), ["deny.toml", "docs/ci.md", "nails-core/src/lib.rs"]
        )

    def test_a_move_counts_at_both_paths(self) -> None:
        git(self.repo, "mv", "nails-core/src/lib.rs", "docs/lib.rs")
        git(self.repo, "commit", "--quiet", "-m", "move")
        paths = changes.changed_paths(self.base, self.repo)
        self.assertEqual(sorted(paths or []), ["docs/lib.rs", "nails-core/src/lib.rs"])
        self.assertTrue(changes.select(paths or [])["rust"])

    def test_unknown_base_is_none(self) -> None:
        self.assertIsNone(changes.changed_paths("no-such-revision", self.repo))

    def test_same_revision_has_no_paths(self) -> None:
        self.assertEqual(changes.changed_paths(self.base, self.repo), [])


class MainTest(unittest.TestCase):
    def run_main(self, *argv: str) -> list[str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(changes.main(list(argv)), 0)
        return out.getvalue().splitlines()

    def test_without_base_every_filter_is_true(self) -> None:
        self.assertEqual(
            self.run_main(),
            [
                "rust=true",
                "testdata=true",
                "fuzz=true",
                "side=true",
                "deps=true",
                "lock=true",
                "nix=true",
                "workflows=true",
                "docs=true",
                "sbom=true",
            ],
        )

    def test_unknown_base_runs_everything(self) -> None:
        with mock.patch.object(changes, "changed_paths", return_value=None):
            self.assertEqual(
                self.run_main("--base", "HEAD^1"),
                [
                    "rust=true",
                    "testdata=true",
                    "fuzz=true",
                    "side=true",
                    "deps=true",
                    "lock=true",
                    "nix=true",
                    "workflows=true",
                    "docs=true",
                    "sbom=true",
                ],
            )

    def test_prints_github_output_lines(self) -> None:
        with mock.patch.object(changes, "changed_paths", return_value=["deny.toml"]):
            self.assertEqual(
                self.run_main("--base", "HEAD^1"),
                [
                    "rust=false",
                    "testdata=false",
                    "fuzz=false",
                    "side=false",
                    "deps=true",
                    "lock=true",
                    "nix=false",
                    "workflows=false",
                    "docs=false",
                    "sbom=false",
                ],
            )

    def test_docs_only_prints_one_line(self) -> None:
        with mock.patch.object(changes, "changed_paths", return_value=["docs/ci.md"]):
            self.assertEqual(
                self.run_main("--base", "HEAD^1", "--docs-only"), ["docs-only=true"]
            )
        with mock.patch.object(
            changes, "changed_paths", return_value=["docs/ci.md", "ci/kexec.py"]
        ):
            self.assertEqual(
                self.run_main("--base", "HEAD^1", "--docs-only"), ["docs-only=false"]
            )

    def test_docs_only_without_a_known_base_is_false(self) -> None:
        self.assertEqual(self.run_main("--docs-only"), ["docs-only=false"])
        with mock.patch.object(changes, "changed_paths", return_value=None):
            self.assertEqual(
                self.run_main("--base", "HEAD^1", "--docs-only"), ["docs-only=false"]
            )


if __name__ == "__main__":
    unittest.main()
