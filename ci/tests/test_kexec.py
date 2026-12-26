"""The kexec fence lane's planner (ci/kexec.py)."""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import tempfile
import textwrap
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from ci import kexec


class CellsTest(unittest.TestCase):
    def test_the_lane_s_built_cells_sorted_without_a_pending_stop(self) -> None:
        names = kexec.cells()
        self.assertEqual(names, sorted(names))
        self.assertIn("kexec-fence-f1", names)
        self.assertIn("kexec-fence-w1", names)
        self.assertIn("kexec-fence-w6", names)
        self.assertIn("kexec-fence-e1", names)
        self.assertIn("kexec-clone-d13", names)
        raw = json.loads(kexec.CELLS_JSON.read_text(encoding="utf-8"))
        pending = [n for n, s in raw["stops"].items() if s.get("pending")]
        for name in pending:
            self.assertNotIn(name, names)
        for name in names:
            self.assertTrue(name.startswith(("kexec-", "window-trace-")), name)

    def test_a_cells_file_of_its_own(self) -> None:
        lane = {
            "cells": {"kexec-b": {}},
            "stops": {"kexec-a": {}, "kexec-p": {"pending": "why"}},
            "ends": {"kexec-c": {}},
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cells.json"
            path.write_text(json.dumps(lane), encoding="utf-8")
            self.assertEqual(kexec.cells(path), ["kexec-a", "kexec-b", "kexec-c"])


class RotatingTest(unittest.TestCase):
    def test_successive_runs_walk_the_whole_lane(self) -> None:
        names = [f"c{i:02}" for i in range(10)]
        self.assertEqual(kexec.rotating(names, 0), ["c00", "c01", "c02", "c03"])
        self.assertEqual(kexec.rotating(names, 1), ["c04", "c05", "c06", "c07"])
        self.assertEqual(kexec.rotating(names, 2), ["c08", "c09", "c00", "c01"])
        seen: set[str] = set()
        for key in range(3):
            seen.update(kexec.rotating(names, key))
        self.assertEqual(seen, set(names))

    def test_a_short_lane_and_an_empty_one(self) -> None:
        self.assertEqual(kexec.rotating(["a", "b"], 7), ["a", "b"])
        self.assertEqual(kexec.rotating([], 3), [])


class SelectTest(unittest.TestCase):
    NAMES = ["kexec-a", "kexec-b", "kexec-c", "kexec-d", "kexec-e"]

    def test_all_rotating_and_names(self) -> None:
        self.assertEqual(kexec.select(["all"], self.NAMES, 0), self.NAMES)
        self.assertEqual(
            kexec.select(["rotating"], self.NAMES, 1), kexec.rotating(self.NAMES, 1)
        )
        self.assertEqual(
            kexec.select(["kexec-c,kexec-a kexec-c"], self.NAMES, 0),
            ["kexec-c", "kexec-a"],
        )

    def test_an_unknown_cell_or_nothing_is_refused(self) -> None:
        for spec in (["kexec-z"], [""], ["all", "kexec-a"], ["rotating", "all"]):
            with self.subTest(spec=spec), self.assertRaises(kexec.PlanError):
                kexec.select(spec, self.NAMES, 0)


class ShardsTest(unittest.TestCase):
    def test_every_cell_runs_once_in_at_most_six_a_job(self) -> None:
        names = kexec.cells()
        dealt = kexec.shards(names)
        self.assertEqual(sorted(c for job in dealt for c in job), sorted(names))
        # The distribution cells have a job each; the others share theirs.
        nix = [name for name in names if not name.startswith(kexec.ALONE)]
        alone = len(names) - len(nix)
        self.assertEqual(len(dealt), -(-len(nix) // kexec.CELLS_PER_JOB) + alone)
        for job in dealt:
            self.assertLessEqual(len(job), kexec.CELLS_PER_JOB)
            self.assertEqual(job, sorted(job))

    def test_a_distribution_cell_has_a_job_of_its_own(self) -> None:
        dealt = kexec.shards(["kexec-fence-f1", "kexec-clone-d13", "kexec-fence-w1"])
        self.assertIn(["kexec-clone-d13"], dealt)
        self.assertEqual(sum(len(job) for job in dealt), 3)
        self.assertEqual(kexec.shards(["kexec-clone-d13"]), [["kexec-clone-d13"]])

    def test_a_window_cell_is_the_lanes_and_has_a_job_of_its_own(self) -> None:
        window = kexec.in_group(kexec.cells(), "window")
        self.assertIn("window-trace-fedora-44-kde", window)
        self.assertEqual(sorted(kexec.shards(window)), [[name] for name in window])

    def test_the_flows_spread_over_the_jobs(self) -> None:
        names = [f"kexec-fence-{i:02}" for i in range(10)]
        names += [f"kexec-flow-{c}" for c in "abc"]
        dealt = kexec.shards(names)
        self.assertEqual(len(dealt), 3)
        for job in dealt:
            self.assertEqual(sum(c.startswith("kexec-flow-") for c in job), 1)

    def test_a_rotating_run_is_one_job_and_nothing_is_none(self) -> None:
        self.assertEqual(kexec.shards(["b", "a", "c", "d"]), [["a", "b", "c", "d"]])
        self.assertEqual(kexec.shards([]), [])
        self.assertEqual(kexec.matrix([]), {"include": []})


class MainTest(unittest.TestCase):
    def test_the_plan_as_a_github_matrix(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out):
            code = kexec.main(["plan", "kexec-fence-f1", "--format", "github-matrix"])
        self.assertEqual(code, 0)
        self.assertEqual(
            json.loads(out.getvalue()),
            {"include": [{"shard": "1/1", "cells": "kexec-fence-f1"}]},
        )

    def test_the_groups_split_the_lane(self) -> None:
        names = kexec.cells()
        groups = [kexec.in_group(names, g) for g in kexec.GROUPS]
        self.assertEqual(sorted(n for group in groups for n in group), names)
        self.assertTrue(all(groups))
        self.assertEqual(kexec.in_group(names, None), names)
        self.assertIn("kexec-init-n1", kexec.in_group(names, "flow"))
        with self.assertRaises(kexec.PlanError):
            kexec.in_group(names, "soft-reboot")

    def test_a_bad_plan_exits_2(self) -> None:
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(kexec.main(["plan", "kexec-nothing"]), 2)


if __name__ == "__main__":
    unittest.main()


WORKFLOW = kexec.REPO_ROOT / ".github" / "workflows" / "kexec.yml"


def _select_script() -> str:
    text = WORKFLOW.read_text(encoding="utf-8")
    found = re.search(
        r"^ {8}id: select\n(?: {8}.*\n)*? {8}run: \|\n((?: {10}.*\n|\n)+)",
        text,
        re.M,
    )
    if found is None:
        raise AssertionError("kexec.yml has no select step script")
    return textwrap.dedent(found[1])


class PullRequestScopeTest(unittest.TestCase):
    """A pull request that changes the lane runs every cell, label or not."""

    def test_the_regex_is_the_push_filter(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        paths = re.findall(
            r'^      - "([^"]+)"$', text.partition("pull_request:")[0], re.M
        )
        self.assertTrue(paths)
        parts = [
            re.escape(p[:-3]) + "/" if p.endswith("/**") else re.escape(p) + "$"
            for p in paths
        ]
        found = re.search(r"relevant='([^']+)'", _select_script())
        assert found is not None
        self.assertEqual(
            found[1].replace("\\-", "-"),
            ("^(" + "|".join(parts) + ")").replace("\\-", "-"),
        )

    def select(self, changed: str, labelled: str = "false") -> str:
        return self.outputs(changed, labelled)["run"]

    def outputs(
        self,
        changed: str,
        labelled: str = "false",
        event: str = "pull_request",
        cells: str = "",
        group: str = "",
    ) -> dict[str, str]:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)

            def git(*args: str) -> None:
                subprocess.run(
                    ["git", "-c", "user.name=t", "-c", "user.email=t@t", *args],
                    cwd=repo,
                    check=True,
                    capture_output=True,
                )

            git("init", "-q")
            (repo / "README").write_text("a", encoding="utf-8")
            git("add", ".")
            git("commit", "-qm", "base")
            target = repo / changed
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("b", encoding="utf-8")
            git("add", ".")
            git("commit", "-qm", "change")
            output = repo / "out"
            result = subprocess.run(
                [
                    "bash",
                    "--noprofile",
                    "--norc",
                    "-eo",
                    "pipefail",
                    "-c",
                    _select_script(),
                ],
                cwd=repo,
                env={
                    **os.environ,
                    "EVENT_NAME": event,
                    "LABELLED": labelled,
                    "CELLS_INPUT": cells,
                    "GROUP_INPUT": group,
                    "RUN_NUMBER": "1",
                    "GITHUB_OUTPUT": str(output),
                    "GITHUB_STEP_SUMMARY": str(repo / "summary"),
                    "PYTHONPATH": str(kexec.REPO_ROOT),
                },
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            lines = output.read_text(encoding="utf-8").splitlines()
            return dict(line.partition("=")[::2] for line in lines)

    def test_a_change_to_the_lane_runs_every_cell(self) -> None:
        self.assertEqual(self.select("nails-init/src/main.rs"), "true")
        self.assertEqual(self.select("Cargo.lock"), "true")

    def test_the_entry_groups_run_on_a_change_to_any_crate(self) -> None:
        for group in ("flow", "clone"):
            got = self.outputs("nails-cli/src/main.rs", group=group)
            self.assertEqual(got["run"], "true", group)
            self.assertEqual(self.outputs("docs/ci.md", group=group)["run"], "false")
        self.assertEqual(self.select("nails-cli/src/main.rs"), "false")

    def test_a_change_to_the_volume_script_runs_the_clone_cells(self) -> None:
        for group, runs in (("clone", "true"), ("flow", "false"), ("", "false")):
            got = self.outputs("prepare/volume.sh", group=group)
            self.assertEqual(got["run"], runs, group)

    def test_a_group_plans_only_its_cells(self) -> None:
        got = self.outputs("nails-cli/src/main.rs", group="clone")
        self.assertIn("kexec-clone-", got["matrix"])
        self.assertNotIn("kexec-fence-", got["matrix"])
        self.assertNotIn("kexec-flow-", got["matrix"])

    def test_another_change_runs_none_without_the_label(self) -> None:
        self.assertEqual(self.select("docs/ci.md"), "false")
        self.assertEqual(self.select("docs/ci.md", labelled="true"), "true")

    def test_the_secure_boot_run_takes_two_runners_at_most(self) -> None:
        names = kexec.secure_boot()
        got = self.outputs("docs/ci.md", event="workflow_dispatch", cells="secure-boot")
        if names:
            self.assertEqual(got["run"], "true")
            self.assertEqual(got["max-parallel"], "2")
        else:
            self.assertEqual(got, {"run": "false"})
        other = self.outputs(
            "docs/ci.md", event="workflow_dispatch", cells="kexec-fence-f1"
        )
        self.assertEqual(other["run"], "true")
        self.assertEqual(other["max-parallel"], "256")


class RequiredChecksTest(unittest.TestCase):
    """e2e-result and distro-result report the entry's cells: each workflow
    calls kexec.yml with its group, and its result job reads that call."""

    def test_each_required_check_runs_its_group(self) -> None:
        workflows = kexec.REPO_ROOT / ".github" / "workflows"
        for name, job, group in (
            ("e2e", "e2e-result", "flow"),
            ("distro-e2e", "distro-result", "clone"),
        ):
            with self.subTest(workflow=name):
                text = (workflows / f"{name}.yml").read_text(encoding="utf-8")
                call = re.search(
                    r"(?ms)^  cells:\n.*?^    uses: \./\.github/workflows/kexec\.yml\n"
                    r"    with:\n      group: (\w+)$",
                    text,
                )
                assert call is not None, f"{name}.yml does not call kexec.yml"
                self.assertEqual(call[1], group)
                self.assertIn(group, kexec.GROUPS)
                self.assertRegex(
                    text, rf"(?m)^  {job}:\n    name: {job}\n    needs: \[cells\]$"
                )
                self.assertIn('if [ "$CELLS_RESULT" != success ]; then', text)


class WindowRunsTest(unittest.TestCase):
    """The window's trace cells run every night on next and before a release,
    and no pull request starts them."""

    def test_the_nightly_and_the_release_run_every_window_cell(self) -> None:
        workflows = kexec.REPO_ROOT / ".github" / "workflows"
        nightly = (workflows / "next-nightly.yml").read_text(encoding="utf-8")
        self.assertIn(
            "gh workflow run kexec.yml --ref next -f cells=all -f group=window\n",
            nightly,
        )
        release = (workflows / "release.yml").read_text(encoding="utf-8")
        self.assertRegex(
            release,
            r"(?ms)^  window:\n.*?^    uses: \./\.github/workflows/kexec\.yml\n"
            r"    with:\n      group: window\n      cells: all\n",
        )
        attest = release.partition("\n  attest:\n")[2]
        self.assertRegex(attest, r"\A.*\n    needs: \[[^\]]*\bwindow\b")

    def test_a_red_night_opens_an_issue(self) -> None:
        report = WORKFLOW.read_text(encoding="utf-8").partition("\n  report-status:\n")
        self.assertIn(
            "inputs.group == 'window' && github.ref == 'refs/heads/next'", report[2]
        )
        self.assertIn("'CI red: Window trace'", report[2])


class SecureBootTest(unittest.TestCase):
    """The cells that boot with Secure Boot on, for the weekly run."""

    def test_the_marked_cells_of_a_file_of_its_own(self) -> None:
        lane = {
            "cells": {"kexec-a": {"secure_boot": True}, "kexec-b": {}},
            "stops": {
                "kexec-c": {"secure_boot": True, "pending": "why"},
                "kexec-d": {"secure_boot": False},
            },
            "flows": {"kexec-flow-e": {"secure_boot": True}},
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cells.json"
            path.write_text(json.dumps(lane), encoding="utf-8")
            self.assertEqual(kexec.secure_boot(path), ["kexec-a", "kexec-flow-e"])

    def test_the_lane_s_secure_boot_cells_are_its_cells(self) -> None:
        names = kexec.secure_boot()
        self.assertEqual(names, sorted(names))
        self.assertLessEqual(set(names), set(kexec.cells()))

    def test_secure_boot_selects_them_and_may_select_none(self) -> None:
        names = ["kexec-a", "kexec-b", "kexec-c"]
        self.assertEqual(
            kexec.select(["secure-boot"], names, 0, lambda: ["kexec-c", "kexec-a"]),
            ["kexec-c", "kexec-a"],
        )
        self.assertEqual(kexec.select(["secure-boot"], names, 0, list), [])
        with self.assertRaises(kexec.PlanError):
            kexec.select(["secure-boot", "kexec-a"], names, 0, list)


WEEKLY = kexec.REPO_ROOT / ".github" / "workflows" / "secure-boot-weekly.yml"


class WeeklyWorkflowTest(unittest.TestCase):
    """secure-boot-weekly.yml starts the Secure Boot cells once a week."""

    def test_a_weekly_schedule_that_dispatches_the_secure_boot_cells(self) -> None:
        text = WEEKLY.read_text(encoding="utf-8")
        crons = re.findall(r'^    - cron: "([^"]+)"$', text, re.M)
        self.assertEqual(len(crons), 1)
        minute, hour, day, month, weekday = crons[0].split()
        self.assertEqual((day, month), ("*", "*"))
        self.assertRegex(weekday, r"^[0-6]$")
        self.assertIn("gh workflow run kexec.yml", text)
        self.assertIn("-f cells=secure-boot", text)

    def test_the_lane_reports_a_red_secure_boot_run(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        report = text.partition("\n  report-status:\n")[2]
        self.assertIn("inputs.cells == 'secure-boot'", report)
        self.assertIn("./.github/actions/report-status", report)
        self.assertIn(
            "max-parallel: ${{ fromJSON(needs.plan.outputs.max-parallel) }}", text
        )
