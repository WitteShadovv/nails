# SPDX-FileCopyrightText: 2025-2026 WitteShadovv
# SPDX-License-Identifier: GPL-3.0-or-later
"""When a push to next may skip the cells an identical tree already passed."""

from __future__ import annotations

import contextlib
import io
import re
import unittest
from typing import Any, ClassVar

from ci import kexec, tree_skip

REPO = "o/r"
WORKFLOWS = kexec.REPO_ROOT / ".github" / "workflows"


def run_of(**changes: Any) -> dict[str, Any]:
    return {
        "id": 7,
        "event": "pull_request",
        "conclusion": "success",
        "head_sha": "head",
        "head_commit": {"tree_id": "tree"},
        "head_repository": {"full_name": REPO},
        **changes,
    }


class Api:
    def __init__(
        self,
        run: dict[str, Any],
        jobs: tuple[tuple[str, str], ...] = (("1/2 kexec-flow-a1", "success"),),
        status: dict[str, str] | None = None,
    ) -> None:
        self.run, self.jobs, self.status = run, jobs, status or {}
        self.asked: list[str] = []

    def __call__(self, path: str) -> Any:
        self.asked.append(path)
        if "/compare/" in path:
            base = path.split("/compare/")[1].split("...")[0]
            return {"status": self.status.get(base, "ahead")}
        if path.endswith("jobs?per_page=100"):
            return {"jobs": [{"name": n, "conclusion": c} for n, c in self.jobs]}
        return {"workflow_runs": [self.run]}


def found(api: tree_skip.Fetch) -> int | None:
    return tree_skip.proving_run(REPO, "e2e.yml", "tree", "before", api)


class ProvingRunTest(unittest.TestCase):
    def test_a_pull_request_run_of_the_same_tree_proves_it(self) -> None:
        api = Api(run_of())
        self.assertEqual(found(api), 7)
        self.assertIn("/workflows/e2e.yml/runs", api.asked[0])

    def test_push_and_merge_group_runs_prove_their_own_commit(self) -> None:
        for event in ("push", "merge_group"):
            self.assertEqual(found(Api(run_of(event=event), status={})), 7, event)

    def test_what_proves_nothing(self) -> None:
        for why, api in {
            "another tree": Api(run_of(head_commit={"tree_id": "other"})),
            "not successful": Api(run_of(conclusion="cancelled")),
            "a dispatch": Api(run_of(event="workflow_dispatch")),
            "the nightly": Api(run_of(event="schedule")),
            "a fork": Api(run_of(head_repository={"full_name": "x/r"})),
            "a head behind next": Api(run_of(), status={"before": "diverged"}),
            "a head behind main": Api(run_of(), status={"main": "behind"}),
            "no cell ran": Api(run_of(), jobs=(("kexec-result", "success"),)),
            "a skipped cell": Api(run_of(), jobs=(("1/1 kexec-flow-a1", "skipped"),)),
        }.items():
            with self.subTest(why):
                self.assertIsNone(found(api))


class MainTest(unittest.TestCase):
    ARGS: ClassVar[list[str]] = [
        "--repo",
        REPO,
        "--workflow-ref",
        "o/r/.github/workflows/kexec.yml@refs/heads/next",
        "--tree",
        "tree",
        "--before",
        "before",
    ]

    def call(self, api: tree_skip.Fetch) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = tree_skip.main(self.ARGS, api)
        return code, out.getvalue()

    def test_it_names_the_run_of_the_same_workflow(self) -> None:
        api = Api(run_of())
        self.assertEqual(self.call(api), (0, "7\n"))
        self.assertIn("/workflows/kexec.yml/runs", api.asked[0])

    def test_a_failed_lookup_means_the_cells_run(self) -> None:
        def down(path: str) -> Any:
            raise OSError("no network")

        broken: tuple[tree_skip.Fetch, ...] = (down, lambda _: {}, lambda _: None)
        for api in broken:
            self.assertEqual(self.call(api), (1, ""))


class WorkflowTest(unittest.TestCase):
    def test_only_a_push_to_next_may_skip(self) -> None:
        text = (WORKFLOWS / "kexec.yml").read_text(encoding="utf-8")
        self.assertEqual(text.count("ci.tree_skip"), 1)
        self.assertIn(
            'if [ "$EVENT_NAME" = push ] && [ "${REF:-}" = refs/heads/next ]', text
        )

    def test_every_caller_grants_the_lookup(self) -> None:
        # GitHub refuses a call that grants less than the called jobs declare,
        # and with it the whole workflow. e2e.yml hands on what kexec.yml asks.
        uses = re.compile(r"(?m)^    uses: \./\.github/workflows/(?:kexec|e2e)\.yml$")
        callers = []
        for path in sorted(WORKFLOWS.glob("*.yml")):
            for job in re.split(r"(?m)^  (?=[\w-]+:$)", path.read_text("utf-8")):
                if not uses.search(job):
                    continue
                name = f"{path.name}#{job.split(':', 1)[0]}"
                callers.append(name)
                with self.subTest(name):
                    self.assertRegex(job, r"(?m)^      actions: read\b")
        for name in ("release.yml#e2e", "release.yml#fence", "release.yml#clone"):
            self.assertIn(name, callers)
        self.assertEqual(
            len(callers),
            sum(
                len(re.findall(r"uses: \./\.github/workflows/(?:kexec|e2e)\.yml", text))
                for text in (p.read_text("utf-8") for p in WORKFLOWS.glob("*.yml"))
            ),
            "a call this test does not see",
        )


if __name__ == "__main__":
    unittest.main()
