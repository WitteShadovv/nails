# SPDX-FileCopyrightText: 2025-2026 WitteShadovv
# SPDX-License-Identifier: GPL-3.0-or-later
"""When a push to next may skip the cells an identical tree already passed."""

from __future__ import annotations

import contextlib
import io
import re
import unittest
from pathlib import Path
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


def workflow_files() -> list[Path]:
    return sorted([*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")])


def calls(texts: dict[str, str]) -> tuple[list[str], list[str]]:
    """The jobs that call kexec.yml or e2e.yml, and those of them that do not
    grant ``actions: read``."""
    callers: list[str] = []
    lacking: list[str] = []
    for name, text in texts.items():
        for job in re.split(r"(?m)^  (?=[\w-]+:$)", text.partition("jobs:\n")[2]):
            if not re.search(
                r"(?m)^    uses: \./\.github/workflows/(kexec|e2e)\.yml$", job
            ):
                continue
            where = f"{name}:{job.partition(':')[0]}"
            callers.append(where)
            granted = r"(?m)^    permissions:\n(?:      .*\n)*?      actions: read\b"
            if not re.search(granted, job):
                lacking.append(where)
    return callers, lacking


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


def found(
    api: tree_skip.Fetch, wanted: tuple[str, ...] = ("kexec-flow-a1",)
) -> int | None:
    return tree_skip.proving_run(REPO, "e2e.yml", "tree", "before", wanted, api)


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
            "a passed and a failed cell": Api(
                run_of(),
                jobs=(
                    ("1/2 kexec-flow-a1", "success"),
                    ("2/2 kexec-flow-m1", "failure"),
                ),
            ),
        }.items():
            with self.subTest(why):
                self.assertIsNone(found(api))


class CellsTest(unittest.TestCase):
    def test_a_clone_cell_counts(self) -> None:
        api = Api(
            run_of(),
            jobs=(("Clone cells / 1/16 kexec-clone-u2604-sb", "success"),),
        )
        self.assertEqual(found(api, ("kexec-clone-u2604-sb",)), 7)

    def test_every_cell_the_push_would_run_must_have_passed(self) -> None:
        rotated = Api(
            run_of(event="push"),
            jobs=(("1/1 kexec-fence-a1 kexec-fence-a2", "success"),),
        )
        self.assertEqual(found(rotated, ("kexec-fence-a2", "kexec-fence-a1")), 7)
        self.assertIsNone(found(rotated, ("kexec-fence-a3", "kexec-fence-a4")))
        self.assertIsNone(found(rotated, ("kexec-fence-a1", "kexec-fence-a3")))
        self.assertIsNone(found(rotated, ()))

    def test_a_cut_name_counts_no_part_of_a_cell(self) -> None:
        name = "1/1 kexec-fence-e1 kexec-fence-w1..."
        self.assertEqual(tree_skip.cells_of(name), ["kexec-fence-e1"])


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
        "--cells",
        "kexec-flow-a1",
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
        # GitHub refuses a call that grants less than the called jobs declare.
        texts = {p.name: p.read_text(encoding="utf-8") for p in workflow_files()}
        callers, lacking = calls(texts)
        self.assertEqual(lacking, [])
        self.assertLessEqual(
            {"e2e.yml:cells", "distro-e2e.yml:cells", "release.yml:e2e"}
            | {"release.yml:fence", "release.yml:clone"},
            set(callers),
        )

    def test_a_caller_without_the_grant_is_found(self) -> None:
        job = (
            "jobs:\n"
            "  fence:\n"
            "    permissions:\n"
            "      contents: read\n"
            "    uses: ./.github/workflows/kexec.yml\n"
            "  other:\n"
            "    permissions:\n"
            "      actions: read\n"
            "    uses: ./.github/workflows/e2e.yml\n"
        )
        self.assertEqual(
            calls({"x.yml": job}), (["x.yml:fence", "x.yml:other"], ["x.yml:fence"])
        )


if __name__ == "__main__":
    unittest.main()
