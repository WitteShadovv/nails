# SPDX-FileCopyrightText: 2025-2026 WitteShadovv
# SPDX-License-Identifier: GPL-3.0-or-later
"""Whether a push to next has nothing left to prove.

The kexec lane and E2E (both planned by kexec.yml) need not boot again for a
push whose tree a successful run of the same workflow already tested. The run
that proves it is one of

* a push or a merge group run, which checks out exactly its head commit, or
* a pull request run whose head holds main and the previous tip of next: it
  checks out the merge of the head into one of those two, which then has the
  head's tree,

and in either case one in which every cell the push would run has passed: a
push that ran its four rotating fence cells does not prove the next four.
``main`` prints the run's id and exits 0 when there is one. It exits 1 when there
is none, and when anything about the lookup fails, so that the cells run.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections.abc import Callable, Collection
from typing import Any

#: A cell of the lane, as a job's name lists them, also under the caller's name
#: ("Flow cells / 1/3 kexec-flow-a1 ..."). kexec-result is no cell.
CELL = re.compile(r"\bkexec-(?:fence|flow|init|clone)-[a-z0-9-]+")

Fetch = Callable[[str], Any]


def gh_api(path: str) -> Any:
    done = subprocess.run(
        ["gh", "api", path], capture_output=True, text=True, check=True, timeout=60
    )
    return json.loads(done.stdout)


def cells_of(job: str) -> list[str]:
    """The cells a job's name lists. GitHub ends a name it cut with "...", and
    the last word of one may be part of a cell's name."""
    if job.endswith("..."):
        job = job.removesuffix("...").rpartition(" ")[0]
    return CELL.findall(job)


def proving_run(
    repo: str,
    workflow: str,
    tree: str,
    before: str,
    wanted: Collection[str],
    fetch: Fetch = gh_api,
) -> int | None:
    """The id of a successful run of ``workflow`` that tested ``tree`` and
    passed every cell of ``wanted``."""
    if not wanted:
        return None
    runs = fetch(
        f"repos/{repo}/actions/workflows/{workflow}/runs?status=success&per_page=100"
    )["workflow_runs"]
    for run in runs:
        if (
            run["conclusion"] != "success"
            or run["head_commit"]["tree_id"] != tree
            or (run["head_repository"] or {}).get("full_name") != repo
        ):
            continue
        event, head = run["event"], run["head_sha"]
        if event == "pull_request":
            if not all(
                fetch(f"repos/{repo}/compare/{base}...{head}?per_page=1")["status"]
                in ("ahead", "identical")
                for base in ("main", before)
            ):
                continue
        elif event not in ("push", "merge_group"):
            # A dispatch may have run any part of the cells.
            continue
        jobs = fetch(f"repos/{repo}/actions/runs/{run['id']}/jobs?per_page=100")["jobs"]
        cells = [job for job in jobs if CELL.search(job["name"])]
        ran = {cell for job in cells for cell in cells_of(job["name"])}
        if set(wanted) <= ran and all(job["conclusion"] == "success" for job in cells):
            return int(run["id"])
    return None


def main(argv: list[str] | None = None, fetch: Fetch = gh_api) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m ci.tree_skip")
    parser.add_argument("--repo", required=True)
    parser.add_argument(
        "--workflow-ref", required=True, help="github.workflow_ref of the run"
    )
    parser.add_argument("--tree", required=True)
    parser.add_argument("--before", required=True, help="next's tip before the push")
    parser.add_argument(
        "--cells", required=True, help="the cells the push would run, spaced"
    )
    args = parser.parse_args(argv)
    workflow = args.workflow_ref.partition("@")[0].rpartition("/")[2]
    try:
        found = proving_run(
            args.repo, workflow, args.tree, args.before, args.cells.split(), fetch
        )
    except Exception as error:  # noqa: BLE001 - any doubt: the cells run
        print(
            f"tree skip: the lookup failed, so the cells run: {error}", file=sys.stderr
        )
        return 1
    if found is None:
        return 1
    print(found)
    return 0


if __name__ == "__main__":
    sys.exit(main())
