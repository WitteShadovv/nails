"""Plan and run the fence lane of the kexec harness (nix/kexec-tests).

Each built cell of ``nix/kexec-tests/cells.json`` is one NixOS test,
``legacyPackages.x86_64-linux.kexec.fence.<cell>``, judged by the harness's
strict oracle. The kexec workflow runs every cell on a pull request's final
head (the ``kexec`` label) and nightly on next, and four rotating cells on
other pushes, in jobs of at most :data:`CELLS_PER_JOB` cells:

    python3 -m ci.kexec plan all|rotating|secure-boot|CELL... [--group GROUP]
        [--key N] [--format FORMAT]
    python3 -m ci.kexec run CELL... [--retries N] [--job-timeout MIN]
        [--log-dir DIR] [--summary FILE] [--heading TEXT] [--github]

``--group`` keeps one :data:`GROUPS` group of the lane: ``fence`` (the
fence and network cells, kexec.yml's own runs), ``flow`` (the NixOS entry's
flow and init cells, which e2e.yml runs), ``clone`` (the distribution
cells, which distro-e2e.yml runs) or ``window`` (the window's trace test per
desktop, nix/window-tests, nightly on next, before a release and by
dispatch); without it the plan
takes every group.
``secure-boot`` takes every cell that boots with Secure Boot on (a cell of
``cells.json`` or a distribution cell marked ``secure_boot``), the set a
weekly run takes (secure-boot-weekly.yml); it may be empty.
``rotating`` takes :data:`ROTATING` cells in a row of the sorted lane,
starting where the key (the workflow's run number) puts it, so successive
runs walk the whole lane. ``run`` builds the cells with ``ci/e2e/run.py``
(``run_build``) under its strict rule: a
cell runs again at most once, and only when its log shows that no oracle
window opened.
"""

from __future__ import annotations

import argparse
import importlib
import importlib.util
import json
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from ci import kexec_distro
from ci.e2e import run

REPO_ROOT = Path(__file__).resolve().parent.parent
#: The lane's cells.
CELLS_JSON = REPO_ROOT / "nix" / "kexec-tests" / "cells.json"
#: The window's trace cells, each a host driver (nix/window-tests).
WINDOW_CELLS_JSON = REPO_ROOT / "nix" / "window-tests" / "cells.json"
#: What starts the name of a cell that runs on the runner, outside the Nix
#: sandbox, in a job of its own.
ALONE = ("kexec-clone-", "window-trace-")
#: The flake attribute set of the cells' tests.
ATTR_PREFIX = ".#legacyPackages.x86_64-linux.kexec.fence"
#: How many cells a rotating run takes.
ROTATING = 4
#: The most cells one job of the lane runs. The cells of a job share its
#: setup, evaluation and the substitution of what they have in common, which
#: takes longer than most cells' own test.
CELLS_PER_JOB = 6
#: VM tests one job builds at once: each cell's VM has two cores, and a hosted
#: runner four.
JOBS = 2
#: Each cell's own timeout (fence-lane.nix's globalTimeout), in seconds, and
#: a flow cell's (flow-lane.nix's: two boots of the decoy and a cold one).
TIMEOUT = 1200
FLOW_TIMEOUT = 2400
#: An init cell's (init-nixos.nix's: the real init, then a session).
INIT_TIMEOUT = 3600


#: The lane's groups, by the prefixes of their cells' names.
GROUPS: dict[str, tuple[str, ...]] = {
    "fence": ("kexec-fence-",),
    "flow": ("kexec-flow-", "kexec-init-"),
    "clone": ("kexec-clone-",),
    "window": ("window-trace-",),
}


class PlanError(Exception):
    """The cells asked for are not the lane's."""


def cells(path: Path = CELLS_JSON) -> list[str]:
    """The names of the lane's cells, sorted: every cell, stop, end, network
    cell and flow of ``cells.json`` but a stop marked pending, and with the
    lane's own file the distribution cells."""
    lane = json.loads(path.read_text(encoding="utf-8"))
    names = (
        list(lane["cells"])
        + list(lane.get("ends", {}))
        + list(lane.get("nets", {}))
        + list(lane.get("flows", {}))
    )
    names += [n for n, raw in lane.get("stops", {}).items() if not raw.get("pending")]
    if path == CELLS_JSON:
        # The distribution cells run on the runner, not as a Nix build
        # (ci/kexec_distro.py).
        names += [
            n for n, spec in kexec_distro.DISTROS.items() if not spec.get("pending")
        ]
        names += json.loads(WINDOW_CELLS_JSON.read_text(encoding="utf-8"))
    return sorted(names)


def secure_boot(path: Path = CELLS_JSON) -> list[str]:
    """The lane's cells that boot with Secure Boot on, sorted: each entry of
    ``cells.json`` with a true ``secure_boot``, and with the lane's own file
    each distribution cell whose spec says so (``ci/kexec_distro.py``, when
    the lane has one)."""
    lane = json.loads(path.read_text(encoding="utf-8"))
    names = [
        name
        for section in ("cells", "stops", "ends", "flows")
        for name, raw in lane.get(section, {}).items()
        if raw.get("secure_boot") is True and not raw.get("pending")
    ]
    if path == CELLS_JSON and importlib.util.find_spec("ci.kexec_distro") is not None:
        distros = getattr(importlib.import_module("ci.kexec_distro"), "DISTROS", {})
        names += [
            n
            for n, spec in distros.items()
            if spec.get("secure_boot") is True and not spec.get("pending")
        ]
    return sorted(set(names))


def rotating(names: Sequence[str], key: int, count: int = ROTATING) -> list[str]:
    """``count`` cells of ``names`` in a row, from the ``key``-th group of
    ``count``, wrapping round: run ``key`` + 1 takes the next ``count``."""
    if not names:
        return []
    start = (key * count) % len(names)
    return [names[(start + i) % len(names)] for i in range(min(count, len(names)))]


def select(
    spec: Sequence[str],
    names: Sequence[str],
    key: int,
    secure: Callable[[], list[str]] = secure_boot,
) -> list[str]:
    """The cells ``spec`` asks for: ``all``, ``rotating``, ``secure-boot``
    (``secure``'s cells of ``names``) or cell names."""
    words = [w for item in spec for w in item.replace(",", " ").split()]
    if words == ["all"]:
        return list(names)
    if words == ["rotating"]:
        return rotating(names, key)
    if words == ["secure-boot"]:
        return [name for name in secure() if name in names]
    unknown = sorted(set(words) - set(names))
    if not words or unknown:
        raise PlanError(
            "name all, rotating, secure-boot or cells of the lane"
            + (f"; no such cell: {', '.join(unknown)}" if unknown else "")
        )
    return list(dict.fromkeys(words))


def in_group(names: Sequence[str], group: str | None) -> list[str]:
    """The cells of ``names`` in ``group``, or all of them for ``None``."""
    if group is None:
        return list(names)
    if group not in GROUPS:
        raise PlanError(f"no such group: {group}; name one of {', '.join(GROUPS)}")
    return [name for name in names if name.startswith(GROUPS[group])]


def _weight(cell: str) -> int:
    # A flow cell boots the decoy twice and a cold one, about twice a fence
    # cell's time.
    return 2 if cell.startswith("kexec-flow-") else 1


def shards(
    selected: Sequence[str], per_job: int = CELLS_PER_JOB
) -> list[list[str]]:
    """``selected`` dealt over as few jobs as hold at most ``per_job`` cells
    each, heaviest first onto the lightest job, every cell in exactly one."""
    # A distribution cell boots its own cloud image on the runner
    # (ci/kexec_distro.py), and a window cell its desktop: one job each.
    alone = [[cell] for cell in selected if cell.startswith(ALONE)]
    selected = [cell for cell in selected if not cell.startswith(ALONE)]
    if not selected:
        return alone
    count = -(-len(selected) // per_job)
    jobs: list[list[str]] = [[] for _ in range(count)]
    loads = [0] * count
    for cell in sorted(selected, key=lambda c: (-_weight(c), c)):
        open_jobs = [i for i in range(count) if len(jobs[i]) < per_job]
        i = min(open_jobs, key=lambda j: (loads[j], j))
        jobs[i].append(cell)
        loads[i] += _weight(cell)
    return [sorted(job) for job in jobs] + alone


def matrix(selected: Sequence[str]) -> dict[str, list[dict[str, str]]]:
    """A GitHub matrix of one job per shard of the cells: its index of the
    count, and its cells, separated by spaces."""
    dealt = shards(selected)
    return {
        "include": [
            {"shard": f"{i}/{len(dealt)}", "cells": " ".join(job)}
            for i, job in enumerate(dealt, 1)
        ]
    }


def _plan(args: argparse.Namespace) -> int:
    selected = select(args.cells, in_group(cells(), args.group), args.key)
    if args.format == "github-matrix":
        print(json.dumps(matrix(selected), separators=(",", ":")))
    else:
        print("\n".join(selected))
    return 0


def _reporter(
    args: argparse.Namespace,
) -> Callable[[Sequence[str], Mapping[str, run.TestOutcome]], None]:
    def report(tests: Sequence[str], outcomes: Mapping[str, run.TestOutcome]) -> None:
        if args.summary is not None:
            with args.summary.open("a", encoding="utf-8") as summary:
                summary.write(run.format_summary(args.heading, tests, outcomes))
        if args.github:
            for annotation in run.format_annotations(tests, outcomes):
                print(annotation)

    return report


def _run(args: argparse.Namespace) -> int:
    limit = None
    if args.job_timeout is not None:
        limit = run.job_time_limit(args.job_timeout, args.retries)
    selected = select(args.cells, cells(), 0)
    return run.run_build(
        selected,
        attr_prefix=ATTR_PREFIX,
        jobs=args.jobs if args.jobs is not None else JOBS,
        retries=args.retries,
        log_dir=args.log_dir,
        report=_reporter(args),
        timeouts={
            cell: INIT_TIMEOUT
            if cell.startswith("kexec-init-")
            else FLOW_TIMEOUT
            if cell.startswith("kexec-flow-")
            else TIMEOUT
            for cell in selected
        },
        limit=limit,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m ci.kexec", description="Plan and run the kexec fence lane."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser("plan", help="the cells to run")
    plan.add_argument(
        "cells", nargs="+", help="all, rotating, secure-boot or cell names"
    )
    plan.add_argument("--group", choices=tuple(GROUPS), help="one group's cells only")
    plan.add_argument("--key", type=int, default=0, help="the rotation's run number")
    plan.add_argument("--format", choices=("lines", "github-matrix"), default="lines")
    plan.set_defaults(handler=_plan)
    build = commands.add_parser("run", help="build the cells' tests")
    build.add_argument("cells", nargs="+", help="all, rotating or cell names")
    build.add_argument(
        "--jobs", type=int, help=f"cells built at once (default {JOBS})"
    )
    build.add_argument("--retries", type=int, default=1)
    build.add_argument("--job-timeout", type=int, metavar="MINUTES")
    build.add_argument("--log-dir", type=Path)
    build.add_argument("--summary", type=Path)
    build.add_argument("--heading", default="Kexec fence lane")
    build.add_argument("--github", action="store_true")
    build.set_defaults(handler=_run)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.handler(args))
    except PlanError as e:
        print(f"ci.kexec: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
