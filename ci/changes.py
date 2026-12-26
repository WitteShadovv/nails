"""Decide which ci.yml jobs a pull request needs.

The ``changes`` job in ci.yml runs this once, and every other job is gated on
its outputs, so the path rules live here and nowhere else. Each filter is a
pattern over repository paths; it is true when at least one changed path
matches it, and a job runs when one of its filters is true. The hooks job
alone has none: its hooks read every file, so it runs on every change.

Only pull requests are filtered. Without a base revision (a push to main, a
manual run) every filter is true: those runs are unattended, they keep the
shared Rust cache warm, and a skipped job could never close the CI red issue.
An unknown base revision counts as a change to everything, and so does a
change to ci.yml or to this file, since either can alter any job.

Usage: python3 -m ci.changes [--base REV] [--docs-only]

Prints one ``name=true|false`` line per filter, the format of
``$GITHUB_OUTPUT``, and explains the decision on stderr. With --docs-only it
prints the single line ``docs-only=true|false`` instead: true when at least
one path changed and every changed path matches the docs filter. codeql.yml
skips its analysis of a pull request into next on that line, so the docs
filter is the one definition of a docs-only change for both workflows.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from collections.abc import Iterable, Sequence
from pathlib import Path

FILTERS: dict[str, re.Pattern[str]] = {
    # Everything cargo reads, plus the files that decide how the Rust jobs run.
    # Every crate of the root workspace lives in a nails-*/ directory, so a new
    # crate runs the Rust jobs without an edit here; ci/tests checks each member
    # of the root Cargo.toml against this pattern.
    "rust": re.compile(
        r"^(nails-[^/]+/|benches/|\.cargo/|\.config/(nextest|coverage)\.toml$"
        r"|Cargo\.(toml|lock)$|rust-toolchain\.toml$|(clippy|rustfmt)\.toml$"
        r"|justfile$|scripts/check-[^/]+\.sh$)"
    ),
    # The files outside the crates that the Rust tests read: the copy-lint
    # rules, the JSON schemas of the machine interface, the man page, the
    # README, the docs and the window's sources (nails-cli's tests keep a
    # hidden configuration in the decoy's /etc/nixos out of all of these, and
    # others keep single docs in step with the code), the VM tests and
    # fixtures under nix/e2e-tests/ that they read, the kexec harness's attack
    # table, which names the invariant ids nails-init's tests check against
    # it, its cells, whose command line nails-fence's tests check against its
    # own, its configuration writer, whose optional dm-crypt words nails-
    # fence's tests check against its own, and the workflows that run the
    # cells the residue catalog names. A change to one runs the rust job,
    # which runs every test of the workspace. A test that reads another file
    # from outside the crates adds its path here.
    "testdata": re.compile(
        r"^(copy-lint\.toml|nails\.1|README\.md"
        r"|docs/.+\.(md|svg|txt)|gui/.+\.(md|rs|slint|svg|txt)"
        r"|nix/e2e-tests/fixtures/indicators\.json"
        r"|nix/kexec-tests/py/nails_kexec/(attacks|conf|init_cell)\.py|nix/kexec-tests/cells\.json"
        r"|ci/kexec(_decoy|_distro)?\.py"
        r"|\.github/workflows/((distro-)?e2e|kexec|next-nightly)\.yml)$"
        r"|^(docs/schemas|nix/e2e-tests/tests|nix/e2e-tests/fixtures/configs)/"
    ),
    # The fuzz crate, a workspace of its own: the lint job checks its lock and
    # its formatting.
    "fuzz": re.compile(r"^fuzz/"),
    # The side workspaces, setup/ and gui/, each a Cargo workspace of its own
    # outside the root one: the lint job checks their formatting and clippy,
    # and the side-tests job runs their tests. One of these holds the setup
    # program's texts to the table of refusals.
    "side": re.compile(r"^(setup|gui)/|^docs/kexec-refusals\.md$"),
    # The dependency graphs and their cargo-deny policies, the root workspace's
    # and the gui/ workspace's, and the root workspace's cargo-vet store (the
    # gui/ one is under side); the advisory check gates on these.
    "deps": re.compile(
        r"^((gui/)?(Cargo\.lock|deny\.toml)|(.+/)?Cargo\.toml)$|^supply-chain/"
    ),
    # The locks and the cargo-deny policies alone, of the root and gui/
    # workspaces: the advisory and yank check and the ignore expiry check gate
    # a pull request only when one of these changed, so that a new advisory or
    # an upstream yank blocks no unrelated change. A manifest change that
    # alters the graph changes the lock too (--locked). Not even a change to
    # ci.yml or this file sets it without such a change.
    "lock": re.compile(r"^(gui/)?(Cargo\.lock|deny\.toml)$"),
    # The flake and what it evaluates besides the Rust sources, the license
    # and the scripts that the release archive carries among it.
    "nix": re.compile(
        r"^(flake\.(nix|lock)$|nix/|prepare/|LICENSE$|\.github/actions/setup-nix/)|\.nix$"
    ),
    # The CI tooling: workflows, composite actions, the ci package, scripts,
    # the justfile, whose fuzz-target stub scripts/tests checks, and the hook
    # and license settings, which the hooks and lint-misc jobs read.
    "workflows": re.compile(
        r"^(\.github/|ci/|scripts/|LICENSES/|pyproject\.toml$|justfile$"
        r"|\.pre-commit-config\.yaml$|REUSE\.toml$)|\.sh$"
    ),
    # The Markdown docs, the images they show, the checker that lints them and
    # the register of the docs' security claims that the docs-check job holds
    # them to. codeql.yml skips a change to these alone, so no code belongs in
    # it.
    "docs": re.compile(
        r"\.md$|^docs/assets/.+\.(gif|jpe?g|png|svg|txt)$"
        r"|^scripts/docs-check\.sh$|^docs/claims\.toml$"
    ),
    # What the release SBOM is made from and what makes it: the manifests and
    # the lock of the binary's crates and of the window's, the toolchain, the
    # flake that pins musl and the window bundle's libraries (and its list of
    # them), ci/release.py and the two workflows that run it.
    "sbom": re.compile(
        r"^(Cargo\.lock|(nails-[^/]+/)?Cargo\.toml|rust-toolchain\.toml|flake\.(nix|lock)"
        r"|gui/(Cargo\.(toml|lock)|nails-gui/Cargo\.toml)|nix/gui-bundle/default\.nix"
        r"|ci/release\.py|\.github/workflows/(release|sbom)\.yml)$"
    ),
}

# A change to one of these can alter any job, so it runs them all.
RUN_EVERYTHING = frozenset({".github/workflows/ci.yml", "ci/changes.py"})


def everything() -> dict[str, bool]:
    return dict.fromkeys(FILTERS, True)


def select(paths: Iterable[str]) -> dict[str, bool]:
    """Evaluate every filter over the changed ``paths``."""
    paths = list(paths)
    if RUN_EVERYTHING.intersection(paths):
        return {
            **everything(),
            "lock": any(FILTERS["lock"].search(path) for path in paths),
        }
    return {
        name: any(pattern.search(path) for path in paths)
        for name, pattern in FILTERS.items()
    }


def docs_only(paths: Iterable[str]) -> bool:
    """True when ``paths`` is not empty and the docs filter matches every path.

    A path that this filter does not match (LICENSE, say) is not docs, so a
    change to it is no docs-only change.
    """
    paths = list(paths)
    return bool(paths) and all(FILTERS["docs"].search(path) for path in paths)


def changed_paths(base: str, repo: Path | None = None) -> list[str] | None:
    """Paths that differ between ``base`` and HEAD; None when ``base`` is unknown."""
    known = subprocess.run(
        ["git", "rev-parse", "--quiet", "--verify", f"{base}^{{commit}}"],
        cwd=repo,
        capture_output=True,
        text=True,
    )
    if known.returncode != 0:
        return None
    # --no-renames lists a moved file under its old and its new path, so moving
    # a file out of a filtered directory still counts as a change there.
    diff = subprocess.run(
        ["git", "diff", "--name-only", "--no-renames", "-z", base, "HEAD"],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )
    return [path for path in diff.stdout.split("\0") if path]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m ci.changes",
        description="Print which ci.yml path filters a change matches.",
    )
    parser.add_argument(
        "--base",
        help="revision to compare HEAD with; without it every filter is true",
    )
    parser.add_argument(
        "--docs-only",
        action="store_true",
        help="print only docs-only=true|false; false without a known base",
    )
    args = parser.parse_args(argv)

    if args.docs_only:
        paths = None if args.base is None else changed_paths(args.base)
        if paths is None:
            print("No known base revision: not a docs-only change.", file=sys.stderr)
            value = False
        else:
            value = docs_only(paths)
            kind = "docs only" if value else "not docs only"
            print(
                f"{len(paths)} path(s) changed since {args.base}: {kind}.",
                file=sys.stderr,
            )
        print(f"docs-only={str(value).lower()}")
        return 0

    if args.base is None:
        print("No base revision: every job runs.", file=sys.stderr)
        outputs = everything()
    else:
        paths = changed_paths(args.base)
        if paths is None:
            print(f"Unknown base {args.base}: every job runs.", file=sys.stderr)
            outputs = everything()
        else:
            print(f"{len(paths)} path(s) changed since {args.base}.", file=sys.stderr)
            outputs = select(paths)

    for name, value in outputs.items():
        print(f"{name}={str(value).lower()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
