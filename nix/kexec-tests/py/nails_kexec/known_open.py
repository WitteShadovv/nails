"""The access times a whole session is known to leave on the decoy, unfixed.

A real trace of the entry, not a fault of the comparison: it blocks the
release. The cell prints each one it sees as :data:`LABEL` and still fails on
every path that is not listed, and ``ci/release.py known-open``, in
release.yml's first job, refuses a tag while a list holds a path. The fix that
stops a read takes its paths out of here. Only the comparison of a whole
session uses the lists: ``check``, ``init`` and ``init --clone`` may leave
nothing.
"""

from __future__ import annotations

LABEL = "KNOWN OPEN, blocks the release"

#: Exact paths by cell. None is known now: the entry ends the decoy with an
#: ordinary power-off, which stamps the same paths.
KNOWN_OPEN: dict[str, tuple[str, ...]] = {}


def split(cell: str, paths: set[str]) -> tuple[list[str], set[str]]:
    """The ``paths`` that are listed for ``cell``, sorted, and the others."""
    known = paths & set(KNOWN_OPEN.get(cell, ()))
    return sorted(known), paths - known


def told(cell: str, known: list[str]) -> list[str]:
    """A line for each of the ``known`` paths the ``cell`` saw."""
    return [f"{LABEL}: {cell} {path}" for path in known]
