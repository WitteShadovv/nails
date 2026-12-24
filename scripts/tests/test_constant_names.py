"""Keep every module-level constant's name its own.

A second assignment of one name in a module wins everywhere, also in code
above it that meant the first: ruff and mypy both let it pass when the types
agree. This scan fails on an ``UPPER_CASE`` name a module assigns twice in one
block. The branches of one ``if`` or ``try`` may each assign it.
"""

from __future__ import annotations

import ast
import re
import unittest
from collections.abc import Iterator
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
TREES = ("ci", "nix/kexec-tests/py", "scripts")
CONSTANT = re.compile(r"_?[A-Z][A-Z0-9_]*")


def assigned(statement: ast.stmt) -> Iterator[str]:
    """The constants ``statement`` gives a value."""
    if isinstance(statement, ast.Assign):
        targets = statement.targets
    elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
        targets = [statement.target]
    else:
        return
    for target in targets:
        for node in ast.walk(target):
            if (
                isinstance(node, ast.Name)
                and isinstance(node.ctx, ast.Store)
                and CONSTANT.fullmatch(node.id)
            ):
                yield node.id


def twice(source: str) -> list[str]:
    """``<line>: <name>`` for each constant assigned again in its block."""
    found = []

    def block(body: list[ast.stmt], known: frozenset[str]) -> None:
        seen = set(known)
        for statement in body:
            for name in assigned(statement):
                if name in seen:
                    found.append(f"{statement.lineno}: {name}")
                seen.add(name)
            if isinstance(statement, ast.If | ast.Try | ast.With):
                for field in ("body", "orelse", "finalbody"):
                    block(getattr(statement, field, []), frozenset(seen))
                for handler in getattr(statement, "handlers", []):
                    block(handler.body, frozenset(seen))

    block(ast.parse(source).body, frozenset())
    return found


class ConstantNamesTest(unittest.TestCase):
    def test_no_module_assigns_a_constant_twice(self) -> None:
        paths = [path for tree in TREES for path in (REPO_ROOT / tree).rglob("*.py")]
        self.assertGreater(len(paths), 50)
        wrong = [
            f"{path.relative_to(REPO_ROOT)}:{line}"
            for path in sorted(paths)
            for line in twice(path.read_text("utf-8"))
        ]
        self.assertEqual(wrong, [])

    def test_the_scan_sees_a_second_assignment(self) -> None:
        for source, found in (
            ("A = 1\nB = 2\nA = 3\n", ["3: A"]),
            ("A = 1\nA: int = 2\n", ["2: A"]),
            ("A, B = 1, 2\nB = 3\n", ["2: B"]),
            ("A = 1\nif x:\n    A = 2\n", ["3: A"]),
            ("if x:\n    A = 1\nelse:\n    A = 2\n", []),
            ("A: int\nA = 1\nA += 1\n", []),
            ("A = 1\ndef f():\n    A = 2\n", []),
            ("a = 1\na = 2\nA = {}\nA['x'] = 1\n", []),
        ):
            self.assertEqual(twice(source), found, source)


if __name__ == "__main__":
    unittest.main()
