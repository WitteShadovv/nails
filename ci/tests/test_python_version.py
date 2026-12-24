"""Every Python file parses as Python 3.12, the oldest one that runs them.

The Ubuntu 24.04 runners run some of these files with their own Python, 3.12,
while the dev shell has a newer one, so syntax 3.12 rejects passes every check
made there.
"""

from __future__ import annotations

import ast
import tomllib
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
OLDEST = (3, 12)


def parse(text: str, name: str = "<text>") -> None:
    ast.parse(text, name, feature_version=OLDEST)


class PythonVersionTest(unittest.TestCase):
    def test_every_file_parses(self) -> None:
        names = [
            str(path.relative_to(REPO))
            for tree in (".github", "ci", "nix", "scripts")
            for path in (REPO / tree).rglob("*.py")
        ]
        self.assertIn("ci/tests/test_python_version.py", names)
        for name in names:
            with self.subTest(file=name):
                parse((REPO / name).read_text(encoding="utf-8"), name)

    def test_the_syntax_a_formatter_wrote_for_a_newer_python_is_refused(self) -> None:
        body = "try:\n    pass\nexcept {}:\n    pass\n"
        parse(body.format("(ValueError, OSError)"))
        with self.assertRaises(SyntaxError):
            parse(body.format("ValueError, OSError"))

    def test_ruff_writes_for_the_same_version(self) -> None:
        with (REPO / "pyproject.toml").open("rb") as handle:
            target = tomllib.load(handle)["tool"]["ruff"]["target-version"]
        self.assertEqual(target, "py{}{}".format(*OLDEST))


if __name__ == "__main__":
    unittest.main()
