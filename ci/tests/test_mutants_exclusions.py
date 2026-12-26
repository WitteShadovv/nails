"""Every exclusion of .cargo/mutants.toml names code that exists.

One left behind when its function goes hides nothing, but the reason above it
misleads the next reader."""

from __future__ import annotations

import re
import tomllib
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CONFIG = REPO / ".cargo" / "mutants.toml"
#: A pattern's file, up to the line number it leaves open or names.
FILE = re.compile(r"^(?P<file>.+?\.rs):")
#: The functions a pattern ends with: `in name$`, `in Type::name$` or a group.
FUNCTIONS = re.compile(r" in (?:\w+::)?\(?(?P<names>\w+(?:\|\w+)*)\)?\$$")
GROUP = re.compile(r"\((\w+(?:\|\w+)*)\)")


def files(pattern: str) -> list[Path]:
    """The files `pattern` names, a group in the name taken apart."""
    match = FILE.match(pattern.replace("\\.", "."))
    assert match, pattern
    name = match["file"]
    group = GROUP.search(name)
    names = [name]
    if group:
        names = [name.replace(group[0], one) for one in group[1].split("|")]
    return [REPO / name for name in names]


class MutantsExclusionsTest(unittest.TestCase):
    def test_every_exclusion_names_a_file_and_functions_that_exist(self) -> None:
        patterns = tomllib.loads(CONFIG.read_text(encoding="utf-8"))["exclude_re"]
        found = 0
        for pattern in patterns:
            with self.subTest(pattern=pattern):
                paths = files(pattern)
                self.assertEqual([path for path in paths if not path.is_file()], [])
                text = "".join(path.read_text(encoding="utf-8") for path in paths)
                functions = FUNCTIONS.search(pattern)
                if functions is None:
                    # Only the file is checked here: the pattern ends in no
                    # function, or in a name FUNCTIONS does not read, such as
                    # `<impl Kernel for Real>::rtc` or `(Top::open|Top::dir)`.
                    continue
                for name in functions["names"].split("|"):
                    found += 1
                    self.assertRegex(text, rf"\bfn {name}\b")
        self.assertGreater(found, 40, "the patterns were not read")


if __name__ == "__main__":
    unittest.main()
