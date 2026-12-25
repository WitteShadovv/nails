"""docs/kexec-refusals.md lists every identifier nails-kexec can print.

The identifiers come from the program's source: each ``Refusal::new("<id>"``
and each ``refused("<id>")`` of the decoy side (nails-kexec, nails-enter),
with the pinned list of nails-core/tests/core_crate_rules.rs, and the names
of the kept checks (nails-kexec/src/checks.rs). The document's reference
tables are the rows that start with an identifier in backticks below the
heading "Every identifier". Each identifier must have a row, and each row
must name an identifier the program has.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DOC = REPO / "docs" / "kexec-refusals.md"
RULES = REPO / "nails-core" / "tests" / "core_crate_rules.rs"
CHECKS = REPO / "nails-kexec" / "src" / "checks.rs"
SOURCES = ("nails-kexec/src", "nails-enter/src")

ID = r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*"
NEW = re.compile(r'Refusal::new\(\s*"(' + ID + r')"')
HELPER = re.compile(r'\brefused\("(' + ID + r')"\)')
ROW = re.compile(r"^\| `(" + ID + r")` \|", re.MULTILINE)


def pinned() -> set[str]:
    text = RULES.read_text()
    block = text.split("const REFUSAL_IDS: &[&str] = &[", 1)[1].split("];", 1)[0]
    return set(re.findall(r'"(' + ID + r')"', block))


def kept() -> set[str]:
    text = CHECKS.read_text()
    block = text.split("pub const KEPT:", 1)[1].split("];", 1)[0]
    names = set(re.findall(r'"(' + ID + r')"', block))
    before = re.search(r'pub const BEFORE_COPY: &str = "(' + ID + r')";', text)
    assert before, "BEFORE_COPY"
    return names | {before.group(1)}


def in_source() -> set[str]:
    found: set[str] = set()
    for root in SOURCES:
        for path in (REPO / root).rglob("*.rs"):
            if path.name.endswith("_tests.rs") or path.name == "tests_child.rs":
                continue
            text = path.read_text()
            found |= set(NEW.findall(text)) | set(HELPER.findall(text))
    return found


def documented() -> set[str]:
    text = DOC.read_text()
    reference = text.split("\n## Every identifier\n", 1)[1]
    return set(ROW.findall(reference))


class KexecRefusalsDoc(unittest.TestCase):
    def test_every_identifier_has_a_row(self) -> None:
        program = pinned() | in_source() | kept()
        missing = sorted(program - documented())
        self.assertEqual(missing, [], "identifiers with no row in the document")

    def test_every_row_names_an_identifier_of_the_program(self) -> None:
        program = pinned() | in_source() | kept()
        stale = sorted(documented() - program)
        self.assertEqual(stale, [], "rows the program has no identifier for")

    def test_a_logger_that_is_turned_off_leaves_no_records(self) -> None:
        # What it wrote before stays on the disk until somebody deletes it.
        rows = re.findall(r"^\|.*`log-[a-z]+`.*\|$", DOC.read_text(), re.MULTILINE)
        self.assertGreater(len(rows), 10)
        for row in rows:
            with self.subTest(row=row):
                self.assertRegex(row, r"\b[Dd]elete\b")

    def test_the_readers_find_the_lists(self) -> None:
        self.assertGreater(len(pinned()), 90)
        self.assertIn("swap", kept())
        self.assertIn("binary-location", kept())
        self.assertIn("clone-copy", in_source())


if __name__ == "__main__":
    unittest.main()
