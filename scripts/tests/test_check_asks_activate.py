# SPDX-FileCopyrightText: 2025-2026 WitteShadovv
# SPDX-License-Identifier: GPL-3.0-or-later
"""`check` asks what `activate` asks before its question.

A check that `activate` makes and `check` leaves out lets `check` say
"Ready" where `activate` then refuses. So every function that `activate`
calls before its question and that names itself a check must be called by
`readiness.rs` too.
"""

import re
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "nails-kexec" / "src"
# Called, or handed on as a function.
CALL = re.compile(r"\b((?:\w+::)*(?:check\w*|\w+_lockdown|lockdown_on))[()]")


def body(text: str, name: str) -> str:
    """The body of the one top-level function `name` in `text`."""
    found = re.findall(rf"^(?:pub )?fn {name}\(.*?^}}$", text, re.S | re.M)
    if len(found) != 1:
        raise AssertionError(f"{len(found)} functions {name}")
    return str(found[0]).split("{\n", 1)[1]


def short(call: str) -> str:
    """The call without the paths that differ between the two files."""
    return call.removeprefix("crate::").removeprefix("activate::")


def asked() -> set[str]:
    """The checks `activate` makes before its question."""
    text = (SRC / "activate.rs").read_text()
    before, question, _ = body(text, "enter").partition("\n    confirm(")
    if not question:
        raise AssertionError("the question is not where it was")
    # Its own `check` is a group of others.
    calls = CALL.findall(before) + CALL.findall(body(text, "check"))
    return {short(call) for call in calls} - {"check"}


class CheckAsksActivate(unittest.TestCase):
    def test_every_check_before_the_question_is_in_the_report(self) -> None:
        report = CALL.findall((SRC / "readiness.rs").read_text())
        missing = sorted(asked() - {short(call) for call in report})
        self.assertEqual(missing, [], "`check` does not ask these")

    def test_the_reader_finds_the_checks(self) -> None:
        self.assertGreater(len(asked()), 12)
        self.assertIn("network::check", asked())


if __name__ == "__main__":
    unittest.main()
