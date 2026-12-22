"""Tests for ci.claims, the register of the docs' security claims."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from ci import claims


class CheckRealRepo(unittest.TestCase):
    def test_every_claim_names_a_proof_that_exists(self) -> None:
        problems = claims.check()
        self.assertEqual(problems, [], "\n" + "\n".join(problems))

    def test_unproven_pin_matches_the_register(self) -> None:
        rows = claims.load_register()
        unproven = [row.id for row in rows if row.kind == "unproven"]
        self.assertEqual(len(unproven), claims.UNPROVEN_PIN, unproven)


class ClaimRule(unittest.TestCase):
    def test_picks_claim_words(self) -> None:
        text = (
            "Activation refuses a folder. The window opens.\n\n"
            "- CI enforces a floor\n"
            "- the check detects it\n\n"
            "It never writes the disk. NAILS prevents nothing here.\n"
        )
        self.assertEqual(
            claims.claim_sentences(text),
            [
                "Activation refuses a folder.",
                "CI enforces a floor",
                "the check detects it",
                "It never writes the disk.",
                "NAILS prevents nothing here.",
            ],
        )

    def test_skips_code_tables_headings_html_and_list_intros(self) -> None:
        text = (
            "# Refused setups\n\n"
            "```\nactivate refuses\n```\n\n"
            "| refuses | x |\n|---|---|\n\n"
            "<summary>refused setups</summary>\n\n"
            "<!-- it refuses\nstill a comment that refuses -->\n\n"
            "It refuses:\n\n"
            "- a folder\n"
        )
        self.assertEqual(claims.claim_sentences(text), [])

    def test_a_wrapped_line_that_starts_like_markup_continues(self) -> None:
        text = "It runs `tool -F\n<root>` and refuses\n#tags too.\n"
        self.assertEqual(
            claims.claim_sentences(text),
            ["It runs `tool -F <root>` and refuses #tags too."],
        )

    def test_folds_wrapped_lines_and_blockquotes(self) -> None:
        text = "> It is not a\n> guarantee of anything.\n"
        self.assertEqual(
            claims.claim_sentences(text), ["It is not a guarantee of anything."]
        )

    def test_word_forms(self) -> None:
        for word in ("enforced", "detected", "refusing", "guarantees"):
            self.assertTrue(claims.CLAIM_WORDS.search(f"It is {word}."), word)
        for phrase in ("it fails closed", "never reaches the disk"):
            self.assertTrue(claims.CLAIM_WORDS.search(phrase), phrase)
        for word in ("refusal", "detector", "never"):
            self.assertFalse(claims.CLAIM_WORDS.search(f"a {word} here"), word)


class Fixture(unittest.TestCase):
    """A small tree with a doc, proofs and a register."""

    def setUp(self) -> None:
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.write(
            "docs/model.md",
            "# Model\n\n## The gate\n\nThe gate refuses a folder.\n"
            "It never writes the decoy.\n",
        )
        self.write(
            "crate/src/lib.rs",
            "#[cfg(test)]\nmod tests {\n    #[test]\n"
            "    fn refuses_a_folder() {}\n\n    fn helper() {}\n}\n",
        )
        self.write(
            "ci/tests/test_x.py",
            "class Gate:\n    def test_refuses(self) -> None:\n        pass\n",
        )
        self.write(
            "nix/e2e-tests/tests/a/01-gate.nix", '{\n  name = "gate-refusal";\n}\n'
        )
        self.write(
            "nix/kexec-tests/cells.json",
            json.dumps({"cmdline": "x", "flows": {"kexec-flow-a": {}}}),
        )
        self.write(
            "ci/kexec_distro.py",
            'DISTROS = {\n    "kexec-clone-x": {"image": "u"},\n}\n'
            'X = {"kexec-no": 1}\n',
        )
        self.write(".github/workflows/ci.yml", "jobs:\n  rust:\n    x: 1\n")

    def write(self, path: str, text: str) -> None:
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")

    def check(self, register: str, pin: int = 0) -> list[str]:
        self.write("claims.toml", register)
        return claims.check(
            self.root, self.root / "claims.toml", ["docs/model.md"], pin
        )

    GOOD = (
        "[[claim]]\nid = 'gate'\ndoc = 'docs/model.md'\n"
        "anchor = 'The gate refuses a folder'\nkind = 'rust-test'\n"
        "proof = ['crate/src/lib.rs::refuses_a_folder']\n\n"
        "[[claim]]\nid = 'writes'\ndoc = 'docs/model.md'\n"
        "anchor = 'never writes the decoy'\nkind = 'e2e-test'\n"
        "proof = ['gate-refusal']\n"
    )

    def test_clean_register(self) -> None:
        self.assertEqual(self.check(self.GOOD), [])

    def test_claim_without_row(self) -> None:
        register = self.GOOD.split("\n\n")[0] + "\n"
        problems = self.check(register)
        self.assertEqual(len(problems), 1)
        self.assertIn("claim with no register row", problems[0])
        self.assertIn("never writes the decoy", problems[0])

    def test_stale_anchor(self) -> None:
        register = self.GOOD.replace("refuses a folder'", "refuses a file'")
        problems = self.check(register)
        self.assertTrue(any("stale row" in p for p in problems), problems)
        self.assertTrue(any("no register row" in p for p in problems), problems)

    def test_missing_proofs(self) -> None:
        cases = {
            "rust-test": "crate/src/lib.rs::helper",
            "python-test": "ci/tests/test_x.py::Gate::test_gone",
            "e2e-test": "01-gate",
            "kexec-cell": "cmdline",
            "distro-cell": "nix/distro-tests/none.nix",
            "oracle": "docs/model.md",
            "ci-job": "ci.yml#lint",
            "manual-hardware": "docs/model.md#no-such-step",
        }
        for kind, name in cases.items():
            register = self.GOOD.replace("'rust-test'", f"'{kind}'").replace(
                "crate/src/lib.rs::refuses_a_folder", name
            )
            problems = self.check(register)
            self.assertEqual(len(problems), 1, (kind, problems))
            self.assertIn("does not exist", problems[0])

    def test_proofs_that_resolve(self) -> None:
        cases = {
            "python-test": "ci/tests/test_x.py::Gate::test_refuses",
            "kexec-cell": "kexec-flow-a",
            "ci-job": "ci.yml#rust",
            "manual-hardware": "docs/model.md#the-gate",
        }
        for kind, name in cases.items():
            register = self.GOOD.replace("'rust-test'", f"'{kind}'").replace(
                "crate/src/lib.rs::refuses_a_folder", name
            )
            self.assertEqual(self.check(register), [], kind)

    def test_clone_cells_of_kexec_distro_resolve(self) -> None:
        names = claims.kexec_cell_names(self.root)
        self.assertIn("kexec-clone-x", names)
        self.assertIn("kexec-flow-a", names)
        self.assertNotIn("kexec-no", names)

    def test_unproven_needs_a_note_and_the_pin(self) -> None:
        register = self.GOOD.replace("'rust-test'", "'unproven'")
        problems = self.check(register, pin=1)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("needs a note", problems[0])
        register = register.replace("proof = ['crate", "note = 'n'\nproof = ['crate")
        self.assertEqual(self.check(register, pin=1), [])
        problems = self.check(register, pin=0)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("pin is 0", problems[0])

    def test_unknown_kind_and_duplicate_id(self) -> None:
        register = self.GOOD.replace("'e2e-test'", "'vibes'").replace(
            "id = 'writes'", "id = 'gate'"
        )
        problems = self.check(register)
        self.assertTrue(any("duplicate id" in p for p in problems), problems)
        self.assertTrue(any("unknown kind" in p for p in problems), problems)


if __name__ == "__main__":
    unittest.main()
