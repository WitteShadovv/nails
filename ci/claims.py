"""Check that every security claim in the docs names the test that proves it.

The register is ``docs/claims.toml``: one ``[[claim]]`` table per claim, with

- ``id``: a short unique name;
- ``doc``: the document, relative to the repository root;
- ``anchor``: an exact piece of the claim's sentence, after its whitespace is
  folded to single spaces (Markdown kept as written);
- ``kind``: what proves it (see ``KINDS``);
- ``proof``: the names of the proofs, a list (empty only for ``residual`` and
  ``unproven``);
- ``note``: optional for most kinds, required for ``residual`` and
  ``unproven``: why the sentence is not or not yet proven.

The check fails when

1. a claim sentence in a scanned document has no row whose anchor lies in it;
2. a row's anchor no longer occurs in its document (a stale row);
3. a proof does not resolve: the test function, Python test, VM test, kexec
   cell, file, workflow job or document heading it names does not exist;
4. the number of ``unproven`` rows differs from ``UNPROVEN_PIN``.

**The claim rule.** A claim sentence is a sentence of prose in one of
``SCANNED_DOCS`` that uses one of the words of ``CLAIM_WORDS``: a form of
*enforce*, *detect*, *refuse*, *prevent* or *guarantee*, "fails closed", or
"never" followed by *write*, *read*, *mount*, *open*, *leave* or *reach*. These
are the words the docs use when they say the code stops or notices something,
so a sentence with one makes a promise a test should keep. Left out of the
scan: fenced code, tables (the residue catalog's tables are generated from
rows that name their VM test, and a unit test keeps that link), headings, HTML
lines and comments, and a sentence that ends with a colon: it introduces a
list whose items carry the claims. A list item is a sentence of its own.

**Proof kinds.** ``rust-test`` names ``<file.rs>::<fn>``, a function with a
test or Kani attribute; ``python-test`` names ``<file.py>::[Class::]<test>``;
``e2e-test`` the ``name`` of a NixOS VM test under nix/e2e-tests/tests;
``kexec-cell`` a cell, stop, end or flow of nix/kexec-tests/cells.json or a
clone cell of ci/kexec_distro.py;
``distro-cell`` a file under nix/distro-tests; ``oracle`` a file of the
forensic oracle (ci/oracle, the nails-oracle crate or its workflow);
``ci-job`` ``<workflow.yml>#<job>``, a job of a workflow under
.github/workflows; ``manual-hardware`` ``<doc.md>#<heading-anchor>``, the
documented step on real hardware that proves it. ``residual`` is a sentence
that states a limit or a non-guarantee, and ``unproven`` one that nothing
proves yet: ``UNPROVEN_PIN`` pins how many there are, so a new one is a
visible edit here, and the pin is to be lowered as proofs arrive.

Usage: python3 -m ci.claims [--sentences]
"""

from __future__ import annotations

import json
import re
import sys
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
REGISTER = REPO / "docs" / "claims.toml"

# The documents whose claim sentences must each have a row.
SCANNED_DOCS = (
    "docs/threat-model.md",
    "docs/kexec-preview.md",
    "docs/switch/threat-model.md",
    "docs/switch/residue-catalog.md",
    "docs/switch/decoy-requirements.md",
    "docs/switch/migration.md",
    "docs/switch/operator-guide.md",
    "docs/security-validation.md",
    "SECURITY.md",
    "README.md",
    "docs/using-nails.md",
)

CLAIM_WORDS = re.compile(
    r"\b(?:enforc(?:e|es|ed|ing)|detect(?:s|ed|ing)?|refus(?:e|es|ed|ing)"
    r"|prevent(?:s|ed|ing)?|guarantee(?:s|d)?|fails? closed"
    r"|never (?:writes?|reads?|mounts?|opens?|leaves?|reach(?:es)?))\b",
    re.IGNORECASE,
)

KINDS = (
    "rust-test",
    "python-test",
    "e2e-test",
    "kexec-cell",
    "distro-cell",
    "oracle",
    "ci-job",
    "manual-hardware",
    "residual",
    "unproven",
)

# How many rows are `unproven`. Lower it when a proof lands; raising it is an
# edit a reviewer sees.
UNPROVEN_PIN = 2

FENCE = re.compile(r"^\s*(```|~~~)")
LIST_ITEM = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+")
SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z`\[(*_\"'])")
TEST_ATTRIBUTE = re.compile(r"#\[(?:[\w:]*test\w*|rstest|kani::proof|test_case)\b")


@dataclass
class Row:
    """One claim of the register."""

    id: str
    doc: str
    anchor: str
    kind: str
    proof: list[str] = field(default_factory=list)
    note: str = ""


def fold(text: str) -> str:
    """Fold every run of whitespace to one space."""
    return " ".join(text.split())


def _blocks(text: str) -> Iterable[str]:
    """The prose blocks of a Markdown text: paragraphs and list items."""
    block: list[str] = []
    in_fence = False
    in_comment = False
    for line in text.splitlines():
        if FENCE.match(line):
            in_fence = not in_fence
            if block:
                yield " ".join(block)
                block = []
            continue
        if in_fence:
            continue
        stripped = line.strip()
        if in_comment:
            if "-->" in stripped:
                in_comment = False
            continue
        if stripped.startswith("<!--"):
            in_comment = "-->" not in stripped
            continue
        # A heading, a table row or an HTML line starts a block of its own; a
        # wrapped line of prose that starts with `<` or `#` (`<root>`) does not.
        markup = not block and stripped.startswith(("#", "|", "<"))
        if (not stripped or LIST_ITEM.match(line)) and block:
            yield " ".join(block)
            block = []
        if not stripped or markup:
            continue
        block.append(stripped[1:].strip() if stripped[0] == ">" else line)
    if block:
        yield " ".join(block)


def sentences(text: str) -> list[str]:
    """The prose sentences of a Markdown text, whitespace folded."""
    out: list[str] = []
    for block in _blocks(text):
        body = LIST_ITEM.sub("", fold(block), count=1)
        out.extend(part for part in SENTENCE_END.split(body) if part)
    return out


def claim_sentences(text: str) -> list[str]:
    """The sentences of a Markdown text that the claim rule picks."""
    return [
        sentence
        for sentence in sentences(text)
        if CLAIM_WORDS.search(sentence) and not sentence.rstrip().endswith(":")
    ]


def load_register(path: Path = REGISTER) -> list[Row]:
    """The rows of a register file."""
    with path.open("rb") as handle:
        data = tomllib.load(handle)
    rows = []
    for raw in data.get("claim", []):
        rows.append(
            Row(
                id=str(raw.get("id", "")),
                doc=str(raw.get("doc", "")),
                anchor=str(raw.get("anchor", "")),
                kind=str(raw.get("kind", "")),
                proof=[str(item) for item in raw.get("proof", [])],
                note=str(raw.get("note", "")),
            )
        )
    return rows


def _rust_test_exists(repo: Path, name: str) -> bool:
    path, _, function = name.rpartition("::")
    file = repo / path
    if not path.endswith(".rs") or not function or not file.is_file():
        return False
    lines = file.read_text(encoding="utf-8").splitlines()
    pattern = re.compile(rf"\bfn\s+{re.escape(function)}\s*[<(]")
    for index, line in enumerate(lines):
        if not pattern.search(line):
            continue
        for above in reversed(lines[max(0, index - 8) : index]):
            if TEST_ATTRIBUTE.search(above):
                return True
            if re.search(r"\bfn\s|^\s*}", above):
                break
    return False


def _python_test_exists(repo: Path, name: str) -> bool:
    path, *parts = name.split("::")
    file = repo / path
    if not path.endswith(".py") or not parts or not file.is_file():
        return False
    text = file.read_text(encoding="utf-8")
    *classes, function = parts
    if any(not re.search(rf"^class {re.escape(c)}\b", text, re.M) for c in classes):
        return False
    return re.search(rf"^\s*def {re.escape(function)}\(", text, re.M) is not None


def e2e_test_names(repo: Path) -> set[str]:
    """Every NixOS VM test ``name`` under nix/e2e-tests/tests."""
    names = set()
    for path in (repo / "nix" / "e2e-tests" / "tests").rglob("*.nix"):
        for line in path.read_text(encoding="utf-8").splitlines():
            found = re.match(r'\s*name = "([^"]+)"', line)
            if found:
                names.add(found.group(1))
                break
    return names


def kexec_cell_names(repo: Path) -> set[str]:
    """Every kexec cell name.

    The cells, stops, ends and flows of nix/kexec-tests/cells.json, and the
    distribution clone cells of ci/kexec_distro.py (its ``DISTROS`` keys).
    """
    path = repo / "nix" / "kexec-tests" / "cells.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    names = {
        name
        for section in data.values()
        if isinstance(section, dict)
        for name in section
        if not name.startswith("_")
    }
    distro = repo / "ci" / "kexec_distro.py"
    if distro.is_file():
        text = distro.read_text(encoding="utf-8")
        names.update(re.findall(r'^    "(kexec-[\w-]+)": \{', text, re.M))
    return names


def heading_anchors(text: str) -> set[str]:
    """GitHub's anchors for the headings of a Markdown text."""
    anchors = set()
    in_fence = False
    for line in text.splitlines():
        if FENCE.match(line):
            in_fence = not in_fence
        if in_fence or not line.startswith("#"):
            continue
        heading = line.lstrip("#").strip().lower()
        slug = "".join(c for c in heading if c.isalnum() or c in " -_")
        anchors.add(slug.replace(" ", "-"))
    return anchors


def _workflow_job_exists(repo: Path, name: str) -> bool:
    workflow, _, job = name.partition("#")
    file = repo / ".github" / "workflows" / workflow
    if not job or not file.is_file():
        return False
    text = file.read_text(encoding="utf-8")
    return re.search(rf"^  {re.escape(job)}:\s*$", text, re.M) is not None


def _doc_heading_exists(repo: Path, name: str) -> bool:
    path, _, anchor = name.partition("#")
    file = repo / path
    if not anchor or not path.endswith(".md") or not file.is_file():
        return False
    return anchor in heading_anchors(file.read_text(encoding="utf-8"))


ORACLE_ROOTS = ("ci/oracle/", "nails-oracle/", ".github/workflows/oracle")


class Resolver:
    """Resolves proof names against a repository tree."""

    def __init__(self, repo: Path) -> None:
        self.repo = repo
        self._e2e: set[str] | None = None
        self._kexec: set[str] | None = None

    def resolves(self, kind: str, name: str) -> bool:
        """Whether a proof of a kind with that name exists."""
        repo = self.repo
        if kind == "rust-test":
            return _rust_test_exists(repo, name)
        if kind == "python-test":
            return _python_test_exists(repo, name)
        if kind == "e2e-test":
            if self._e2e is None:
                self._e2e = e2e_test_names(repo)
            return name in self._e2e
        if kind == "kexec-cell":
            if self._kexec is None:
                self._kexec = kexec_cell_names(repo)
            return name in self._kexec
        if kind == "distro-cell":
            return name.startswith("nix/distro-tests/") and (repo / name).exists()
        if kind == "oracle":
            return name.startswith(ORACLE_ROOTS) and (repo / name).exists()
        if kind == "ci-job":
            return _workflow_job_exists(repo, name)
        if kind == "manual-hardware":
            return _doc_heading_exists(repo, name)
        return False


def check(
    repo: Path = REPO,
    register: Path = REGISTER,
    docs: Iterable[str] = SCANNED_DOCS,
    unproven_pin: int = UNPROVEN_PIN,
) -> list[str]:
    """Every problem of the register against the tree, as messages."""
    rows = load_register(register)
    problems: list[str] = []
    texts: dict[str, str] = {}

    def text_of(doc: str) -> str | None:
        if doc not in texts:
            path = repo / doc
            if not path.is_file():
                return None
            texts[doc] = fold(path.read_text(encoding="utf-8"))
        return texts[doc]

    seen: set[str] = set()
    resolver = Resolver(repo)
    for row in rows:
        where = f"claim {row.id or '<no id>'} ({row.doc})"
        if not row.id or row.id in seen:
            problems.append(f"{where}: missing or duplicate id")
        seen.add(row.id)
        if row.kind not in KINDS:
            problems.append(f"{where}: unknown kind {row.kind!r}")
            continue
        text = text_of(row.doc)
        if text is None:
            problems.append(f"{where}: no such document")
        elif not row.anchor or fold(row.anchor) not in text:
            problems.append(
                f"{where}: stale row, its anchor is no longer in the document: "
                f"{row.anchor!r}"
            )
        if row.kind in ("residual", "unproven"):
            if not row.note:
                problems.append(f"{where}: a {row.kind} row needs a note")
            continue
        if not row.proof:
            problems.append(f"{where}: names no {row.kind} proof")
        for name in row.proof:
            if not resolver.resolves(row.kind, name):
                problems.append(f"{where}: {row.kind} proof {name!r} does not exist")

    unproven = [row.id for row in rows if row.kind == "unproven"]
    if len(unproven) != unproven_pin:
        problems.append(
            f"{len(unproven)} unproven claims, but the pin is {unproven_pin}: "
            "prove a claim rather than add one; lower the pin when one is proven"
        )

    for doc in docs:
        path = repo / doc
        if not path.is_file():
            problems.append(f"{doc}: scanned document is missing")
            continue
        anchors = [fold(row.anchor) for row in rows if row.doc == doc and row.anchor]
        for sentence in claim_sentences(path.read_text(encoding="utf-8")):
            if not any(anchor in sentence for anchor in anchors):
                problems.append(f"{doc}: claim with no register row: {sentence!r}")
    return problems


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args == ["--sentences"]:
        for doc in SCANNED_DOCS:
            for sentence in claim_sentences((REPO / doc).read_text(encoding="utf-8")):
                print(f"{doc}\t{sentence}")
        return 0
    if args:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    problems = check()
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        print(
            f"{len(problems)} problem(s) in docs/claims.toml; see ci/claims.py",
            file=sys.stderr,
        )
        return 1
    print("every claim names its proof")
    return 0


if __name__ == "__main__":
    sys.exit(main())
