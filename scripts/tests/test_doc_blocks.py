"""Keep comments out of the commands that a user pastes from the docs.

An interactive zsh does not know comments by default. It passes one after a
command on as arguments, so ``apt purge plocate   # where installed`` fails and
plocate stays. It runs one on a line of its own as a command, with the
backticks in it, and an apostrophe there swallows the lines that follow. This
scan fails on a comment in a block of shell commands in the documents for
users. What it would say goes into a sentence before or after the block.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
#: For developers, who read a block before they run a line of it.
DEVELOPERS = {
    "ci.md",
    "development-guide.md",
    "security-validation.md",
    "testing-strategy.md",
}
#: The languages of a block of commands. A block without one counts as such.
SHELL = {"", "bash", "console", "fish", "sh", "shell", "zsh"}
FENCE = re.compile(r"[\s>]*(?P<fence>`{3,}|~{3,})\s*(?P<language>[^\s`]*)[^`]*$")
#: A shell starts a comment at a ``#`` that begins a word.
COMMENT = re.compile(r"(?:^|\s)#")


def comments(page: str) -> list[int]:
    """The lines of ``page`` that hold a comment in a block of commands."""
    found = []
    fence, language = "", ""
    for number, line in enumerate(page.splitlines(), 1):
        mark = FENCE.match(line)
        if not fence:
            if mark:
                fence, language = mark["fence"], mark["language"].lower()
        elif mark and mark["fence"].startswith(fence) and not mark["language"]:
            fence = ""
        elif language in SHELL and COMMENT.search(line):
            found.append(number)
    return found


def pages() -> list[Path]:
    """The documents for users: the root's README and all of ``docs/``'s pages."""
    docs = (REPO_ROOT / "docs").glob("*.md")
    return [REPO_ROOT / "README.md", *(p for p in docs if p.name not in DEVELOPERS)]


class DocBlocksTest(unittest.TestCase):
    maxDiff = None

    def test_no_block_for_users_holds_a_comment(self) -> None:
        found = [
            f"{page.relative_to(REPO_ROOT)}:{line}"
            for page in sorted(pages())
            for line in comments(page.read_text("utf-8"))
        ]
        self.assertEqual(found, [], "zsh runs a comment as a command: see this file")

    def test_the_pages_a_user_follows_are_read(self) -> None:
        names = {page.name for page in pages()}
        self.assertLessEqual(
            {
                "README.md",
                "kexec-install.md",
                "kexec-refusals.md",
                "migration.md",
                "operator-guide.md",
                "using-nails.md",
            },
            names,
        )
        for name in DEVELOPERS:
            self.assertTrue((REPO_ROOT / "docs" / name).is_file(), name)

    def test_a_comment_is_found_where_a_shell_starts_one(self) -> None:
        for line in ("# journal in RAM", "  # fstab", "apt purge plocate   # if there"):
            for language in SHELL:
                with self.subTest(line=line, language=language):
                    self.assertEqual(comments(f"```{language}\n{line}\n```\n"), [2])

    def test_a_hash_within_a_word_is_no_comment(self) -> None:
        for line in ("nails init /mnt/data/nixos#laptop", "echo $#", "sed 's/a#b//'"):
            with self.subTest(line=line):
                self.assertEqual(comments(f"```bash\n{line}\n```\n"), [])

    def test_only_blocks_of_commands_count(self) -> None:
        page = "# Title\n\n```ini\n# a file\n```\n\n```nix\nx = 1; # one\n```\n\n# End\n"
        self.assertEqual(comments(page), [])

    def test_a_block_in_a_list_or_a_quote_counts(self) -> None:
        self.assertEqual(comments("1. Run\n\n   ```bash\n   cd / # out\n   ```\n"), [4])
        self.assertEqual(comments("> ```sh\n> cd / # out\n> ```\n"), [2])

    def test_a_block_ends_at_its_own_fence(self) -> None:
        self.assertEqual(comments("````sh\n```\n# a\n````\n# Title\n"), [3])
        self.assertEqual(comments("~~~\nls\n~~~\n# Title\n"), [])


if __name__ == "__main__":
    unittest.main()
