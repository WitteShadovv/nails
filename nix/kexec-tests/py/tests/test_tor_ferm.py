"""The tor mode's packet filter: Tails' file, pinned, and our deletions.

``nails-kexec/src/tails-ferm.conf`` is Tails' ``ferm.conf`` as tag 7.19.1
has it, pinned by its hash. ``tor-ferm.conf``, the file the tor module
installs, may differ from it only by the deletions and the one renamed user
pinned here: any added, changed or moved line, or another deletion, fails.
A new Tails file is a new hash and a reviewed new pin.
"""

from __future__ import annotations

import difflib
import hashlib
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[4] / "nails-kexec/src"
TAILS = SRC / "tails-ferm.conf"
INSTALLED = SRC / "tor-ferm.conf"
NOTICE = SRC / "tails-ferm.NOTICE"
TAILS_SHA256 = "20c0415f60532fcb4ee646e61a8df939e3bc40d16a9943a541135035fc90ea95"  # pragma: allowlist secret  # noqa: E501

#: The lines of tails-ferm.conf (from 1) the installed file leaves out: the
#: netns veth rows, the SOCKSPort blocks of _apt, proxy, nobody,
#: tails-upgrade-frontend and htp, tails-iuk-get-target-file's row, htp's
#: and _apt's DNS rows, Debian-gdm's blocks, clearnet's block and the
#: veth-clearnet TTL block, each with its comment and blank line.
DELETED = frozenset(
    [*range(27, 36), *range(49, 60), 61, 80, 81, *range(85, 90)]
    + [*range(100, 109), *range(164, 171), 199]
)
#: The one changed line: NixOS names tor's user tor, Debian debian-tor.
RENAMED = {
    110: (
        "            mod owner uid-owner debian-tor {",
        "            mod owner uid-owner tor {",
    )
}
#: Names no installed line may hold: users and interfaces a hidden system
#: does not have.
GONE = ("_apt", "proxy", "nobody", "htp", "tails-", "Debian-gdm", "clearnet", "veth")


class TorFermTest(unittest.TestCase):
    def test_tails_file_is_the_pinned_one(self) -> None:
        digest = hashlib.sha256(TAILS.read_bytes()).hexdigest()
        self.assertEqual(digest, TAILS_SHA256)
        self.assertIn(TAILS_SHA256, NOTICE.read_text(encoding="utf-8"))

    def test_installed_is_the_pinned_deletion(self) -> None:
        tails = TAILS.read_text(encoding="utf-8").split("\n")
        expected = []
        for number, line in enumerate(tails, 1):
            if number in DELETED:
                continue
            if number in RENAMED:
                old, new = RENAMED[number]
                self.assertEqual(line, old)
                line = new
            expected.append(line)
        installed = INSTALLED.read_text(encoding="utf-8").split("\n")
        diff = "\n".join(difflib.unified_diff(expected, installed, lineterm=""))
        self.assertEqual(installed, expected, diff)

    def test_diff_is_deletions_and_the_rename_only(self) -> None:
        tails = TAILS.read_text(encoding="utf-8").split("\n")
        installed = INSTALLED.read_text(encoding="utf-8").split("\n")
        renamed = {new: old for old, new in RENAMED.values()}
        added = [
            line
            for line in difflib.ndiff(tails, installed)
            if line.startswith("+ ") and line[2:] not in renamed
        ]
        self.assertEqual(added, [])

    def test_no_line_names_a_missing_user(self) -> None:
        for line in INSTALLED.read_text(encoding="utf-8").splitlines():
            code = line.split("#", 1)[0]
            for name in GONE:
                self.assertNotIn(name, code, line)


if __name__ == "__main__":
    unittest.main()
