"""The lists of known, unfixed access times."""

from __future__ import annotations

import unittest

from nails_kexec import known_open


class KnownOpenTest(unittest.TestCase):
    def test_every_entry_is_one_exact_path(self) -> None:
        for cell, paths in known_open.KNOWN_OPEN.items():
            self.assertTrue(cell.startswith("kexec-"), cell)
            self.assertEqual(list(paths), sorted(set(paths)), cell)
            for path in paths:
                self.assertRegex(path, r"^/[^*?\[\]]+[^/*?\[\]]$")

    def test_a_cell_without_a_list_knows_nothing(self) -> None:
        paths = {path for own in known_open.KNOWN_OPEN.values() for path in own}
        self.assertEqual(known_open.split("kexec-clone-d13", paths), ([], paths))

    def test_nixos_knows_the_login_prompts_read_alone(self) -> None:
        seen = {"/etc/issue", "/etc/issue.d", "/usr/lib/systemd/system/kexec.target"}
        known, rest = known_open.split("kexec-flow-p1", seen)
        self.assertEqual(known, ["/etc/issue"])
        self.assertEqual(rest, seen - {"/etc/issue"})
