"""The lists of known, unfixed access times."""

from __future__ import annotations

import unittest
from unittest import mock

from nails_kexec import known_open


class KnownOpenTest(unittest.TestCase):
    def test_every_entry_is_one_exact_path(self) -> None:
        for cell, paths in known_open.KNOWN_OPEN.items():
            self.assertTrue(cell.startswith("kexec-"), cell)
            self.assertEqual(list(paths), sorted(set(paths)), cell)
            for path in paths:
                self.assertRegex(path, r"^/[^*?\[\]]+[^/*?\[\]]$")

    def test_only_a_cells_own_paths_are_known(self) -> None:
        lists = {"kexec-a": ("/etc/issue",), "kexec-b": ()}
        seen = {"/etc/issue", "/etc/issue.d"}
        with mock.patch.object(known_open, "KNOWN_OPEN", lists):
            self.assertEqual(
                known_open.split("kexec-a", seen), (["/etc/issue"], {"/etc/issue.d"})
            )
            for other in ("kexec-b", "kexec-c"):
                self.assertEqual(known_open.split(other, seen), ([], seen))
        self.assertEqual(
            known_open.told("kexec-a", ["/etc/issue"]),
            [f"{known_open.LABEL}: kexec-a /etc/issue"],
        )
