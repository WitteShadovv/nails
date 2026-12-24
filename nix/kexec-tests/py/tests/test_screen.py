"""The words a guest's screens show, found in its memory."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from nails_kexec import screen


def cells(text: str, colours: int = 7) -> bytes:
    return b"".join(bytes((ord(c), colours)) for c in text)


class ScreenTest(unittest.TestCase):
    def test_only_a_screens_cells_count(self) -> None:
        memory = b"\0" * 5001 + b"nails-init: stop 9 "
        memory += cells("[ 1.0] nails-init: stop 23  ")
        memory += cells("nails-init: stop 4\n", 10)

        class Qmp:
            def send(self, command: str, args: dict[str, Any]) -> None:
                assert command == "dump-guest-memory" and args["paging"] is False
                Path(args["protocol"].removeprefix("file:")).write_bytes(memory)

        with tempfile.TemporaryDirectory() as tmp:
            found = screen.read(Qmp(), Path(tmp), "nails-init: stop ")
            self.assertEqual(found, ["23", "4"])
            self.assertEqual(screen.read(Qmp(), Path(tmp), "no such words"), [])
            self.assertEqual(list(Path(tmp).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
