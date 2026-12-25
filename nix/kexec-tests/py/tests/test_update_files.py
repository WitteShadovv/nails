"""The two versions the update cells work with, made for a throwaway key."""

from __future__ import annotations

import io
import tarfile
import tempfile
import unittest
from pathlib import Path

from nails_kexec import update_files

KEYS = Path(__file__).parents[4] / "nails-kexec/src/release-keys.txt"
#: A stand-in for minisign that writes files of its form.
MINISIGN = """#!/bin/sh
case $1 in
  -G) printf 'comment\\nRWpublic\\n' > "$4"; echo secret > "$6" ;;
  -S) printf '%s\\n' "$5" > "$7" ;;
esac
"""


def archive(path: Path, files: dict[str, bytes]) -> Path:
    folder = path.name.removesuffix(".tar.gz")
    with tarfile.open(path, "w:gz") as tar:
        top = tarfile.TarInfo(folder)
        top.type, top.mode = tarfile.DIRTYPE, 0o755
        tar.addfile(top)
        for name, data in files.items():
            member = tarfile.TarInfo(f"{folder}/{name}")
            member.size, member.mode = len(data), 0o755
            tar.addfile(member, io.BytesIO(data))
    return path


def contents(path: Path) -> dict[str, bytes]:
    out = {}
    with tarfile.open(path, "r:gz") as tar:
        for member in tar:
            if held := tar.extractfile(member):
                out[member.name] = held.read()
    return out


class UpdateFilesTest(unittest.TestCase):
    def test_the_key_becomes_a_line_of_the_programs_own_keys_file(self) -> None:
        keys, key = KEYS.read_bytes(), "RW" + "k" * 54
        made = update_files.trusting(b"\0before" + keys + b"after\0", key)
        self.assertEqual(len(made), len(keys) + 13)
        lines = made.decode().split("before")[1].splitlines()
        self.assertEqual(lines[0], key)
        self.assertTrue(lines[1].startswith("#"))
        for bad in (b"no keys", keys + keys):
            with self.assertRaises(ValueError):
                update_files.trusting(bad, key)

    def test_both_archives_hold_what_they_say(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            later = root / "later"
            later.mkdir()
            keys = KEYS.read_bytes()
            (later / "nails").write_bytes(b"new" + keys)
            (later / "nails-init").write_bytes(b"new init")
            (later / "version").write_text("99.0.0\n")
            (later / "minisign").write_text(MINISIGN)
            (later / "minisign").chmod(0o755)
            name = "nails-0.4.0-rc.1-x86_64-unknown-linux-musl"
            held = {
                "nails": b"old" + keys,
                "nails-init": b"old init",
                "gui/bin/session": b"window",
            }
            made = update_files.make(
                archive(root / f"{name}.tar.gz", held), later, root / "out"
            )
            self.assertEqual((made.own, made.later), ("0.4.0-rc.1", "99.0.0"))
            release = contents(made.release)
            self.assertEqual(release.keys(), {f"{name}/{file}" for file in held})
            self.assertTrue(update_files.program(made.release).startswith(b"oldRWp"))
            update = contents(made.update)
            top = "nails-99.0.0-x86_64-unknown-linux-musl"
            self.assertTrue(update[f"{top}/nails"].startswith(b"newRWpublic\n#"))
            self.assertEqual(update[f"{top}/nails-init"], b"new init")
            self.assertEqual(update[f"{top}/gui/bin/session"], b"window")
            self.assertIn(f"{top}/{update_files.WINDOW_MARK}", update)
            signed = Path(f"{made.update}.minisig").read_text()
            self.assertEqual(signed, "nails 99.0.0\n")


if __name__ == "__main__":
    unittest.main()
