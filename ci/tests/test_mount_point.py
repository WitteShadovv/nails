"""The tests mount the volume where docs/kexec-install.md tells the reader to."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from ci import kexec_decoy, kexec_distro

REPO = Path(__file__).resolve().parents[2]
WINDOW = REPO / "nix/window-tests"
MOUNT = re.compile(r"^sudo mount /dev/mapper/data (\S+)$", re.MULTILINE)
FLOW = REPO / "nix/kexec-tests/py/nails_kexec/flow.py"
#: How the window's tests name the mount point: in the paths of the engine and
#: of its configuration, and where they set or mount it.
WINDOWS = re.compile(
    r'"((?!/usr/)/[\w/]+?)/(?:usr/local/sbin/nails|config/nails\.toml|nails)"'
    r'|^MNT = "(.+)"$|^ *mountpoint=(\S+)$|mount /dev/mapper/data (/[\w/]+)',
    re.MULTILINE,
)


def guides() -> str:
    """The guide's mount point, the same in each block that mounts."""
    places = set(
        MOUNT.findall((REPO / "docs/kexec-install.md").read_text(encoding="utf-8"))
    )
    assert len(places) == 1, places
    return places.pop()


class MountPointTest(unittest.TestCase):
    def test_the_distribution_cells_follow_the_guide(self) -> None:
        self.assertEqual(kexec_distro.MNT, guides())
        self.assertEqual(kexec_decoy.MNT, guides())

    def test_the_nixos_cells_follow_the_guide(self) -> None:
        text = FLOW.read_text(encoding="utf-8")
        self.assertEqual(re.findall(r'^MNT = "(.+)"$', text, re.MULTILINE), [guides()])

    def test_the_windows_tests_follow_the_guide(self) -> None:
        for name in ("nixos.nix", "distro.nix", "hidden-root.nix", "window_restart.py"):
            with self.subTest(name):
                text = (WINDOW / name).read_text(encoding="utf-8")
                places = {"".join(found) for found in WINDOWS.findall(text)}
                self.assertEqual(places, {guides()})
