"""The workspaces' rust-version is the toolchain that rust-toolchain.toml pins.

No job builds with an older compiler, so a rust-version below the pin would
claim a support nobody tests.
"""

from __future__ import annotations

import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def load(path: str) -> dict[str, object]:
    with (REPO_ROOT / path).open("rb") as handle:
        return tomllib.load(handle)


class MsrvTest(unittest.TestCase):
    def test_every_workspace_names_the_pinned_minor_release(self) -> None:
        toolchain = load("rust-toolchain.toml")["toolchain"]
        assert isinstance(toolchain, dict)
        channel = str(toolchain["channel"])
        pinned = ".".join(channel.split(".")[:2])
        for manifest in ("Cargo.toml", "setup/Cargo.toml", "gui/Cargo.toml"):
            with self.subTest(manifest=manifest):
                workspace = load(manifest)["workspace"]
                assert isinstance(workspace, dict)
                package = workspace["package"]
                assert isinstance(package, dict)
                self.assertEqual(package["rust-version"], pinned)

    def test_the_release_build_traps_overflow(self) -> None:
        profile = load("Cargo.toml")["profile"]
        assert isinstance(profile, dict)
        self.assertIs(profile["release"]["overflow-checks"], True)


if __name__ == "__main__":
    unittest.main()
