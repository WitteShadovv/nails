"""Hold the guide's commands to the files that a distribution's installer makes.

``docs/kexec-install.md`` has one section per distribution. A user pastes its
blocks as they are, so each must find the file it changes on a default install.
"""

from __future__ import annotations

import re
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
GUIDE = REPO_ROOT / "docs" / "kexec-install.md"
WORDS = ["intel_iommu=on", "amd_iommu=force_isolation", "erst_disable"]


def blocks(heading: str) -> list[str]:
    """The blocks of commands in the section below ``heading``."""
    [section] = re.findall(
        rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)",
        GUIDE.read_text("utf-8"),
        re.M | re.S,
    )
    return re.findall(r"^```bash\n(.*?)^```$", section, re.M | re.S)


class ArchTest(unittest.TestCase):
    def test_a_default_archinstall_gets_the_words(self) -> None:
        # archinstall makes a unified kernel image. The command line is in
        # this file, and /boot/loader/entries is empty.
        path = "/etc/kernel/cmdline"
        found = [block for block in blocks("Arch") if path in block]
        self.assertEqual(len(found), 1, f"one block changes {path}")
        change, build = found[0].splitlines()
        self.assertEqual(build, "sudo mkinitcpio -P")
        line = "cryptdevice=PARTUUID=65dbaa75:root root=/dev/mapper/root rw"
        with tempfile.TemporaryDirectory() as at:
            file = Path(at) / "cmdline"
            file.write_text(f"{line}\n")
            sudo, *command = shlex.split(change.replace(path, str(file)))
            self.assertEqual((sudo, command[0]), ("sudo", "sed"))
            subprocess.run(command, check=True)
            self.assertEqual(file.read_text(), " ".join([line, *WORDS]) + "\n")

    def test_the_old_journal_goes_once_the_new_one_is_in_ram(self) -> None:
        [block] = [block for block in blocks("Arch") if "journald" in block]
        moved = block.index("sudo systemctl restart systemd-journald\n")
        self.assertIn("sudo rm -rf /var/log/journal\n", block[moved:])


if __name__ == "__main__":
    unittest.main()
