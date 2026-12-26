"""Tests for prepare/volume.sh, which makes the encrypted volume.

Every program that reads or writes a disk is a stand-in, and the "disks" are
/dev/null and its neighbours, because the script opens the device it is given.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ci import kexec_distro

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "prepare/volume.sh"

Disk = dict[str, str]

#: The stand-ins. Each writes its command line to ``log`` in $FAKE. ``mapped``
#: holds the open mapping's name and ``mounted`` where it is mounted, and
#: umount moves what was copied there to ``volume``. It also sends the script a
#: signal, which must not stop the cleanup.
STANDINS = {
    "id": "echo ${FAKE_UID:-0}",
    "cryptsetup": """
case $1 in
  status) [ -e "$FAKE/mapped" ] && [ "$(cat "$FAKE/mapped")" = "$2" ]; exit ;;
esac
echo "cryptsetup $*" >> "$FAKE/log"
case $1 in
  "$FAKE_FAILS") exit 1 ;;
  open) echo "$3" > "$FAKE/mapped" ;;
  close) [ ! -e "$FAKE/mounted" ] && [ ! -e "$FAKE/held" ] && rm "$FAKE/mapped" ;;
esac
""",
    "mkfs.ext4": """
echo "mkfs.ext4 $*" >> "$FAKE/log"
[ "$FAKE_FAILS" != mkfs ] || exit 1
for signal in $FAKE_SIGNALS; do kill -"$signal" "$PPID"; done
""",
    "mktemp": """
[ "$*" = "-d /run/data-XXXXXXXXXX" ] || exit 1
mkdir "$TMPDIR/data-Ab1" && echo "$TMPDIR/data-Ab1"
[ -z "$FAKE_EARLY" ] || kill -"$FAKE_EARLY" "$PPID"
""",
    # The disks of mounted btrfs file systems.
    "ls": 'cat "$FAKE/btrfs"',
    "mount": """
echo "mount $1" >> "$FAKE/log"
[ "$FAKE_FAILS" != mount ] || exit 1
echo "$2" > "$FAKE/mounted"
""",
    "umount": """
[ -e "$FAKE/mounted" ] || exit 32
echo "umount $*" >> "$FAKE/log"
kill -HUP "$PPID"
mkdir -p "$FAKE/volume"
mv "$(cat "$FAKE/mounted")"/* "$FAKE/volume/"
rm "$FAKE/mounted"
""",
    "sleep": "",
}

#: lsblk's answers from ``disks`` in $FAKE. When there is a ``later``, it takes
#: their place after the check for a disk in use, whose last question is FSTYPE.
LSBLK = """
import json, os, sys
from pathlib import Path
fake = Path(os.environ["FAKE"])
flags, columns, named = sys.argv[1], sys.argv[2].split(","), sys.argv[3:]
disks = json.loads((fake / "disks").read_text())
if named:
    name = named[0].removeprefix("/dev/")
    if name not in [disk["NAME"] for disk in disks]:
        sys.exit(f"lsblk: {named[0]}: not a block device")
    wanted = [name]
    for disk in disks:
        if "d" not in flags and disk.get("PKNAME") in wanted:
            wanted.append(disk["NAME"])
    disks = [disk for disk in disks if disk["NAME"] in wanted]
elif "d" in flags:
    disks = [disk for disk in disks if "PKNAME" not in disk]
for disk in disks:
    print(" ".join(disk.get(column, "") for column in columns))
if columns == ["FSTYPE"] and (fake / "later").exists():
    (fake / "later").rename(fake / "disks")
"""

STICK: Disk = {
    "NAME": "null",
    "TYPE": "disk",
    "SIZE": "64000",
    "TRAN": "usb",
    "MODEL": "Blue Stick",
}
PHOTOS: Disk = {
    "NAME": "zero",
    "TYPE": "part",
    "PKNAME": "null",
    "SIZE": "63000",
    "FSTYPE": "vfat",
    "LABEL": "PHOTOS",
}
READER: Disk = {"NAME": "random", "TYPE": "disk", "SIZE": "0", "TRAN": "usb"}
INTERNAL: Disk = {"NAME": "full", "TYPE": "disk", "SIZE": "900000", "TRAN": "nvme"}
SPARE: Disk = {"NAME": "urandom", "TYPE": "part", "PKNAME": "full", "SIZE": "5000"}


class VolumeScriptTest(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.top = Path(scratch.name)
        self.fake = self.top / "fake"
        self.bin = self.top / "bin"
        self.tmp = self.top / "tmp"
        # A folder with a blank, as a browser may make one.
        self.archive = self.top / "my downloads/nails-0.4.0"
        for folder in (self.fake, self.bin, self.tmp, self.archive / "prepare"):
            folder.mkdir(parents=True)
        shutil.copy(SCRIPT, self.archive / "prepare/volume.sh")
        for name in ("nails", "nails-init"):
            (self.archive / name).write_text(name)
            (self.archive / name).chmod(0o600)
        for name, body in STANDINS.items():
            self.program(name, "#!/bin/sh\n" + body)
        self.program("lsblk", f"#!{sys.executable} -IS\n{LSBLK}")
        self.disks(STICK, PHOTOS, READER, INTERNAL, SPARE)

    def program(self, name: str, text: str) -> None:
        (self.bin / name).write_text(text)
        (self.bin / name).chmod(0o755)

    def disks(self, *disks: Disk, name: str = "disks") -> None:
        (self.fake / name).write_text(json.dumps(disks))

    def run_script(
        self, answers: str, *args: str, **settings: str
    ) -> subprocess.CompletedProcess[str]:
        """The script with ``answers`` typed, both of its streams in one."""
        env = {
            **os.environ,
            "PATH": f"{self.bin}:{os.environ['PATH']}",
            "TMPDIR": str(self.tmp),
            "FAKE": str(self.fake),
            "FAKE_FAILS": "",
            "FAKE_SIGNALS": "",
            "FAKE_EARLY": "",
            **settings,
        }
        done = subprocess.run(
            ["sh", str(self.archive / "prepare/volume.sh"), *args],
            input=answers,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=60,
        )
        self.assertEqual(list(self.tmp.iterdir()), [], "a folder is left")
        self.assertFalse((self.fake / "mounted").exists(), "left mounted")
        return done

    def log(self) -> list[str]:
        """What ran, with the mapping's name as ``MAP``."""
        path = self.fake / "log"
        text = path.read_text() if path.exists() else ""
        return re.sub(r"\bdata-\w+", "MAP", text).splitlines()

    def refused(self, said: str, answers: str, *args: str, **settings: str) -> str:
        """The script must end with ``said`` before anything is written."""
        done = self.run_script(answers, *args, **settings)
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn(said, done.stdout)
        self.assertEqual(self.log(), [])
        return done.stdout

    WHOLE = (
        "cryptsetup luksFormat --type luks2 /dev/{}",
        "cryptsetup open /dev/{} MAP",
        "mkfs.ext4 /dev/mapper/MAP",
        "mount /dev/mapper/MAP",
        "umount -A /dev/mapper/MAP",
        "cryptsetup close MAP",
    )

    def made(self, done: subprocess.CompletedProcess[str], name: str) -> None:
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertEqual(self.log(), [line.format(name) for line in self.WHOLE])
        self.assertIn(f"The volume on /dev/{name} is ready.", done.stdout)
        self.assertNotIn("STILL OPEN", done.stdout)
        for program in ("nails", "nails-init"):
            copy = self.fake / "volume" / program
            self.assertEqual(copy.read_text(), program)
            self.assertEqual(copy.stat().st_mode & 0o777, 0o755)

    def test_a_usb_disk_from_the_list_becomes_the_volume(self) -> None:
        done = self.run_script("no\nnull\nnull\n")
        self.made(done, "null")
        offered = done.stdout.split("Which one")[0]
        self.assertIn("null 64000 Blue Stick", offered)
        # Neither an empty card reader nor the disk inside the computer.
        for name in ("random", "full"):
            self.assertNotIn(name, offered)
        # What is on it now, and what its header will show.
        self.assertIn("zero 63000 part vfat PHOTOS", done.stdout)
        self.assertIn("docs/backends.md", done.stdout)

    def test_a_named_partition_becomes_the_volume(self) -> None:
        self.made(self.run_script("no\n/dev/urandom\n", "/dev/urandom"), "urandom")

    def test_a_link_to_a_device_is_followed(self) -> None:
        link = self.top / "by id"
        link.symlink_to("/dev/zero")
        self.made(self.run_script("no\nzero\n", str(link)), "zero")

    def test_the_options_are_those_of_the_guide(self) -> None:
        guide = (REPO / "docs/kexec-install.md").read_text(encoding="utf-8")
        for line in self.WHOLE[:4]:
            command = line.format("sdX2").replace("MAP", "data")
            self.assertRegex(guide, rf"(?m)^sudo {re.escape(command)}( /run/data)?$")

    def test_the_test_in_a_vm_answers_the_script_s_own_questions(self) -> None:
        script = SCRIPT.read_text(encoding="utf-8")
        for question in ("(yes or no)", "type its name again:"):
            self.assertIn(question, script)
            self.assertIn(f'("{question}"', kexec_distro.VOLUME_TERMINAL)

    def test_the_system_nails_will_run_on_is_refused(self) -> None:
        said = self.refused("Use another computer", "yes\n")
        self.assertNotIn("Blue Stick", said)
        self.refused("Answer yes or no.", "\n")
        self.refused("No answer.", "")

    def test_it_needs_root_its_tools_and_both_programs(self) -> None:
        self.refused("Run this as root", "", FAKE_UID="1000")
        (self.archive / "nails-init").unlink()
        self.refused("nails-init is missing", "")
        only = self.top / "only"
        only.mkdir()
        for tool in ("sh", "dirname", "python3"):
            found = shutil.which(tool)
            assert found
            (only / tool).symlink_to(found)
        for tool in ("id", "lsblk", "mkfs.ext4"):
            (only / tool).symlink_to(self.bin / tool)
        self.refused("cryptsetup is missing", "", PATH=str(only))

    def test_only_a_disk_of_the_list_can_be_chosen(self) -> None:
        for name in ("full", "random", "zero", "nul", "", ".*", "-v"):
            with self.subTest(name):
                self.refused("is none of these disks", f"no\n{name}\n{name}\n")
        self.disks(INTERNAL)
        self.refused("There is no USB disk", "no\n")

    def test_only_a_disk_or_a_partition_is_taken(self) -> None:
        for kind in ("crypt", "lvm", "loop", "raid1", "rom"):
            with self.subTest(kind):
                self.disks({**STICK, "TYPE": kind})
                self.refused("is not a disk or a partition", "no\n", "/dev/null")
        for name in ("null", "--help", "", str(SCRIPT), "/dev/no such"):
            with self.subTest(name):
                self.run_script("no\nnull\n", name)
                self.assertEqual(self.log(), [])

    def test_a_disk_in_use_is_refused(self) -> None:
        """Also for a free partition of it, and before the last question."""
        used: list[tuple[str, Disk]] = [
            ("mounted or is swap", {**PHOTOS, "MOUNTPOINT": "/"}),
            ("mounted or is swap", {**PHOTOS, "MOUNTPOINT": "/media/my stick"}),
            ("mounted or is swap", {**PHOTOS, "MOUNTPOINT": "[SWAP]"}),
            ("LVM, RAID or ZFS", {**PHOTOS, "FSTYPE": "LVM2_member"}),
            ("LVM, RAID or ZFS", {**PHOTOS, "FSTYPE": "linux_raid_member"}),
            ("LVM, RAID or ZFS", {**PHOTOS, "FSTYPE": "zfs_member"}),
        ]
        free = {**SPARE, "PKNAME": "null"}
        for said, partition in used:
            for name in ("null", "zero", "urandom"):
                with self.subTest(said, name=name, partition=partition):
                    self.disks(STICK, partition, free)
                    out = self.refused(said, f"no\n{name}\n", f"/dev/{name}")
                    self.assertNotIn("type its name again", out)
        for kind in ("crypt", "lvm", "raid1", "dm"):
            with self.subTest(kind):
                holder = {"NAME": "held", "PKNAME": "zero", "TYPE": kind}
                self.disks(STICK, PHOTOS, holder)
                said = f"an open encrypted volume, LVM or RAID is on it ({kind})"
                self.refused(said, "no\nnull\n", "/dev/null")

    def test_a_disk_of_a_mounted_btrfs_is_refused(self) -> None:
        for name, refused in {"null": True, "zero": True, "full": False}.items():
            with self.subTest(name):
                (self.fake / "log").unlink(missing_ok=True)
                (self.fake / "btrfs").write_text(f"/sys/fs/btrfs/x/devices:\n{name}\n")
                if refused:
                    self.refused("a mounted btrfs", "no\nnull\nnull\n")
                else:
                    self.made(self.run_script("no\nnull\nnull\n"), "null")

    def test_a_volume_this_run_did_not_open_stays_open(self) -> None:
        (self.fake / "mapped").write_text("data-Ab1\n")
        self.refused("That is not /dev/null.", "no\nnull\nzero\n")
        self.assertTrue((self.fake / "mapped").exists())

    def test_the_name_has_to_be_typed_again(self) -> None:
        for name in ("zero", "yes", ""):
            with self.subTest(name):
                self.refused("That is not /dev/null.", f"no\nnull\n{name}\n")
        self.refused("No answer.", "no\nnull\n")

    def test_a_disk_that_changed_since_the_question_is_refused(self) -> None:
        for name, later in {
            "another disk": [{**STICK, "MODEL": "Red Stick"}, PHOTOS],
            "mounted meanwhile": [STICK, {**PHOTOS, "MOUNTPOINT": "/media/x"}],
            "unplugged": [INTERNAL],
        }.items():
            with self.subTest(name):
                self.disks(STICK, PHOTOS)
                self.disks(*later, name="later")
                self.refused("not as shown above any more", "no\nnull\nnull\n")

    def test_an_error_or_a_closed_terminal_still_closes_the_volume(self) -> None:
        fails = {"luksFormat": 1, "open": 2, "mkfs": 3, "mount": 4}
        ends = [({"FAKE_FAILS": step}, ran) for step, ran in fails.items()]
        ends += [({"FAKE_SIGNALS": sent}, 3) for sent in ("HUP", "TERM", "HUP TERM")]
        for how, ran in ends:
            with self.subTest(how):
                (self.fake / "log").unlink(missing_ok=True)
                done = self.run_script("no\nnull\nnull\n", **how)
                self.assertEqual(done.returncode, 1, done.stdout)
                self.assertIn("There is no finished volume on /dev/null.", done.stdout)
                self.assertNotIn("is ready", done.stdout)
                begun = [line.format("null") for line in self.WHOLE[:ran]]
                closed = ["cryptsetup close MAP"] if ran > 2 else []
                self.assertEqual(self.log(), begun + closed)
                self.assertFalse((self.fake / "mapped").exists())

    def test_a_signal_before_anything_is_open_says_that_nothing_changed(self) -> None:
        self.refused("Nothing was changed.", "no\nnull\nnull\n", FAKE_EARLY="TERM")

    def test_ctrl_backslash_does_not_skip_the_cleanup(self) -> None:
        # A shell may start the tests with the signal ignored, which is inherited.
        before = signal.signal(signal.SIGQUIT, signal.SIG_DFL)
        self.addCleanup(signal.signal, signal.SIGQUIT, before)
        self.made(self.run_script("no\nnull\nnull\n", FAKE_SIGNALS="QUIT"), "null")

    def test_a_volume_that_cannot_be_closed_is_named(self) -> None:
        (self.fake / "held").touch()
        done = self.run_script("no\nnull\nnull\n")
        self.assertEqual(done.returncode, 1)
        self.assertRegex(done.stdout, r"STILL OPEN.* sudo cryptsetup close data-Ab1")
        # It also says whether the programs are on it.
        self.assertIn("is ready. It holds nails", done.stdout)


if __name__ == "__main__":
    unittest.main()
