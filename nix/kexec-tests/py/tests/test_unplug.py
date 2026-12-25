"""The unplug steps' checks of what must be gone or must not have come."""

from __future__ import annotations

import os
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from nails_kexec import unplug

DISK = "8:0:7"
#: All that a refused write says. The driver's shell runs with ``set -e``, so
#: the status after it is not there.
REFUSED = "dd: failed to open '/dev/sda': Operation not permitted\n"
#: What the journal holds after a stick was unplugged.
STICK = "Finished nails-refence@sda.service.\nStopped nails-refence@sda.service.\n"
LOOP = "Finished nails-refence@loop0.service.\n"


def runs(command: str, listed: str | None) -> tuple[bool, bool]:
    """Whether the guest command ``command`` succeeds, by the real flock and
    grep, where the list of opened disks holds ``listed`` or is not there, and
    whether the list is there after it."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp, "fence-open")
        if listed is not None:
            path.write_text(listed)
        script = "set -euo pipefail; " + command.replace(unplug.LIST, str(path))
        done = subprocess.run(["bash", "-c", script], check=False)
        return done.returncode == 0, path.exists()


class ListTest(unittest.TestCase):
    def test_a_disk_is_off_the_list_only_when_the_list_was_read(self) -> None:
        for listed, off in (
            (f"{DISK} 512\n", False),
            ("", True),
            ("8:0:70 512\n", True),
            (None, False),
        ):
            with self.subTest(listed=listed):
                found = runs(unplug.lacks(f"{DISK} "), listed)
                self.assertEqual(found, (off, listed is not None))


class Machine:
    """A session whose journal holds ``journal``."""

    def __init__(self, journal: str) -> None:
        self.journal = journal

    def succeed(self, _: str) -> str:
        return "/dev/loop0\n"

    def sleep(self, _: int) -> None:
        pass

    def log(self, _: str) -> None:
        pass

    def execute(self, command: str) -> tuple[int, str]:
        # systemctl shows no unit that has ended, whatever started it.
        if not command.startswith("journalctl"):
            return 0, "0 loaded units listed.\n"
        lines = [i for i in self.journal.split("\n") if "nails-refence@" in i]
        return int(not lines), "\n".join(lines)


class LoopTest(unittest.TestCase):
    def failures(self, journal: str) -> list[str]:
        found: list[str] = []
        unplug.loop_comes_and_goes(Machine(journal), found.append)
        return found

    def test_a_loop_device_s_revocation_shows_after_it_ended(self) -> None:
        self.assertEqual(self.failures(STICK), [])
        [failure] = self.failures(STICK + LOOP)
        self.assertIn("/dev/loop0 started a revocation", failure)

    def test_a_journal_without_a_disk_s_revocation_shows_nothing(self) -> None:
        [failure] = self.failures("")
        self.assertIn("the journal shows no revocation, not even a disk's", failure)


class Guest(Machine):
    """A session in which each step goes well, but for its list of opened disks
    and what a write to the second stick says."""

    def __init__(self, listed: str | None, wrote: str = REFUSED) -> None:
        super().__init__(STICK)
        self.listed = listed
        self.wrote = wrote

    def wait_until_succeeds(self, command: str, timeout: int) -> None:
        if unplug.LIST in command and not runs(command, self.listed)[0]:
            raise TimeoutError(command)

    def execute(self, command: str) -> tuple[int, str]:
        if command == unplug.product_write("sda"):
            return 1, self.wrote
        if command.startswith("systemctl list-units"):
            return 0, ""
        return 1, REFUSED


class Hard(Machine):
    """A session with the partitioned disk ``sda``, whose file is ``image``.
    ``early`` shows its partition before the unfence, ``hidden`` not even
    after it, and ``writes`` has the unfence write to the disk."""

    def __init__(self, image: Path, case: str) -> None:
        super().__init__(STICK)
        self.image = image
        self.case = case

    def succeed(self, command: str) -> str:
        return "0\n" if command.endswith("/removable") else ""

    def wait_until_succeeds(self, command: str, timeout: int) -> None:
        pass

    def write(self) -> None:
        with self.image.open("r+b") as disk:
            disk.seek(unplug.TABLE_START * 512)
            disk.write(bytes(4096))

    def execute(self, command: str) -> tuple[int, str]:
        if command.startswith("test -e /sys/block"):
            return int(self.case != "early"), ""
        if " unfence " in command:
            if self.case == "writes":
                self.write()
            return 0, ""
        if command.startswith("test -b"):
            return (1, "") if self.case == "hidden" else (0, "kexec-partition")
        if command == unplug.product_write("sda1"):
            if self.case != "elsewhere":
                self.write()
            return 0, "rc=0\n"
        return 0, f"media {DISK} fenced {unplug.TABLE_BYTES} -\n"


class PartitionedTest(unittest.TestCase):
    def failures(self, case: str) -> list[str]:
        found: list[str] = []
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.dict(os.environ, {"TMPDIR": tmp}),
            mock.patch.multiple(
                unplug,
                ask=mock.DEFAULT,
                shown=mock.Mock(return_value="sda"),
                identity=mock.Mock(return_value=DISK),
            ),
        ):
            guest = Hard(Path(tmp, "kexec-unplug-table.img"), case)
            unplug.partitioned(guest, mock.Mock(), found.append)
        return found

    def test_each_wrong_answer_of_the_partitioned_disk_fails(self) -> None:
        self.assertEqual(self.failures("sound"), [])
        for case, words in (
            ("early", "shows before the unfence"),
            ("hidden", "does not open"),
            ("writes", "wrote to the disk"),
            ("elsewhere", "does not reach the disk's file"),
        ):
            with self.subTest(case=case):
                [failure] = self.failures(case)
                self.assertIn(words, failure)

    def test_the_table_holds_one_partition_that_starts_with_the_mark(self) -> None:
        image = unplug.partitioned_image()
        self.assertEqual(image[510:512], b"\x55\xaa")
        kind, start, sectors = struct.unpack("<4xB3xII", image[446:462])
        self.assertEqual((kind, start), (0x83, unplug.TABLE_START))
        self.assertEqual((start + sectors) * 512, unplug.TABLE_BYTES)
        self.assertEqual(image[462:510], bytes(48))
        self.assertTrue(image[start * 512 :].startswith(unplug.TABLE_MARK))
        self.assertLess(len(image), unplug.TABLE_BYTES)


class StepsTest(unittest.TestCase):
    """The steps that wait for a disk to leave the list."""

    def failures(self, step: str, guest: Guest) -> list[str]:
        found: list[str] = []
        qmp = mock.Mock()
        with mock.patch.multiple(
            unplug,
            inner=mock.DEFAULT,
            ask=mock.DEFAULT,
            stick=mock.Mock(return_value="sda"),
            opened=mock.Mock(return_value=DISK),
            identity=mock.Mock(return_value="8:0:9"),
            partitioned=mock.DEFAULT,
            loop_comes_and_goes=mock.DEFAULT,
        ):
            if step == "closed":
                unplug.closed_again(guest, "sda", DISK, "a change", found.append)
            elif step == "storm":
                unplug.storm(guest, qmp, "sda", DISK, found.append)
            else:
                self.assertFalse(unplug.run(guest, qmp, "revoke", found.append))
        return found

    def test_no_step_takes_a_missing_list_for_one_without_the_disk(self) -> None:
        for step in ("closed", "storm", "revoke"):
            with self.subTest(step=step):
                self.assertEqual(self.failures(step, Guest("")), [])
                for listed in (None, f"{DISK} 512\n"):
                    [failure] = self.failures(step, Guest(listed))
                    self.assertIn(f"did not take {DISK} off", failure)

    def test_the_tripwire_is_stopped_before_a_refence_fails(self) -> None:
        guest = Guest("")
        with (
            mock.patch.object(guest, "succeed") as ran,
            mock.patch.multiple(
                unplug,
                ask=mock.DEFAULT,
                stick=mock.Mock(return_value="sda"),
                opened=mock.Mock(return_value=DISK),
            ) as asked,
        ):
            asked["ask"].side_effect = lambda *_: ran("unplugged")
            found: list[str] = []
            self.assertTrue(unplug.run(guest, mock.Mock(), "fail", found.append))
        self.assertEqual(found, [])
        steps = [step for call in ran.call_args_list for step in call.args]
        [watchdog, stop, broken, unplugged] = steps[-4:]
        self.assertEqual((watchdog, stop), unplug.BLIND)
        self.assertIn(f"> {unplug.LIST}", broken)
        self.assertEqual(unplugged, "unplugged")

    def test_a_write_to_the_second_stick_must_be_refused(self) -> None:
        for wrote in ("", "rc=0\n", "no-node\n", "dd: Input/output error\n"):
            [failure] = self.failures("revoke", Guest("", wrote))
            self.assertIn("a write to the second stick through /dev/sda", failure)


if __name__ == "__main__":
    unittest.main()
