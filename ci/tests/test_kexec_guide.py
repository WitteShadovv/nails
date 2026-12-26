"""The install guide's promises: how its commands are read, and what the clone
cells make of what they see."""

from __future__ import annotations

import contextlib
import copy
import io
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from ci import kexec_distro, kexec_guide, kexec_person

PAGE = kexec_guide.GUIDE.read_text(encoding="utf-8")


class GuideTest(unittest.TestCase):
    def test_the_commands_are_the_guides_own(self) -> None:
        self.assertEqual(
            kexec_guide.check_call(PAGE), ["sudo", "/run/data/nails", "check"]
        )
        self.assertEqual(
            kexec_guide.open_call(PAGE, "/dev/vdb"),
            ["sudo", "cryptsetup", "open", "/dev/vdb", "data"],
        )
        commands = kexec_guide.update_commands(PAGE)
        for command in commands:
            self.assertIn(f"    {command}\n", PAGE)
        named = " ".join(commands)
        for program in ("nails", "nails-init", "nails-power-off", "nails-kexec"):
            self.assertRegex(named, rf"[ /]{program}( |$)")

    def test_a_guide_that_reads_otherwise_is_an_error(self) -> None:
        cases = (
            (kexec_guide.check_call, "nails check\n```", "nails check --all\n```"),
            (kexec_guide.check_call, "### Check before you install", "### Check"),
            (kexec_guide.update_commands, "    cd /run/data\n", "    cd /mnt\n"),
            (kexec_guide.update_commands, "    cd /\n", ""),
            (kexec_guide.update_commands, "    sudo ln", "    ln"),
            (kexec_guide.update_commands, "For a clone no command", "For a clone"),
        )
        for read, old, new in cases:
            self.assertIn(old, PAGE)
            with self.assertRaises(kexec_guide.GuideError, msg=old):
                read(PAGE.replace(old, new))
        safe = PAGE.replace(
            "sudo cryptsetup open /dev/sdX2 data",
            "sudo cryptsetup open --disable-keyring /dev/sdX2 data",
        )
        with self.assertRaises(kexec_guide.GuideError):
            kexec_guide.open_call(safe, "/dev/vdb")

    def test_one_cell_holds_each_promise_and_no_images_run_does(self) -> None:
        cells = kexec_distro.DISTROS
        for mark, name in (
            ("unchanged", "kexec-clone-d13"),
            ("keyring", "kexec-clone-arch-deactivate"),
            ("update", "kexec-clone-f44-deactivate"),
        ):
            self.assertEqual([n for n, spec in cells.items() if mark in spec], [name])
        # Its decoy also has its access times compared around the entry.
        self.assertTrue(cells["kexec-clone-d13"]["atimes"])
        source = Path(kexec_distro.__file__).read_text(encoding="utf-8")
        self.assertEqual(source.count("guide(vm, spec, archive, work)"), 1)
        self.assertIn("if not images and (wrong := guide(", source)
        self.assertEqual(source.count("kexec_guide.unchanged("), 1)
        self.assertIn('if spec.get("unchanged") and not images:', source)
        # The comparison sees the first check of the decoy.
        self.assertLess(
            source.index("kexec_guide.unchanged("),
            source.index('ready = vm.ssh(f"systemd-run --scope --quiet {MNT}/nails'),
        )


class CompareTest(unittest.TestCase):
    def test_every_kind_of_change_shows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = f"{tmp}/planted"
            kexec_person.prepare(folder)
            before = kexec_person.look(tmp)
            again = kexec_person.differs(before, kexec_person.look(tmp))
            # The cell looks through mounts that keep no access times.
            self.assertLessEqual(
                {f for fields in again.values() for f in fields}, {"read"}
            )
            # Only root may give a file away.
            with mock.patch.object(os, "chown") as chown:
                kexec_person.plant(folder)
            chown.assert_called_once()
            found = kexec_person.differs(before, kexec_person.look(tmp))
        for name, field in kexec_person.PLANTS.items():
            # A mount may keep no access times, where root's own view is not used.
            if name not in ("owner", "read"):
                self.assertIn(field, found[f"/planted/{name}"], name)
        self.assertNotIn("/planted/owner", found)
        self.assertNotIn("written", found["/planted/content"])
        self.assertNotIn("size", found["/planted/content"])

    def test_ageing_sets_only_the_access_times_back(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "file").write_text("x")
            Path(tmp, "link").symlink_to("nowhere")
            before = kexec_person.look(tmp)
            kexec_person.age(tmp)
            found = kexec_person.differs(before, kexec_person.look(tmp))
        self.assertEqual(set(found), {"/", "/file", "/link"})
        for path, fields in found.items():
            # The kernel's clock may not have moved on between the two looks.
            self.assertEqual([x for x in fields if x != "changed"], ["read"], path)

    def test_the_size_of_an_ext4_is_read_from_its_superblock(self) -> None:
        first = bytearray(4096)
        struct.pack_into("<I", first, 1024 + 0x4, 5)
        struct.pack_into("<I", first, 1024 + 0x18, 2)
        struct.pack_into("<H", first, 1024 + 0x38, 0xEF53)
        self.assertEqual(kexec_person.ext4_size(bytes(first)), 5 * 4096)
        struct.pack_into("<I", first, 1024 + 0x60, 0x80)
        struct.pack_into("<I", first, 1024 + 0x150, 1)
        self.assertEqual(kexec_person.ext4_size(bytes(first)), (5 + 2**32) * 4096)
        with self.assertRaises(ValueError):
            kexec_person.ext4_size(bytes(4096))

    def test_a_terminal_answers_each_prompt_as_often_as_it_comes(self) -> None:
        script = (
            "import os, sys\n"
            "assert os.isatty(0) and os.isatty(1)\n"
            "got = [input('word? '), input('word? '), input('sure? ')]\n"
            "print(got)\n"
            "sys.exit(3)\n"
        )
        with (
            mock.patch.object(kexec_person.time, "sleep"),
            contextlib.redirect_stdout(io.StringIO()) as shown,
        ):
            status, said = kexec_person.terminal(
                [sys.executable, "-c", script], "", {"word?": "a", "sure?": "b"}, 60
            )
        self.assertEqual(status, 3, said)
        self.assertIn("['a', 'a', 'b']", said)
        self.assertEqual(shown.getvalue(), said)

    def test_a_command_that_hangs_is_stopped(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            status, said = kexec_person.terminal(
                [sys.executable, "-c", "import time; time.sleep(60)"], "", {}, 0.2
            )
        self.assertEqual(status, -9)
        self.assertIn("stopped after", said)


def window(**files: dict[str, list[str]]) -> dict[str, Any]:
    return {
        "files": {"decoy": {}, "volume": {}} | files,
        "sectors": {"decoy": False, "volume": False},
        "said": [0, "ready    clock: reads\r\nReady: every check passed\r\n"],
    }


def good() -> dict[str, Any]:
    """What the comparison gives when all is as the guide says."""
    planted = {
        f"{kexec_person.PLANTED}/{name}": [field, "changed"]
        for name, field in kexec_person.PLANTS.items()
    }
    found = {
        "planted": window(decoy=planted, volume=dict(planted)),
        "control": window(decoy={"/usr/bin/sudo": ["read"]}),
        "call": window(
            decoy={"/usr/bin/sudo": ["read"]},
            volume={path: ["read"] for path in kexec_guide.STARTED},
        ),
    }
    found["planted"]["sectors"] = {"decoy": True, "volume": True}
    return found


class UnchangedTest(unittest.TestCase):
    def test_a_check_that_changes_nothing_passes(self) -> None:
        self.assertEqual(kexec_guide.unchanged_wrong(good()), [])

    def test_a_blind_comparison_fails(self) -> None:
        for place in kexec_guide.PLACES:
            for name in kexec_person.PLANTS:
                found = good()
                del found["planted"]["files"][place][f"{kexec_person.PLANTED}/{name}"]
                (wrong,) = kexec_guide.unchanged_wrong(found)
                self.assertEqual(
                    wrong, f"the comparison is blind: {place} file, {name}"
                )
            found = good()
            found["planted"]["sectors"][place] = False
            (wrong,) = kexec_guide.unchanged_wrong(found)
            self.assertIn(f"blind: sectors around the {place}", wrong)

    def test_every_change_of_check_fails(self) -> None:
        changes = [["read"], ["content"], ["made"], ["gone"], ["changed", "read"]]
        for place in kexec_guide.PLACES:
            for what in changes:
                found = good()
                found["call"]["files"][place]["/etc/x"] = what
                (wrong,) = kexec_guide.unchanged_wrong(found)
                self.assertIn("/etc/x", wrong)
                self.assertIn(place, wrong)
            found = good()
            found["call"]["sectors"][place] = True
            (wrong,) = kexec_guide.unchanged_wrong(found)
            self.assertIn("check changed sectors", wrong)
        # What the control reads may be read, not written.
        found = good()
        found["call"]["files"]["decoy"]["/usr/bin/sudo"] = ["written", "read"]
        self.assertEqual(len(kexec_guide.unchanged_wrong(found)), 1)
        found = good()
        found["call"]["files"]["volume"]["/nails"] = ["changed", "read"]
        self.assertEqual(len(kexec_guide.unchanged_wrong(found)), 1)

    def test_a_decoy_not_at_rest_or_a_check_cut_short_proves_nothing(self) -> None:
        found = good()
        found["control"]["files"]["decoy"]["/var/log/x"] = ["written"]
        self.assertIn("not at rest", kexec_guide.unchanged_wrong(found)[0])
        for said in ([1, "Not ready: 1 refused"], [0, ""], [127, "Ready: x"]):
            found = good()
            found["call"]["said"] = said
            self.assertIn("was not whole", kexec_guide.unchanged_wrong(found)[0])


class KeyringTest(unittest.TestCase):
    REFUSED = "the volume's partition starts with a LUKS2 header (visible-header)\n"

    def test_the_header_is_refused_only_after_the_refresh(self) -> None:
        asked = "Enter passphrase for /dev/vdb: \n"
        right = asked + self.REFUSED
        self.assertEqual(kexec_guide.header_wrong(right, 1, "3\n"), [])
        for said, status, key, words in (
            (self.REFUSED, 1, "3", "did not ask"),
            (self.REFUSED + asked, 1, "3", "after the refresh"),
            (asked, 1, "3", "after the refresh"),
            (right, 0, "3", "went on"),
            (right + kexec_guide.QUESTION, 1, "3", "went on"),
            (right, 1, ":\n", "still in the keyring"),
            (right, 1, "", "still in the keyring"),
        ):
            (wrong,) = kexec_guide.header_wrong(said, status, key)
            self.assertIn(words, wrong)

    def test_the_question_is_the_programs(self) -> None:
        root = Path(kexec_guide.__file__).resolve().parents[1]
        source = (root / "nails-kexec/src/activate.rs").read_text(encoding="utf-8")
        (line,) = [x for x in source.splitlines() if x.startswith("pub const QUESTION")]
        self.assertIn(kexec_guide.QUESTION, line)


class UpdateTest(unittest.TestCase):
    MARKER = b"\0nails-init 0.4.0-rc.1 nails.conf 2 sbin/nails\0"

    def test_the_older_release_differs_in_its_name_alone(self) -> None:
        program = b"\x7fELF 0.4.0-rc.1" + self.MARKER + b"rest"
        old = kexec_guide.older(program)
        self.assertEqual(len(old), len(program))
        self.assertIn(b"\0nails-init 9.9.9-rc.9 nails.conf 2 sbin/nails\0", old)
        self.assertTrue(old.startswith(b"\x7fELF 0.4.0-rc.1\0"))
        with self.assertRaises(kexec_guide.GuideError):
            kexec_guide.older(b"no marker")
        root = Path(kexec_guide.__file__).resolve().parents[1]
        source = (root / "nails-fence/src/conf.rs").read_text(encoding="utf-8")
        self.assertIn(
            'concat!("\\0nails-init ", env!("CARGO_PKG_VERSION"), " nails.conf ', source
        )

    def test_a_mixed_copy_is_never_ready(self) -> None:
        old = {"nails": "a", "nails-init": "b"}
        new = {"nails": "c", "nails-init": "d"}
        whole = {at: new[program] for at, program in kexec_guide.PLACED.items()}
        self.assertEqual(kexec_guide.state_of(whole, old, new), "new")
        for at in kexec_guide.PLACED:
            for other in ({at: "half"}, {at: "a"}):
                state = kexec_guide.state_of(whole | other, old, new)
                self.assertEqual(state, "mixed", at)
            less = copy.copy(whole)
            del less[at]
            self.assertEqual(kexec_guide.state_of(less, old, new), "mixed", at)
        ready = "ready    clock: reads\r\nReady: every check passed\r\n"
        refused = "refused  kernel-hook: x\r\nNot ready: 1 refused\r\n"
        self.assertEqual(kexec_guide.cut_wrong("here", "mixed", refused), [])
        self.assertEqual(kexec_guide.cut_wrong("here", "mixed", "", runs=False), [])
        self.assertTrue(kexec_guide.cut_wrong("here", "mixed", ""))
        elsewhere = "refused  volume-mount: x\r\nNot ready: 1 refused\r\n"
        self.assertTrue(kexec_guide.cut_wrong("here", "mixed", elsewhere))
        self.assertEqual(kexec_guide.cut_wrong("here", "new", ready), [])
        self.assertTrue(kexec_guide.cut_wrong("here", "mixed", ready))
        self.assertTrue(kexec_guide.cut_wrong("here", "new", refused))

    def run_update(self, page: str, blind: bool = False) -> list[str]:
        """The step on a folder in the volume's place, with a ``check`` that
        judges the copy as the program does."""
        programs = {n: n.encode() + self.MARKER for n in ("nails", "nails-init")}
        with tempfile.TemporaryDirectory() as tmp:
            top = Path(tmp, "data")
            for at in kexec_guide.PLACED:
                (top / at).parent.mkdir(parents=True, exist_ok=True)
                (top / at).write_bytes(b"x")
                (top / at).chmod(0o755)
            (top / "nails").symlink_to("usr/local/sbin/nails")
            vm = Folder(Path(tmp), blind)
            guide = Path(tmp, "guide.md")
            guide.write_text(page.replace("cd /run/data\n", f"cd {top}\n"))
            with (
                mock.patch.object(kexec_guide, "MNT", str(top)),
                mock.patch.object(kexec_guide, "GUIDE", guide),
                mock.patch.object(kexec_guide, "typed", vm.typed),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                wrong = kexec_guide.update(vm, programs, "pw", Path(tmp))
        return [one for one in wrong if "owners and modes" not in one]

    def test_the_guides_own_commands_pass_and_broken_ones_do_not(self) -> None:
        self.assertEqual(self.run_update(PAGE), [])
        hook = next(x for x in PAGE.splitlines() if x.endswith("/nails-power-off"))
        wrong = self.run_update(PAGE.replace(hook + "\n", ""))
        self.assertTrue(any("other programs than the new" in x for x in wrong), wrong)
        left = next(x for x in PAGE.splitlines() if x.endswith("sbin/nails-kexec"))
        wrong = self.run_update(PAGE.replace(left + "\n", ""))
        self.assertTrue(any("nails-kexec" in x for x in wrong), wrong)

    def test_a_check_that_only_compares_the_hook_with_its_init_fails(self) -> None:
        """The cut between the two whole files of one command: the new program
        beside the old init and the old hook."""
        wrong = self.run_update(PAGE, blind=True)
        self.assertTrue(any("ready cut before" in x for x in wrong), wrong)


class Folder(kexec_distro.VM):
    """A machine whose commands run here, below the folder ``work``. A ``blind``
    check never looks whether its init is of its own release."""

    def __init__(self, work: Path, blind: bool = False) -> None:
        self.work = work
        self.blind = blind

    def ssh(self, command: str, timeout: int = 600, stdin: str | None = None) -> Any:
        command = command.replace("/run/cell-", f"{self.work}/cell-")
        shell = ["bash", "-c", command]
        return subprocess.run(shell, input=stdin, capture_output=True, text=True)

    def put(self, data: bytes, remote: str) -> None:
        file = Path(remote.replace("/run/cell-", f"{self.work}/cell-"))
        file.write_bytes(data)
        file.chmod(0o755)

    def typed(self, vm: Any, call: list[str], *_: Any, **__: Any) -> Any:
        if call[0] == "bash":
            script = f'sudo() {{ "$@"; }}\n{call[-1]}'
            return self.ssh(script)
        top = Path(kexec_guide.MNT)
        held = [(top / at).read_bytes() for at in kexec_guide.PLACED]
        releases = {data.partition(b"\0")[2] for data in held[self.blind :]}
        whole = len(releases) == 1 and all(data.endswith(b"\0") for data in held)
        said = (
            "Ready: every check passed\n"
            if whole
            else "refused  init-version: x\nNot ready: 1\n"
        )
        return subprocess.CompletedProcess(call, int(not whole), said)


if __name__ == "__main__":
    unittest.main()
