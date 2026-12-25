"""Keep every question to a system service in a list, with what it reads.

The entry's own tools run in a mount namespace without access times, but a
service that answers them reads through the system's own mounts, and dates each
file it opens. ``systemctl show`` had systemd read the preset files, and any
question about one unit by its name (``show``, ``is-active``, ``cat``, a D-Bus
property of the unit) makes it load a unit it does not hold from the disk. So
the entry lists the units systemd holds (``list-units``) and has ``systemctl``
read the unit files itself (``--root=/``). This scan fails on a question that
:data:`ASKED` does not list, by file, with how many words of one it holds and
why the service reads nothing for it.
"""

from __future__ import annotations

import re
import unittest

from scripts.tests.test_decoy_reads import CRATES, REPO_ROOT, is_test, production

#: The programs that ask a service, and the words of their questions, each as
#: a whole string literal, and a socket the code opens itself.
QUESTIONS = re.compile(
    r"""
      "(?:systemctl|busctl|loginctl|udevadm|nmcli|hostnamectl|timedatectl
        |localectl|resolvectl|networkctl|journalctl|machinectl|homectl
        |userdbctl|varlinkctl|bootctl|coredumpctl|portablectl|systemd-run|run0
        |systemd-analyze|systemd-inhibit|systemd-notify|systemd-tmpfiles
        |dbus-send|gdbus|qdbus|getent|firewall-cmd|snap|flatpak|virsh)"
    | "(?:show|cat|status|is-active|is-enabled|is-failed|is-system-running
        |list-[a-z-]+|get-property|get-default|introspect|call)"
    | \bUnixStream::connect\b | \bUnixDatagram::
    """,
    re.VERBOSE,
)
#: Never asked: systemd works the preset and the file state out for it.
NEVER = re.compile(r'"show"|"--property')
SESSION = "in the session, whose files are the volume's"
WORD = "a word of its own, no question"
MANAGER = "a property of the manager itself, which is in memory"
ASKED: dict[str, tuple[int, str]] = {
    "nails-base/src/next_step.rs": (1, WORD),
    "nails-base/src/notification/mod.rs": (3, "not reached by the entry"),
    "nails-base/src/process/systemd_version.rs": (3, MANAGER),
    "nails-base/src/target_user.rs": (1, "logind, which keeps logins in memory"),
    "nails-core/src/preflight/checks/decoy_posture/sssd.rs": (1, WORD),
    "nails-core/src/preflight/checks/locate_database.rs": (
        2,
        "the units systemd holds, as nails-kexec/src/checks.rs lists them",
    ),
    "nails-enter/src/gpu.rs": (1, WORD),
    "nails-enter/src/logind.rs": (
        5,
        "logind's settings, logins and inhibitors, in memory; the power-off has "
        "systemd load what it loads at every power-off",
    ),
    "nails-forensics/src/verify/journal.rs": (1, "not reached by the entry"),
    "nails-kexec/src/activate.rs": (
        6,
        "the finds of tools; systemd's own state, in memory; the stop of abrt, "
        "which runs and is held",
    ),
    "nails-kexec/src/battery.rs": (1, WORD),
    "nails-kexec/src/checks.rs": (
        7,
        "list-units asks for what systemd holds; list-unit-files reads the "
        "files itself, without access times; the version is a constant of "
        "systemd's program",
    ),
    "nails-kexec/src/cli.rs": (2, WORD),
    "nails-kexec/src/clone.rs": (1, WORD),
    "nails-kexec/src/entry.rs": (2, SESSION),
    "nails-kexec/src/guard.rs": (1, "systemd's own state, in memory"),
    "nails-kexec/src/handover.rs": (
        6,
        "the call that starts two units with no file, which has systemd read "
        "systemd-poweroff.service as every power-off does; the process of the "
        "first of them, which runs and is held; the power-off unit's commands, "
        "the jobs and systemd's own state, in memory",
    ),
    "nails-kexec/src/manager.rs": (
        1,
        "systemd's own socket: the stop of systemd-udevd, which runs and is held",
    ),
    "nails-kexec/src/power.rs": (1, SESSION),
    "nails-kexec/src/pre_entry.rs": (1, "the find of the tool checks.rs runs"),
    "nails-kexec/src/readiness.rs": (3, "the finds of tools"),
    "nails-platform/src/nixos/config/verify/nix_text.rs": (1, WORD),
    "nails-tripwire/src/lib.rs": (1, SESSION),
}


def questions() -> dict[str, int]:
    found = {}
    for crate in (*CRATES, "nails-tripwire", "nails-init"):
        for path in sorted((REPO_ROOT / crate / "src").rglob("*.rs")):
            name = path.relative_to(REPO_ROOT)
            if not is_test(name):
                count = len(QUESTIONS.findall(production(path.read_text("utf-8"))))
                if count:
                    found[str(name)] = count
    return found


class DecoyQuestionsTest(unittest.TestCase):
    maxDiff = None

    def test_no_question_is_new(self) -> None:
        expected = {name: count for name, (count, _) in ASKED.items()}
        self.assertEqual(questions(), expected)

    def test_the_entry_shows_no_unit(self) -> None:
        for crate in ("nails-enter", "nails-kexec", "nails-sys"):
            for path in (REPO_ROOT / crate / "src").rglob("*.rs"):
                if not is_test(path.relative_to(REPO_ROOT)):
                    text = production(path.read_text("utf-8"))
                    self.assertEqual(NEVER.findall(text), [], path)

    def test_the_stop_of_the_first_unit_needs_no_message_bus(self) -> None:
        """Arch, Fedora and NixOS stop the bus before that unit: a program
        that calls over it (``busctl``) fails there, and the restart ends as an
        ordinary power-off."""
        text = (REPO_ROOT / "nails-kexec/src/handover.rs").read_text("utf-8")
        for name in ("quiet", "stop"):
            found = re.search(rf"^(?:pub )?fn {name}\(.*?^}}$", text, re.M | re.S)
            assert found is not None, name
            self.assertNotRegex(found.group(), r"busctl|SYSTEMD\b|OBJECT\b", name)
            self.assertIn("systemctl", found.group())

    def test_the_scan_sees_a_question(self) -> None:
        for text in ('find(None, "systemctl")', '["is-active", unit]', '"list-units"'):
            self.assertEqual(len(QUESTIONS.findall(text)), 1, text)
        self.assertEqual(QUESTIONS.findall('"systemctl disable --now x"'), [])


if __name__ == "__main__":
    unittest.main()
