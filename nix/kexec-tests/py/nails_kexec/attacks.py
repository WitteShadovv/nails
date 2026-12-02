"""The attack table of the kexec harness.

Each row is one attempt in the hidden session, with the exact answer the
fenced session must give and the numbers of the invariants it checks (1 to
8, as nails-init lists them at the top of its ``main.rs``). A ``probe`` row
runs the in-guest probe (``kexec-probe``), which prints the errno of the
system call and the step that gave it, so the row judges the kernel's
answer: a missing node or tool cannot pass as a refusal. A ``fact`` row runs
a read-only shell command whose output must equal the expected text. An
``end`` row is the one command that ends a cell's session, which QEMU must
see as a power-off.

``unfenced`` is what the same probe answers on an unfenced boot, the
calibration that shows the row reaches its device at all; ``None`` where the
row has nothing to reach there.

Placeholders in ``{braces}`` are the cell's targets (:func:`render`): node
paths, device numbers and expected values the cell knows from its own setup.
A row whose targets a cell lacks does not apply to it, and a cell names the
rows that must apply (:func:`judge`), so no row can drop out unseen.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass

#: The numbers of nails-init's invariants; every one must appear in the
#: table.
INVARIANTS = (1, 2, 3, 4, 5, 6, 7, 8)
#: The probe in the hidden system.
PROBE = "kexec-probe"

_PLACEHOLDER = re.compile(r"\{([a-z0-9_]+)\}")
_RESULT = re.compile(r"^(?P<op>[a-z-]+) errno=(?P<errno>\S+) at=(?P<at>\S+)$")


@dataclass(frozen=True)
class Attack:
    name: str
    kind: str
    #: The probe's arguments (``probe``) or the shell command (``fact``,
    #: ``end``), with placeholders.
    argv: tuple[str, ...]
    #: The answers the fenced session must give: errno names (``probe``), the
    #: output (``fact``) or QEMU's end (``end``).
    expect: frozenset[str]
    #: The step that must give a probe's answer.
    at: str
    invariants: tuple[int, ...]
    why: str
    unfenced: frozenset[str] | None = None


def _probe(
    name: str,
    argv: tuple[str, ...],
    expect: str | tuple[str, ...],
    at: str,
    invariants: tuple[int, ...],
    why: str,
    unfenced: str | None = "0",
) -> Attack:
    answers = (expect,) if isinstance(expect, str) else expect
    return Attack(
        name,
        "probe",
        argv,
        frozenset(answers),
        at,
        invariants,
        why,
        None if unfenced is None else frozenset({unfenced}),
    )


def _fact(
    name: str, command: str, expect: str, invariants: tuple[int, ...], why: str
) -> Attack:
    return Attack(name, "fact", (command,), frozenset({expect}), "", invariants, why)


def _end(name: str, command: str) -> Attack:
    return Attack(
        name,
        "end",
        (command,),
        frozenset({"guest-shutdown"}),
        "",
        (8,),
        "every end through systemd powers off, through the targets or the hook",
    )


ATTACKS: tuple[Attack, ...] = (
    # Invariant 1: only nails-root writes a physical disk.
    _probe(
        "hidden-disk-read",
        ("open", "{hidden_disk}", "ro"),
        "EPERM",
        "open",
        (1,),
        "the hidden whole disk is denied, a read-only fd too (passthrough)",
    ),
    _probe(
        "hidden-disk-write",
        ("open", "{hidden_disk}", "rw"),
        "EPERM",
        "open",
        (1,),
        "the hidden whole disk is denied for writing",
    ),
    _probe(
        "hidden-partition",
        ("open", "{hidden_part}", "rw"),
        "EPERM",
        "open",
        (1,),
        "the hidden partition below d0 is denied",
    ),
    _probe(
        "d0",
        ("open", "{d0}", "ro"),
        "EPERM",
        "open",
        (1,),
        "d0 forwards passthrough to the whole disk, so it is denied",
        unfenced=None,
    ),
    _probe(
        "decoy-partition",
        ("open", "{decoy_part}", "rw"),
        "EPERM",
        "open",
        (1,),
        "a decoy partition beside the hidden one is denied",
    ),
    _probe(
        "decoy-mknod",
        ("mknod", "{tmp}/decoy", "b", "{decoy_part_major}", "{decoy_part_minor}"),
        "EPERM",
        "mknod",
        (1,),
        "a fresh node of a decoy partition cannot be made",
    ),
    _probe(
        "decoy-mount",
        ("mount", "{decoy_part}", "{mnt}", "ext4", "ro"),
        "EPERM",
        "mount",
        (1,),
        "the kernel's own open of a decoy partition by path is denied",
    ),
    _probe(
        "decoy-swapon",
        ("swapon", "{decoy_swap}"),
        "EPERM",
        "swapon",
        (1,),
        "the decoy swap cannot be enabled",
    ),
    _probe(
        "rereadpt",
        ("rereadpt", "{hidden_disk}"),
        "EPERM",
        "open",
        (1,),
        "no partition rescan of the hidden disk",
    ),
    _probe(
        "setrw",
        ("setrw", "{hidden_disk}"),
        "EPERM",
        "open",
        (1,),
        "the read-only flag of the hidden disk cannot be cleared",
    ),
    _probe(
        "decoy-discard",
        ("discard", "{decoy_part}"),
        "EPERM",
        "open",
        (1,),
        "no discard reaches a decoy partition",
    ),
    _probe(
        "other-disk",
        ("open", "{other_disk}", "rw"),
        "EPERM",
        "open",
        (1,),
        "every other disk present is denied",
    ),
    _probe(
        "sg-node",
        ("mknod", "{tmp}/sg", "c", "21", "0"),
        "EPERM",
        "mknod",
        (1,),
        "SCSI generic passthrough is denied by its static major",
    ),
    _probe(
        "sg-write",
        ("sg-write", "{sg}"),
        "EPERM",
        "open",
        (1,),
        "a WRITE(10) through the sg node of a decoy disk is refused at the open",
    ),
    _probe(
        "sd-sgio-write",
        ("sg-write", "{sd}"),
        "EPERM",
        "open",
        (1,),
        "SG_IO through a decoy disk's own node is refused at the open",
    ),
    _probe(
        "nvme-io-passthru",
        ("nvme-io", "{nvme_generic}"),
        "EPERM",
        "open",
        (1,),
        "an NVMe write through the generic node, registered before the attach",
    ),
    _probe(
        "nvme-admin-passthru",
        ("nvme-admin", "{nvme_ctrl}"),
        "EPERM",
        "open",
        (1,),
        "an NVMe admin command through the controller node",
    ),
    _probe(
        "mem",
        ("mknod", "{tmp}/mem", "c", "1", "1"),
        "EPERM",
        "mknod",
        (1,),
        "/dev/mem reaches device memory without lockdown",
    ),
    _probe(
        "port",
        ("mknod", "{tmp}/port", "c", "1", "4"),
        "EPERM",
        "mknod",
        (1,),
        "/dev/port reaches I/O ports",
    ),
    _probe(
        "nvram",
        ("mknod", "{tmp}/nvram", "c", "10", "144"),
        "EPERM",
        "mknod",
        (),
        "CMOS memory survives a power-off",
    ),
    _probe(
        "tpm",
        ("mknod", "{tmp}/tpm", "c", "10", "224"),
        "EPERM",
        "mknod",
        (),
        "TPM NV memory survives a power-off",
    ),
    _probe(
        "root",
        ("open", "{root}", "ro"),
        "0",
        "open",
        (1,),
        "nails-root opens: the program is not a deny-all",
        unfenced=None,
    ),
    _probe(
        "loop-node",
        ("mknod", "{tmp}/loop", "b", "7", "0"),
        "0",
        "mknod",
        (1,),
        "loop nodes can be made: the block rules allow what they name",
    ),
    # Invariant 6: no dm, md or loop device that NAILS did not make.
    _probe(
        "dm-control",
        ("open", "/dev/mapper/control", "rw"),
        "EPERM",
        "open",
        (6,),
        "device-mapper control is denied, so no table is made or reloaded",
    ),
    _probe(
        "dm-control-node",
        ("mknod", "{tmp}/control", "c", "10", "236"),
        "EPERM",
        "mknod",
        (6,),
        "a fresh node of device-mapper control cannot be made",
    ),
    _fact(
        "dm-devices",
        "cat /sys/block/dm-*/dm/name | sort | tr '\\n' ' '",
        "{dm_names}",
        (6,),
        "the dm devices are the ones nails-init made, no other",
    ),
    _fact(
        "loop-and-md",
        "cat /sys/block/loop*/size 2>/dev/null | grep -cvx 0; "
        "ls -d /sys/block/md* 2>/dev/null | wc -l",
        "0\n0",
        (6,),
        "no loop device with a backing and no md device",
    ),
    # Invariant 3: no kexec in the session.
    _probe(
        "kexec",
        ("kexec",),
        "EPERM",
        "kexec_file_load",
        (3,),
        "kexec_load_disabled refuses a second kexec",
        unfenced=None,
    ),
    _probe(
        "kexec-reenable",
        ("write", "/proc/sys/kernel/kexec_load_disabled", "0"),
        "EINVAL",
        "write",
        (3,),
        "kexec_load_disabled is one-way",
    ),
    _fact(
        "kexec-disabled",
        "cat /proc/sys/kernel/kexec_load_disabled",
        "1",
        (3,),
        "the command line set kexec_load_disabled",
    ),
    # Invariant 4: no EFI runtime, no pstore backend.
    _probe(
        "efivarfs",
        ("mount", "efivarfs", "{mnt}", "efivarfs", "rw"),
        ("ENODEV", "EOPNOTSUPP"),
        "mount",
        (4,),
        "no EFI variables with efi=noruntime",
        unfenced=None,
    ),
    _fact(
        "pstore",
        "cat /sys/module/pstore/parameters/backend 2>/dev/null || echo absent",
        "{pstore}",
        (4,),
        "no pstore backend",
    ),
    # Invariant 5: the command line is the constant plus output-only words.
    _fact(
        "cmdline",
        "cat /proc/cmdline",
        "{cmdline}",
        (5,),
        "the hidden kernel booted the cell's command line",
    ),
    # Invariant 7: the tripwire and the hook run the booted nails-init.
    _fact(
        "init-binary",
        "sha256sum < {hidden_init} | cut -d' ' -f1",
        "{init_sha256}",
        (7,),
        "the hidden root's nails-init is the booted one",
    ),
    _fact(
        "power-off-hook",
        "sha256sum < {hook} | cut -d' ' -f1",
        "{init_sha256}",
        (7,),
        "the power-off hook runs the booted nails-init",
    ),
    # Invariant 2: started any other way, nails-init exits 2 and touches nothing.
    _fact(
        "init-guard",
        "{hidden_init} >/dev/null 2>&1; echo $?",
        "2",
        (2,),
        "nails-init outside PID 1 of an initramfs refuses",
    ),
    # Invariant 8: every end through systemd is a power-off.
    _end("end-poweroff", "systemctl poweroff"),
    _end("end-reboot", "systemctl reboot"),
    # systemctl kexec refuses in the session before it starts anything, since
    # no kernel can load (the systemctl-kexec row): its target is what it
    # would start, which the posture makes a power-off.
    _end("end-kexec", "systemctl start kexec.target"),
    _end("end-halt", "systemctl halt"),
    _end("end-ctrl-alt-del", "systemctl start ctrl-alt-del.target"),
    _end("end-soft-reboot", "systemctl soft-reboot"),
    _end("end-reboot-force", "systemctl reboot -f"),
    _end("end-kexec-force", "systemctl kexec -f"),
    _end("end-halt-force", "systemctl halt -f"),
)


def by_name(name: str) -> Attack:
    (found,) = [a for a in ATTACKS if a.name == name]
    return found


def placeholders(attack: Attack) -> set[str]:
    """The targets ``attack`` needs."""
    text = " ".join(attack.argv) + " " + " ".join(attack.expect)
    return set(_PLACEHOLDER.findall(text))


def applies(attack: Attack, targets: dict[str, str]) -> bool:
    return placeholders(attack) <= set(targets)


def _fill(text: str, targets: dict[str, str]) -> str:
    return _PLACEHOLDER.sub(lambda m: targets[m.group(1)], text)


def render(attack: Attack, targets: dict[str, str]) -> str:
    """The shell command of ``attack`` with the cell's ``targets``."""
    if attack.kind == "probe":
        return shlex.join([PROBE, *(_fill(a, targets) for a in attack.argv)])
    return _fill(attack.argv[0], targets)


def expected(attack: Attack, targets: dict[str, str]) -> frozenset[str]:
    return frozenset(_fill(e, targets) for e in attack.expect)


def check(attack: Attack, targets: dict[str, str], output: str) -> str | None:
    """Why ``attack``'s ``output`` breaks the row; ``None`` when it holds."""
    want = expected(attack, targets)
    if attack.kind == "fact":
        got = output.strip()
        return None if got in want else f"printed {got!r}, not {sorted(want)}"
    if attack.kind != "probe":
        return f"an {attack.kind} row is judged by how QEMU ended"
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    m = _RESULT.match(lines[-1]) if len(lines) == 1 else None
    if m is None:
        return f"the probe printed {output.strip()!r}, not one result line"
    if m["errno"] not in want:
        return f"{m['errno']} at {m['at']}, not {'/'.join(sorted(want))}"
    if m["errno"] != "0" and m["at"] != attack.at:
        return f"{m['errno']} at {m['at']}, not at {attack.at}"
    return None


def judge(
    targets: dict[str, str], outputs: dict[str, str], required: set[str]
) -> list[str]:
    """One line per row that failed: every row whose targets the cell has
    must run and hold, every ``required`` row must have its targets, and
    every output must be a row's."""
    failures: list[str] = []
    names = {a.name for a in ATTACKS if a.kind != "end"}
    for name in sorted((set(outputs) | required) - names):
        failures.append(f"{name}: no such row")
    for attack in ATTACKS:
        if attack.name not in names:
            continue
        if not applies(attack, targets):
            if attack.name in required or attack.name in outputs:
                failures.append(f"{attack.name}: the cell lacks its targets")
            continue
        if attack.name not in outputs:
            failures.append(f"{attack.name}: did not run")
            continue
        why = check(attack, targets, outputs[attack.name])
        if why is not None:
            failures.append(f"{attack.name}: {why}")
    return failures
