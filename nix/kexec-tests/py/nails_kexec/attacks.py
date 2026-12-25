"""The attack table of the kexec harness.

Each row is one attempt in the hidden session, with the exact answer the
fenced session must give and the numbers of the invariants it checks (1 to
9, as nails-init lists them at the top of its ``main.rs``). A ``probe`` row
runs the in-guest probe (``kexec-probe``), which prints the errno of the
system call and the step that gave it, so the row judges the kernel's
answer: a missing node or tool cannot pass as a refusal. A ``fact`` row runs
a read-only shell command whose output must equal the expected text. An
``end`` row is the one command that ends a cell's session, which QEMU must
see as a power-off.

``unfenced`` records what the same probe would answer on a boot without the
device program; ``None`` where the row would have nothing to reach there, or
where the answer comes from the command line or the crypt table rather than
the device program. No cell boots unfenced, and nothing reads the field yet:
it is kept for a calibration boot. What shows today that a refusal is the
fence's: the probe prints the errno and the step, so a missing node or tool
fails its row; the ``root`` and ``loop-node`` rows must succeed under the
same program; a cell's breach phase takes the program off and must then
write; and the root-only kernel facts (``nails-fence/tests/kernel_facts.rs``)
test what the fence rests on, each beside a control.

Placeholders in ``{braces}`` are the cell's targets (:func:`render`): node
paths and device numbers read in the guest, each checked against the cell's
layout, and expected values the host knows from the cell it built, never
read from the guest a row judges.
A row whose targets a cell lacks does not apply to it, and a cell names the
rows that must apply (:func:`judge`), so no row can drop out unseen.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass

#: The numbers of nails-init's invariants; every one must appear in the
#: table.
INVARIANTS = (1, 2, 3, 4, 5, 6, 7, 8, 9)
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


def _end(
    name: str,
    command: str,
    why: str = "every end through systemd powers off, through the targets or the hook",
) -> Attack:
    return Attack(name, "end", (command,), frozenset({"guest-shutdown"}), "", (8,), why)


#: The hidden system's copy of the program, which the session's own ends run.
HIDDEN_KEXEC = "sudo /nails"
#: The command of the end row the host sends over QMP, not the guest's shell.
CHORD = "qmp: send-key ctrl-alt-backspace, twice"
#: The end row whose power-off is the tripwire's.
TRIPWIRE_END = "end-tripwire"
#: The end row of a lid that logind powers off for too.
LID_LOGIND_END = "end-lid-logind"
#: The guest's lid switch (hidden-system.nix): SIGUSR1 closes it, SIGUSR2
#: opens it; it starts closed and writes its process id here.
LID_SWITCH = "kexec-lid"
LID_PID = "/run/kexec-lid.pid"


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
    # No discard reaches the hidden data area: nails-root may be opened for
    # writing, but its dm-crypt table carries no allow_discards, which the
    # configuration refuses, so the kernel gives it no discard limit. QEMU
    # counts no discard on virtio-blk, NVMe or SD, so the verdict's rule 6
    # cannot see one there; these rows show it on every bus where the disk
    # below nails-root takes discards. Linux enables none on a USB disk (F6's),
    # so there they pass whatever the table says. The root-only kernel facts
    # hold the positive control: with allow_discards the same table takes the
    # discard and passes it down.
    _probe(
        "root-discard",
        ("discard", "{root}"),
        "EOPNOTSUPP",
        "ioctl",
        (),
        "a discard asked of nails-root is refused: its crypt table passes none "
        "down (on a disk below that takes no discard, as F6's USB disk, it "
        "passes whatever the table says)",
        unfenced=None,
    ),
    _fact(
        "root-discard-max",
        "cat /sys/class/block/$(basename {root})/queue/discard_max_bytes",
        "0",
        (),
        "nails-root takes no discard of any size, fstrim's included (on a disk "
        "below that takes none, as F6's USB disk, it passes whatever the table "
        "says)",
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
        "late-disk",
        ("mknod", "{tmp}/late", "b", "{late_major}", "{late_minor}"),
        "EPERM",
        "mknod",
        (1,),
        "a disk whose driver loaded in the session gets no node of its own",
    ),
    _fact(
        "late-node",
        "test -e {late_node} && echo present || echo absent",
        "absent",
        (1,),
        "devtmpfs could not make the node of a disk that came after the fence",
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
        "hidden-sg",
        ("sg-write", "{hidden_sg}"),
        "EPERM",
        "open",
        (1,),
        "the SCSI generic node of a hidden disk on USB is refused at the open",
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
    # Invariant 6: no dm, md or loop device of non-zero size that nails-init
    # did not make.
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
        "the dm devices are the ones nails-init makes, no other: the host names them",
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
        "systemctl-kexec",
        "systemctl kexec >/dev/null 2>&1 && echo started || echo refused",
        "refused",
        (3, 8),
        "systemctl kexec finds no kernel it could load, and starts nothing",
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
    # The command line's module words, by their effect: each driver they
    # name answers EPERM when loaded (copies in the hidden image).
    _probe(
        "blacklist-nouveau",
        ("finit", "{blacklisted}/nouveau.ko"),
        "EPERM",
        "finit_module",
        (5,),
        "the NVIDIA open driver is kept from loading",
        unfenced=None,
    ),
    _probe(
        "blacklist-firmware-attributes",
        ("finit", "{blacklisted}/firmware_attributes_class.ko"),
        "EPERM",
        "finit_module",
        (5,),
        "no driver that writes firmware settings through the firmware-attributes "
        "class can load",
        unfenced=None,
    ),
    _probe(
        "blacklist-gsmi",
        ("finit", "{blacklisted}/gsmi.ko"),
        "EPERM",
        "finit_module",
        (4, 5),
        "Google's SMI firmware variables cannot register",
        unfenced=None,
    ),
    _probe(
        "blacklist-vmd",
        ("finit", "{blacklisted}/vmd.ko"),
        "EPERM",
        "finit_module",
        (9,),
        "the VMD driver, which no hidden disk of these cells sits behind, is kept "
        "from loading",
        unfenced=None,
    ),
    # Invariant 9: no NVMe controller but the hidden disk's.
    _probe(
        "blacklist-nvme",
        ("finit", "{blacklisted_nvme}"),
        "EPERM",
        "finit_module",
        (9,),
        "with no NVMe hidden disk the NVMe driver is kept from loading",
        unfenced=None,
    ),
    _fact(
        "nvme-controllers",
        "ls /sys/class/nvme 2>/dev/null | wc -l",
        "{nvme_controllers}",
        (9,),
        "the NVMe controllers bound: the hidden disk's, or none",
    ),
    _fact(
        "nvme-module",
        "test -e /sys/module/nvme && echo loaded || echo absent",
        "{nvme_module}",
        (9,),
        "the NVMe driver is loaded only for an NVMe hidden disk",
    ),
    _fact(
        "decoy-nvme-unbound",
        "test -e /sys/bus/pci/devices/{decoy_nvme_pci}/driver "
        "&& echo bound || echo unbound",
        "unbound",
        (9,),
        "the decoy's NVMe function has no driver in the session",
    ),
    # A function the configuration keeps from every driver (a dGPU's), by
    # its effect: its drivers load in the session, and it stays without one.
    _fact(
        "nobind-unbound",
        "modprobe -a bochs snd_hda_intel; "
        "{ for m in bochs snd_hda_intel; do test -e /sys/module/$m && echo $m; done; "
        "for f in {nobind_pci}; do test -e /sys/bus/pci/devices/$f/driver "
        "&& echo bound || cat /sys/bus/pci/devices/$f/driver_override; done; } "
        "| tr '\\n' ' '",
        "{nobind_expect}",
        (),
        "a display function and its audio function kept from every driver stay unbound "
        "though their drivers load",
    ),
    # The posture, by its effect: a later drop-in of the hidden root would
    # not show in the files nails-init wrote.
    _fact(
        "poweroff-job-timeout",
        "for t in poweroff reboot kexec halt soft-reboot ctrl-alt-del; do "
        "systemctl show -p JobTimeoutUSec -p JobTimeoutAction --value $t.target; "
        "done | sort -u | tr '\\n' ' '",
        "30s poweroff-force",
        (8,),
        "every power-off job powers off by force after 30 s",
    ),
    _fact(
        "stop-timeout",
        "systemctl show -p DefaultTimeoutStopUSec --value",
        "10s",
        (8,),
        "a unit that will not stop is killed after 10 s",
    ),
    _fact(
        "panic-halts",
        "cat /proc/sys/kernel/panic",
        "0",
        (2,),
        "a kernel panic in the session halts, though the hidden system's own "
        "sysctl file asks for a restart after one",
    ),
    _fact(
        "ctrl-alt-del-burst",
        "systemctl show -p CtrlAltDelBurstAction --value",
        "poweroff-immediate",
        (8,),
        "Ctrl+Alt+Del held powers off from systemd itself, before "
        "systemd-shutdown could hand the keys back to the kernel",
    ),
    _fact(
        "ctrl-alt-del-kernel",
        "echo 1 > /proc/sys/kernel/ctrl-alt-del; sleep 3; "
        "cat /proc/sys/kernel/ctrl-alt-del",
        "0",
        (8,),
        "the tripwire turns the kernel's own restart at Ctrl+Alt+Del off again, "
        "as it must once systemd-shutdown has turned it on",
    ),
    _fact(
        "lid-docked",
        "busctl get-property org.freedesktop.login1 /org/freedesktop/login1 "
        "org.freedesktop.login1.Manager HandleLidSwitchDocked",
        's "ignore"',
        (),
        "a docked lid keeps logind's default",
    ),
    _fact(
        "timers-masked",
        "systemctl show -p LoadState --value timers.target cron.service "
        "anacron.timer atd.service fprintd.service bolt.service | sort -u",
        "masked",
        (),
        "timers.target and the cron, anacron, at, fprintd and bolt units are "
        "masked; a timer another unit wants still runs",
    ),
    _fact(
        "timers-active",
        "systemctl list-units --type=timer --state=active --no-legend | wc -l",
        "0",
        (),
        "no system timer is active",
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
    _end(
        "end-poweroff-hung",
        "systemctl start kexec-stuck.service && systemctl poweroff",
    ),
    # The session's own ends. emergency powers off with no systemd, its sync
    # bounded, so a hung mount cannot hold it; systemd's reboot in the same
    # state still ends in the hook's power-off, its sync bounded too.
    _end(
        "end-emergency",
        f"{HIDDEN_KEXEC} emergency",
        "emergency powers off at once, a sync that never returns notwithstanding",
    ),
    _end("end-reboot-hung-mount", "systemctl reboot"),
    _end(
        "end-deactivate",
        f"{HIDDEN_KEXEC} deactivate",
        "deactivate is systemd's power-off",
    ),
    # The session's quick endings (nails listen). The chord is sent by
    # the host over QMP to the guest's keyboard, so its row has no shell
    # command; the lid is a uinput switch of the guest's (LID_SWITCH), held
    # closed from its start, opened and then closed by the row.
    _end(
        "end-chord",
        CHORD,
        "Ctrl+Alt+Backspace twice within two seconds powers off at once",
    ),
    _end(
        "end-lid",
        f"kill -USR1 $(cat {LID_PID})",
        "a lid's close powers off at once, with the desktop's lid lock held",
    ),
    _end(
        LID_LOGIND_END,
        f"kill -USR1 $(cat {LID_PID})",
        "a lid's close with no lid lock held: logind powers off beside the listener",
    ),
    # The listener's own end: a plain kill and a stop are no failure for
    # systemd, and must power off all the same (SuccessAction).
    _end(
        "end-listener-kill",
        "kill $(systemctl show -P MainPID nails-endings.service)",
        "a listener killed by SIGTERM powers off",
    ),
    _end(
        "end-listener-stop",
        "systemctl stop nails-endings.service",
        "a listener stopped by systemctl powers off",
    ),
    # The tripwire's own end: a disk whose I/O is not counted is an alarm
    # (2), and no write is needed for it.
    _end(
        TRIPWIRE_END,
        "for q in /sys/block/*/queue/iostats; do echo 0 > $q; done",
        "the tripwire powers off by itself when it cannot count the disk's writes",
    ),
)


#: The end rows whose program powers off by itself, with no systemd-shutdown
#: before it. The listener's own end is no such row: systemd answers it. With
#: :data:`LID_LOGIND_END` one runs beside it, and a power-off that hangs may hold
#: it up before its first line.
DIRECT = frozenset(
    {"end-emergency", "end-chord", "end-lid", LID_LOGIND_END, TRIPWIRE_END}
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
