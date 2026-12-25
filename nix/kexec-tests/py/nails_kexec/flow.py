"""The flow cells: the decoy's own shutdown into the session, judged from the
decoy's last userspace instant.

A flow cell boots the decoy NixOS through OVMF from the flow disk's ESP
(``flow-decoy.nix``) twice, each run under a window over every writable drive,
the firmware's variable store included, whose first phase (``decoy-up``, the
decoy's boot and the test's setup) is never judged:

1. The control: the test script unlocks, mounts, unmounts and closes the
   volume with stock tools, loads the decoy's own kernel with kexec-tools,
   cuts the window (``decoy-down``) and runs ``systemctl kexec``. At the hold
   of the decoy's systemd-shutdown (the decoy's last userspace instant) the
   run ends; what its ``decoy-down`` phase wrote, by file and metadata class,
   is the control's.
2. The entry: the test script unlocks and mounts the volume, writes the
   volume's settings file, cuts the window and runs the volume's own
   ``nails activate`` in a scope of its own (``systemd-run --scope``),
   confirmed with ``yes``. At the hold the window
   is cut again (``strict``) and the shutdown released: the kexec, nails-init
   and the hidden system, which takes a liveness write and a canary, then a
   power-off. ``decoy-down`` must write nothing beyond the control's, and
   ``strict`` nothing outside the hidden data area (:mod:`verdict`).
3. A cold boot of the decoy from the entry's drives: its root needs no
   journal recovery.

A handover cell does the same with inbound traffic on the decoy's e1000e
during the kexec and QEMU's trace of the card, whose stale receive writes
must be none (:mod:`handover`); its control shows them, so the trace and the
traffic are live. Both runs send the same gated traffic (:class:`Traffic`),
and each fails when it sent no frame.

A session cell does the same with the control's ``systemctl kexec`` and the
entry's ``activate`` typed into an interactive login shell of an ssh login to
the decoy itself, a session logind holds as it holds an operator's, and
judges the time from the reboot to the kexec and what the decoy's journal
says about the session (:mod:`session`).

Before the entry, in its first boot, every flow cell with an entry runs
``activate`` five ways that must stop with the volume open: answered
``no`` (:func:`_declined`), straight from the test driver's shell, which runs
in a service (:func:`_unscoped`), with no IOMMU in sight
(:func:`_no_iommu`), in a mount namespace of its own (:func:`_elsewhere`), and
with signals at its question (:func:`_signalled`).

The power-off cell (``off``, :func:`run_off`) runs a boot per row with no
control, no hold, no hidden system and no cold boot, each ending in the
decoy's own power-off: ``activate`` killed right after its final load, which
the guard must power off for (:func:`_killed_after_load`), and logind's
refusal of the restart, which ``activate`` must power off for itself, before
it writes a word (:func:`_refused_after_load`). One row of it alone enters a
session: :func:`_session_times` compares the decoy's access times after it.

The expiry cell (``expiry``, :func:`run_expiry`, :mod:`expiry`) runs four
boots in which ``activate`` and its guard are killed together right after
the final load. In the first two the entry's first unit lives on and must
power the decoy off by itself, at an ordinary restart and at an ordinary
power-off. In the other two its program is killed as well, so an ordinary
restart boots the image they left: once after the hardware clock moved past
the image's bound, where nails-init must power off before it opens anything,
and once within it, where the hidden system must arrive. An ordinary
power-off of the same decoy is the control of the first two.

Every flow cell's entry also marks the guard's start and the reboot
call in the kernel log, and fails when the time between them is not well
inside the guard's thirty seconds (:func:`session.guard_to_reboot`). The
shutdown stops the entry's scope, or the session cell's login scope, with a
SIGTERM to the guard, and the entry fails when the time from the reboot call
to the hold passes :data:`session.BOUND` (:func:`session.stopping_to_held`):
a guard that does not leave at that SIGTERM holds the scope's stop for 90 s.
"""

from __future__ import annotations

import itertools
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from nails_e2e import blockwrites

from . import (
    atimes,
    bitmaps,
    expiry,
    handover,
    known_open,
    nvme,
    screen,
    session,
    standby,
    usbguard,
    verdict,
)
from .console import LAST_WAIT, after_power_off, cut, unspliced
from .layout import load as load_layout
from .limit import BOOT, Limit, LimitPassed, whole

#: The hold the decoy's systemd-shutdown prints for a kexec, and the answer.
HOLD = "kexec-flow hold"
#: What the hold says in the kernel's log before that, for a check that there
#: was none: a program's line on the serial port can be lost.
HELD = "kexec-flow: held"
RELEASE = "kexec-flow-release"
RELEASED = "kexec-flow released"
#: The test volume's passphrase (disks.nix).
PASSPHRASE = "kexec-harness-test"
#: Where the decoy mounts the volume, as docs/kexec-install.md does.
MNT = "/run/data"
#: The volume's own program, as the entry runs it.
ACTIVATE = f"{MNT}/usr/local/sbin/nails activate"
CHECK = f"{MNT}/usr/local/sbin/nails check"
#: Where the kernel lists the IOMMU's units.
IOMMU = "/sys/class/iommu"
#: The volume's settings file the harness writes, as a shell word.
SETTINGS = "'# written by the harness\\n'"
#: The same for a LUKS volume, which keeps its header on the disk:
#: ``activate`` refuses it unless the settings accept that.
SETTINGS_LUKS = "'# written by the harness\\naccept-visible-header\\n'"


def _settings(stack: str) -> str:
    """The settings file a cell's volume needs: the accept line for a LUKS
    stack only, so a VeraCrypt or plain volume runs the header check."""
    return SETTINGS_LUKS if stack.startswith("luks") else SETTINGS


#: The flow disk's drive id, and the firmware's variable store's.
DISK = "flow"
VARS = "pflash1"
#: The drive id of an NVMe cell's empty NVMe drive of the decoy, and its size.
NVME = "nvme0"
#: The drive id of a `raid` cell's decoy disk with an md member and an LVM
#: physical volume.
RAID = "raid0"
#: The drive id of a cell's hidden disk on a bus of its own, its serial, and
#: the layout disk it is (a volume on the whole disk).
HIDDEN = "hidden0"
HIDDEN_SERIAL = "kexec-hidden"
HIDDEN_LAYOUT = "whole"
#: The drive id of a `standby` cell's empty SATA decoy disk, on the AHCI
#: controller's second port beside the volume's disk.
SATA_DECOY = "sata1"
#: The QEMU devices of each bus a hidden disk can be on: a USB disk by its
#: Bulk-Only Transport or by UAS, and a SATA disk on AHCI.
HIDDEN_BUSES = {
    "usb-bot": [
        "-device",
        "qemu-xhci,id=xhci",
        "-device",
        f"usb-storage,bus=xhci.0,drive={HIDDEN},serial={HIDDEN_SERIAL}",
    ],
    "usb-uas": [
        "-device",
        "qemu-xhci,id=xhci",
        "-device",
        "usb-uas,id=uas,bus=xhci.0",
        "-device",
        f"scsi-hd,bus=uas.0,scsi-id=0,lun=0,drive={HIDDEN},serial={HIDDEN_SERIAL}",
    ],
    # An NVMe drive, beside the cell's empty NVMe drive when it has one.
    "nvme": [
        "-device",
        f"nvme,drive={HIDDEN},serial={HIDDEN_SERIAL}",
    ],
    "sata": [
        "-device",
        "ahci,id=ahci",
        "-device",
        f"ide-hd,bus=ahci.0,drive={HIDDEN},serial={HIDDEN_SERIAL}",
    ],
}
#: The QEMU devices of the flow disk, and of the flow disk of a `multipath`
#: cell: the one namespace of an NVMe controller in a subsystem, which Linux
#: runs with its own multipath.
FLOW_DISK = ["-device", f"virtio-blk-pci,drive={DISK},bootindex=1"]
FLOW_MULTIPATH = [
    "-device",
    "nvme-subsys,id=subsys0",
    "-device",
    "nvme,id=flowctl,serial=kexec-flow,subsys=subsys0",
    "-device",
    f"nvme-ns,drive={DISK},bus=flowctl,bootindex=1",
]
#: What the kernel shows of that drive: the path to it, which is hidden and has
#: no number, and the nodes a session's programs may not open.
HIDDEN_PATH = "/sys/class/block/nvme0c0n1"
MULTIPATH_NODES = ("nvme0", "ng0n1", "nvme0n1", "nvme0n1p1", "nvme0n1p2", "nvme0n1p3")
NVME_SIZE = "1G"
#: Seconds the decoy has to reach the hold, and the session its power-off.
HOLD_WAIT = 300
POWER_OFF = 300
#: The session cell's login: the FIFO its shell reads the typed lines from,
#: the file it writes logind's view of itself to, and where its key goes.
TYPED = "/run/kexec-flow-typed"
SEEN = "/run/kexec-flow-session"
KEY = "/run/kexec-flow-key"
#: The guest port the traffic connects to (none listens: every SYN is a frame
#: the card receives), and how often.
TRAFFIC_PORT = 9
TRAFFIC_EVERY = 0.05
#: A row that holds ``activate`` at its question: the FIFO it reads its
#: answer from, the file of the pid of the writer that holds the FIFO open
#: until the answer, and the files of ``activate``'s pid, words and status.
ANSWER = "/run/kexec-flow-answer"
HOLDER = "/run/kexec-flow-holder"
PID = "/run/kexec-flow-pid"
SAID = "/run/kexec-flow-said"
STATUS = "/run/kexec-flow-status"
#: The question ``activate`` asks before the close.
QUESTION = "Type yes to go on"
#: The power-off cell's mark of the kill after the load, written to the
#: console with what ``kexec_loaded`` and systemd's state read right after
#: the kill. The mark's own line has a digit after it, where the command line
#: that writes it, which systemd may log, has a variable.
KILLED = "kexec-flow: killed"
KILLED_LINE = re.compile(re.escape(KILLED) + r" (\d+) ?(\S*)")
#: Seconds from the kill to the guard's power-off at most: its thirty
#: seconds from its start, then its looks and the sync.
GUARD_OFF = 50
#: The reboot load limit the limit row sets: the kernel lets it only go
#: down, and any value but -1 must refuse the entry.
LOAD_LIMIT = 2
#: What ``activate`` says of the decoy's serial console, and what the serial
#: line may not show once the shutdown is held: the start of a kernel whose
#: console it is, and a word of nails-init's.
SERIAL_DROPPED = "console=ttyS0 (a serial line, which another machine can record)"
ON_SERIAL = re.compile(r"Linux version|nails-init")
#: How many lines of the console a failure logs from the hold on, or past the
#: session's start where that is what it shows.
FROM_HOLD = 100
#: What the console shows of the decoy kernel's panic, and the seconds the
#: crash rows wait for it, and then for QEMU to pause at the panic's restart.
PANIC_LINE = "Kernel panic - not syncing"
#: efi_pstore's switch, where its kernel has one.
EFI_PSTORE_DISABLE = "/sys/module/efi_pstore/parameters/pstore_disable"
#: pstore's dump size and backend and that switch, a line each.
PSTORE_FACTS = (
    "for f in kmsg_bytes backend; do "
    'echo "$(cat /sys/module/pstore/parameters/$f)"; done; '
    f"cat {EFI_PSTORE_DISABLE}"
)
PANIC_WAIT = 120
PANIC_SETTLE = 20
#: Seconds from the answer to ``activate``'s own power-off at most. The
#: guard, started after the answer, powers off no earlier than thirty seconds
#: after its start, so a power-off within these seconds is ``activate``'s.
ACTIVATE_OFF = 10


class FlowError(Exception):
    """A flow cell's run broke off."""


@dataclass(frozen=True)
class Inputs:
    """What flow-lane.nix hands the test."""

    cell: str
    qemu: str
    qemu_img: str
    ovmf_code: str
    ovmf_vars: str
    disk: str
    layout: str
    stack: str
    traffic: bool
    tools: dict[str, str]
    session: bool = False
    ssh_key: str = ""
    off: bool = False
    nvme: bool = False
    expiry: bool = False
    #: Whether the cell ends with the two crash rows of :func:`_crash_rows`.
    crash: bool = False
    #: What a cell with crash rows expects of its kernel's efi_pstore switch:
    #: ``writable`` or ``read-only``.
    pstore_switch: str = ""
    #: A decoy disk image with an md member and an LVM volume, or "".
    raid: str = ""
    #: The bus of a hidden disk of its own (a key of :data:`HIDDEN_BUSES`),
    #: and its image; "" for the volume on the flow disk.
    hidden_bus: str = ""
    hidden_disk: str = ""
    #: Whether the cell has a SATA decoy disk beside a SATA volume, and
    #: judges that both end the run on STANDBY IMMEDIATE (``standby.py``).
    standby: bool = False
    #: Whether the flow disk is an NVMe drive with native multipath.
    multipath: bool = False
    #: The guest's memory in MiB.
    memory: int = 3072

    def traces_nvme(self) -> bool:
        """Whether the cell judges its empty NVMe drive by QEMU's trace,
        which names no drive: not beside a hidden NVMe disk, whose own
        commands it would count."""
        return self.nvme and self.hidden_bus != "nvme"

    def hidden(self) -> tuple[str, str]:
        """The hidden volume's drive id and layout disk."""
        return (HIDDEN, HIDDEN_LAYOUT) if self.hidden_bus else (DISK, DISK)

    @classmethod
    def load(cls, path: Path) -> Inputs:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            cell=str(raw["cell"]),
            qemu=str(raw["qemu"]),
            qemu_img=str(raw["qemu_img"]),
            ovmf_code=str(raw["ovmf_code"]),
            ovmf_vars=str(raw["ovmf_vars"]),
            disk=str(raw["disk"]),
            layout=str(raw["layout"]),
            stack=str(raw["stack"]),
            traffic=bool(raw["traffic"]),
            tools={str(k): str(v) for k, v in raw["tools"].items()},
            session=bool(raw.get("session", False)),
            ssh_key=str(raw.get("ssh_key", "")),
            off=bool(raw.get("off", False)),
            nvme=bool(raw.get("nvme", False)),
            expiry=bool(raw.get("expiry", False)),
            crash=bool(raw.get("crash", False)),
            pstore_switch=str(raw.get("pstore_switch", "")),
            raid=str(raw.get("raid", "")),
            hidden_bus=str(raw.get("hidden_bus", "")),
            hidden_disk=str(raw.get("hidden_disk", "")),
            standby=bool(raw.get("standby", False)),
            multipath=bool(raw.get("multipath", False)),
            memory=int(raw.get("memory", 3072)),
        )


def start_command(
    inputs: Inputs,
    disk: Path,
    variables: Path,
    port: int | None,
    trace: Path | None,
    paused: bool = True,
    nvme_disk: Path | None = None,
    crash: bool = False,
    raid_disk: Path | None = None,
    hidden_disk: Path | None = None,
    sata_decoy: Path | None = None,
    dump: Path | None = None,
) -> str:
    """The QEMU command of one boot: OVMF with its own variable store, the
    flow disk on virtio-blk (on NVMe in a `multipath` cell), an empty NVMe
    drive of the decoy when given, an
    e1000e on user networking (with a forwarded port for the traffic), QEMU's
    trace of the card and of the NVMe drive when asked, paused at the first
    instruction for the store's bitmap, and paused at the power-off. A crash
    row's boot also pauses at a reset, so that the panic's restart does not
    boot the firmware again into the judged phase. ``dump`` records every
    frame of the card's network, from outside the guest."""
    net = "user,id=net0"
    if port is not None:
        net += f",hostfwd=tcp:127.0.0.1:{port}-:{TRAFFIC_PORT}"
    argv = [
        inputs.qemu,
        "-machine",
        "q35,accel=kvm:tcg",
        "-cpu",
        "max",
        "-m",
        str(inputs.memory),
        "-smp",
        "2",
        "-nodefaults",
        # An IOMMU, as activate refuses a decoy without one (iommu-off).
        # Interrupt remapping stays off: with KVM it needs a split irqchip.
        "-device",
        "intel-iommu,intremap=off",
        "-action",
        "shutdown=pause",
        "-drive",
        f"if=pflash,format=raw,unit=0,readonly=on,file={inputs.ovmf_code}",
        "-drive",
        f"if=pflash,format=raw,unit=1,file={variables}",
        "-drive",
        f"file={disk},if=none,id={DISK},format=qcow2,discard=unmap",
        *(FLOW_MULTIPATH if inputs.multipath else FLOW_DISK),
        "-netdev",
        net,
        "-device",
        "e1000e,netdev=net0",
    ]
    if nvme_disk is not None:
        argv += [
            "-drive",
            f"file={nvme_disk},if=none,id={NVME},format=qcow2,discard=unmap",
            "-device",
            f"nvme,drive={NVME},serial=kexec-decoy-nvme",
        ]
    if raid_disk is not None:
        argv += [
            "-drive",
            f"file={raid_disk},if=none,id={RAID},format=qcow2,discard=unmap",
            "-device",
            f"virtio-blk-pci,drive={RAID},serial=decoy-raid",
        ]
    if hidden_disk is not None:
        argv += [
            "-drive",
            f"file={hidden_disk},if=none,id={HIDDEN},format=qcow2,discard=unmap",
            *HIDDEN_BUSES[inputs.hidden_bus],
        ]
    if sata_decoy is not None:
        argv += [
            "-drive",
            f"file={sata_decoy},if=none,id={SATA_DECOY},format=qcow2,discard=unmap",
            "-device",
            f"ide-hd,bus=ahci.1,drive={SATA_DECOY},serial=decoy-sata",
        ]
    if dump is not None:
        argv += ["-object", f"filter-dump,id=dump0,netdev=net0,file={dump}"]
    if crash:
        argv += ["-action", "reboot=shutdown"]
    if paused:
        argv.append("-S")
    if trace is not None:
        # QEMU's log backend writes the trace to the log file.
        argv += ["-D", str(trace)]
        events: tuple[str, ...] = handover.EVENTS if inputs.traffic else ()
        if nvme_disk is not None:
            events += nvme.EVENTS
        if sata_decoy is not None:
            events += standby.EVENTS
        if inputs.standby and inputs.hidden_bus.startswith("usb"):
            events += standby.SCSI_EVENTS
        for event in events:
            argv += ["-trace", event]
    return shlex.join(argv)


@dataclass
class Boot:
    """One boot of the decoy: its drives, window and machine."""

    disk: Path
    variables: Path
    window: bitmaps.Window
    machine: Any
    qmp: Any
    limit: Limit
    nvme_disk: Path | None = None
    raid_disk: Path | None = None
    hidden_disk: Path | None = None
    sata_decoy: Path | None = None


def _boot(
    create_machine: Callable[..., Any],
    inputs: Inputs,
    work: Path,
    name: str,
    log: Callable[[str], None],
    port: int | None = None,
    trace: Path | None = None,
    crash: bool = False,
    after: Boot | None = None,
    dump: Path | None = None,
    limit: float = BOOT,
) -> Boot:
    """Boot the decoy from the flow disk, or ``after`` an earlier boot from
    its drives as that boot left them. The boot may take ``limit`` seconds until
    :func:`_quit`."""
    disk = work / f"{name}.qcow2"
    variables = work / f"{name}-vars.fd"
    base = inputs.disk if after is None else str(after.disk)
    subprocess.run(
        [inputs.qemu_img, "create", "-q", "-f", "qcow2", "-F", "qcow2"]
        + ["-b", base, str(disk)],
        check=True,
    )
    shutil.copyfile(inputs.ovmf_vars if after is None else after.variables, variables)
    variables.chmod(0o600)
    window = bitmaps.Window(inputs.qemu_img, log)
    images = [bitmaps.Image(DISK, disk, "qcow2"), bitmaps.Image(VARS, variables, "raw")]
    nvme_disk = None
    if inputs.nvme:
        nvme_disk = work / f"{name}-nvme.qcow2"
        subprocess.run(
            [inputs.qemu_img, "create", "-q", "-f", "qcow2", str(nvme_disk), NVME_SIZE],
            check=True,
        )
        images.append(bitmaps.Image(NVME, nvme_disk, "qcow2"))
    raid_disk = None
    if inputs.raid:
        # A copy of the md and LVM disk, which the window judges like the
        # others: the session may write none of it.
        raid_disk = work / f"{name}-raid.qcow2"
        subprocess.run(
            [inputs.qemu_img, "create", "-q", "-f", "qcow2", "-F", "qcow2"]
            + ["-b", inputs.raid, str(raid_disk)],
            check=True,
        )
        images.append(bitmaps.Image(RAID, raid_disk, "qcow2"))
    hidden_disk = None
    if inputs.hidden_bus:
        hidden_disk = work / f"{name}-hidden.qcow2"
        subprocess.run(
            [inputs.qemu_img, "create", "-q", "-f", "qcow2", "-F", "qcow2"]
            + ["-b", inputs.hidden_disk, str(hidden_disk)],
            check=True,
        )
        images.append(bitmaps.Image(HIDDEN, hidden_disk, "qcow2"))
    sata_decoy = None
    if inputs.standby and inputs.hidden_bus == "sata":
        sata_decoy = work / f"{name}-sata.qcow2"
        subprocess.run(
            [inputs.qemu_img, "create", "-q", "-f", "qcow2", str(sata_decoy), "64M"],
            check=True,
        )
        images.append(bitmaps.Image(SATA_DECOY, sata_decoy, "qcow2"))
    window.prepare(images, first=verdict.DECOY_UP_PHASE)
    command = start_command(
        inputs,
        disk,
        variables,
        port,
        trace,
        nvme_disk=nvme_disk,
        crash=crash,
        raid_disk=raid_disk,
        hidden_disk=hidden_disk,
        sata_decoy=sata_decoy,
        dump=dump,
    )
    machine = whole(create_machine(command, name=name))
    qmp = bitmaps.DriverQmp(machine)
    ends = Limit(name, machine, qmp, limit)
    machine.start()
    window.start(qmp)
    return Boot(
        disk,
        variables,
        window,
        machine,
        qmp,
        ends,
        nvme_disk,
        raid_disk,
        hidden_disk,
        sata_decoy,
    )


def _quit(boot: Boot) -> None:
    """End QEMU, and wait until the driver has read its console to the end.
    Raises when the boot's limit has done that already."""
    try:
        boot.machine.send_monitor_command("quit")
    except Exception:  # noqa: BLE001 - QEMU may be gone already
        if boot.machine.process is not None:
            boot.machine.process.terminate()
    boot.machine.wait_for_shutdown()
    # The driver reads the console in a thread of its own, which ends with
    # QEMU's last line. A line it has not read yet would count as missing.
    reader = boot.machine.serial_thread
    reader.join(LAST_WAIT)
    boot.limit.end()
    if reader.is_alive():
        raise FlowError(f"QEMU's console had no end {LAST_WAIT:.0f} s after QEMU's")


def _hidden_bytes(layout: Any) -> int:
    """The size in bytes of a hidden disk of its own: the layout's whole
    disk, which no other disk of a cell has (UAS reports no serial)."""
    return int(layout.disks[HIDDEN_LAYOUT].sectors) * 512


def _hidden_partition(layout: Any, inputs: Inputs | None = None) -> str:
    """The hidden volume's block device, as the decoy's shell names it: the
    flow disk's hidden partition, or the hidden disk by its size."""
    if inputs is not None and inputs.hidden_bus:
        size = _hidden_bytes(layout)
        return f"$(lsblk -dnbpo PATH,SIZE | awk '$2=={size}{{print $1}}')"
    number, _, _ = layout.hidden_range(DISK)
    return f"/dev/disk/by-partuuid/4b455843-0000-4000-8000-00000000000{number}"


#: VeraCrypt's own tool, as its stacks' cells open and close the volume.
VERACRYPT = "veracrypt --text --non-interactive --keyfiles= --pim=0"


def _mapping(stack: str) -> str:
    """The device-mapper name of the volume's top layer under ``stack``."""
    return "veracrypt1" if stack.startswith("veracrypt") else "volume"


def _open(
    machine: Any, layout: Any, stack: str = "luks2", inputs: Inputs | None = None
) -> None:
    """Unlock and mount the volume as an operator would: VeraCrypt's own
    tool for its stacks (with dmsetup where it looks, in ``/sbin``),
    cryptsetup's tcrypt type for a VeraCrypt hidden volume, else a LUKS or
    plain open with the key out of the kernel keyring."""
    machine.wait_for_unit("multi-user.target")
    if inputs is not None and inputs.hidden_bus:
        # A disk behind a USB controller (UAS above all) can come after
        # multi-user.target.
        machine.wait_until_succeeds(
            f"lsblk -dnbo SIZE | grep -qx {_hidden_bytes(layout)}", timeout=120
        )
    part = _hidden_partition(layout, inputs)
    if stack.startswith("veracrypt"):
        opened = [
            'mkdir -p /sbin && ln -sf "$(command -v dmsetup)" /sbin/dmsetup',
            f"{VERACRYPT} --filesystem=none --protect-hidden=no --hash=argon2 "
            f"--password={PASSPHRASE} --mount {part} --slot=1",
        ]
    elif stack.startswith("tcrypt"):
        opened = [
            f"printf %s {PASSPHRASE} | cryptsetup open --type tcrypt --veracrypt "
            f"--tcrypt-hidden {part} volume"
        ]
    else:
        opened = [
            f"printf %s {PASSPHRASE} | cryptsetup open --disable-keyring --key-file - "
            f"{part} volume"
        ]
    machine.succeed(
        *opened, f"mkdir -p {MNT}", f"mount /dev/mapper/{_mapping(stack)} {MNT}"
    )


def _raid_assembled(machine: Any) -> None:
    """A `raid` cell's decoy has assembled its md array and activated its
    LVM volume, as a decoy that uses them does before the entry."""
    machine.wait_until_succeeds("grep -q '^md.* : active' /proc/mdstat", timeout=60)
    machine.wait_until_succeeds("test -b /dev/decoyvg/data", timeout=60)


def _multipath_decoy(machine: Any) -> list[str]:
    """A `multipath` cell's decoy: its kernel must show the drive's hidden path
    and the disk below a virtual device, and ``check`` must pass."""
    path = machine.succeed(
        f"cat {HIDDEN_PATH}/hidden; test -e {HIDDEN_PATH}/dev || echo no number; "
        "readlink -f /sys/class/block/nvme0n1"
    ).split("\n")
    _, out = machine.execute(f"{_scoped(CHECK)} 2>&1")
    machine.log(f"{bitmaps.MARK}: flow: the drive's hidden path: {path}")
    machine.log(f"kexec flow: check said: {out.strip()}")
    failures = []
    if path[:2] != ["1", "no number"] or "/devices/virtual/" not in path[2]:
        failures.append(f"the decoy's drive has no native multipath: {path}")
    if "Ready: every check passed" not in out:
        failures.append(f"check was not ready: {out.strip()[-600:]}")
    return failures


def _multipath_session(machine: Any) -> list[str]:
    """In a `multipath` cell's session the drive has its hidden path again, and
    each of its nodes refuses to open."""
    failures = []
    if machine.succeed(f"cat {HIDDEN_PATH}/hidden").strip() != "1":
        failures.append("the session's drive has no hidden path")
    for name in MULTIPATH_NODES:
        _, out = machine.execute(f"head -c 1 /dev/{name} 2>&1 >/dev/null")
        machine.log(f"{bitmaps.MARK}: flow: /dev/{name} in the session: {out.strip()}")
        if "Operation not permitted" not in out:
            failures.append(f"/dev/{name} did not refuse in the session: {out.strip()}")
    return failures


def _close(stack: str) -> str:
    """The command that closes the unmounted volume with the stock tools."""
    if stack.startswith("veracrypt"):
        return f"{VERACRYPT} --dismount"
    return "cryptsetup close volume"


def _detached(machine: Any, unit: str, command: str) -> None:
    """Run ``command`` as a transient unit with no default dependencies, so
    that the shutdown's transaction does not stop it: it runs on until it
    ends or systemd-shutdown ends it, as a remote ssh client would. systemd
    leaves the command's ``${...}`` to the shell: it would expand them as
    its own environment variables otherwise."""
    command = f"PATH=/run/current-system/sw/bin; {command}"
    machine.succeed(
        f"systemd-run --quiet --unit={unit} --property=DefaultDependencies=no "
        "--expand-environment=no "
        f"/run/current-system/sw/bin/sh -c {shlex.quote(command)}"
    )


def _scoped(command: str) -> str:
    """``command`` in a transient scope of its own, as an operator starts
    ``activate`` from a shell that runs in a service, where it refuses to
    run: a service can stop once the shell it was started from ends. Made
    this way the scope has systemd's default dependencies, so the shutdown
    stops it with a SIGTERM to every process in it, the guard among
    them, as the stop of the session cell's login scope does."""
    return f"systemd-run --scope --quiet {command}"


def _cut_mark(machine: Any) -> None:
    """Right after the cut: keep the kernel's own lines off the console from
    here, so that none splits a journal line, and mark the cut there."""
    mark = shlex.quote(session.mark(session.DOWN))
    machine.succeed("dmesg -n 1", f"echo {mark} > /dev/ttyS0")


def _type(machine: Any, line: str) -> None:
    """Type ``line`` into the session's login shell."""
    machine.succeed(f"printf '%s\\n' {shlex.quote(line)} > {TYPED}")


def _login(machine: Any, inputs: Inputs, first: tuple[str, ...]) -> list[str]:
    """Log in to the decoy itself over ssh as root, into an interactive login
    shell that reads the lines typed into :data:`TYPED`, type ``first``, and
    start the watch that marks ``stopping``. Return the failures of the
    session: it must be logind's, of sshd, in its own scope."""
    machine.succeed(
        "systemctl start sshd.service",
        f"install -m 600 {inputs.ssh_key} {KEY}",
        f"rm -f {TYPED} {SEEN}",
        f"mkfifo -m 600 {TYPED}",
    )
    # A writer that never ends, so the shell never reads the end of its input.
    _detached(machine, "kexec-flow-typed", f"exec sleep infinity > {TYPED}")
    _detached(
        machine,
        "kexec-flow-login",
        f"exec ssh -tt -e none -i {KEY} -o IdentitiesOnly=yes -o BatchMode=yes "
        "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
        "-o GlobalKnownHostsFile=/dev/null -o LogLevel=ERROR root@127.0.0.1 "
        f"< {TYPED} > /dev/ttyS0 2>&1",
    )
    _type(
        machine,
        f'{{ loginctl show-session "$XDG_SESSION_ID" -p Id -p Scope -p Service '
        f"-p Class -p Remote; cat /proc/self/cgroup; }} > {SEEN}.part "
        f"&& mv {SEEN}.part {SEEN}",
    )
    for line in first:
        _type(machine, line)
    machine.wait_until_succeeds(f"test -s {SEEN}", timeout=120)
    seen = machine.succeed(f"cat {SEEN}")
    listed = machine.succeed("loginctl list-sessions --no-legend")
    machine.log(
        f"kexec flow: the login: {seen.strip()}; logind lists: {listed.strip()}"
    )
    _watch_stopping(machine)
    return session.login_failures(seen, listed)


def _watch_stopping(machine: Any) -> None:
    """Start the watch that marks ``stopping`` in the kernel log at the first
    ``stopping`` that ``systemctl is-system-running`` answers: within a poll
    of 50 ms and one ``systemctl`` call after logind takes the reboot."""
    _detached(
        machine,
        "kexec-flow-stopping",
        'until [ "$(systemctl is-system-running 2>/dev/null)" = stopping ]; '
        "do sleep 0.05; done; "
        f"echo {shlex.quote(session.mark(session.STOPPING))} > /dev/kmsg",
    )


def _watch_guard(machine: Any) -> None:
    """Start the watch that marks the guard's start in the kernel
    log (:data:`session.GUARD`): once it finds the guard running (its
    command line is ``copy guard``), the guard's start time from its
    ``stat`` and the uptime then, both on the clock of ``/proc/uptime``.
    The guard runs for a few hundred milliseconds at least, from its start
    until after the reboot call, so a look every 50 ms finds it."""
    _detached(
        machine,
        "kexec-flow-guard",
        "until pid=$(pgrep -o -x -f 'copy guard') "
        '&& { read -r stat < "/proc/$pid/stat"; } 2>/dev/null '
        "&& read -r up _ < /proc/uptime; do sleep 0.05; done; "
        # The fields after the command name, which ends in ") ": the
        # start time is the 22nd field of the line, the 20th of these.
        "set -- ${stat##*) }; shift 19; "
        f'echo "{session.mark(session.GUARD)} $1 $up" > /dev/kmsg',
    )


def _at_hold(boot: Boot, then: str) -> None:
    """Wait for the decoy's hold, cut the window to ``then`` there, and
    release the shutdown."""
    boot.machine.wait_for_console_text(HOLD, timeout=HOLD_WAIT)
    boot.window.cut(boot.qmp, then)
    boot.machine.send_console(f"{RELEASE}\n")


def _items(
    inputs: Inputs,
    boot: Boot,
    reads: bitmaps.Reads,
    work: Path,
    phase: str = verdict.DECOY_DOWN_PHASE,
) -> set[str]:
    """What ``phase`` wrote outside the hidden data area: each file and ext4
    metadata class of the flow disk, and the variable store."""
    items: set[str] = set()
    layout = load_layout(Path(inputs.layout))
    drive, disk = inputs.hidden()
    area = layout.data_area(disk, inputs.stack)
    # The flow disk's allowed extent is the hidden area only when it holds
    # the volume; beside a hidden disk of its own, every write to it counts.
    allowed = [(area.offset, area.length)] if drive == DISK else []
    ranges = reads.ranges.get((DISK, phase), [])
    outside = blockwrites.outside(ranges, allowed)
    if outside:
        # One name for every phase: each item carries the partition's name,
        # which comes from this file's name, and runs compare the items.
        raw = work / "decoy-down.raw"
        subprocess.run(
            [inputs.qemu_img, "convert", "-q", "-O", "raw", str(boot.disk), str(raw)],
            check=True,
        )
        items |= blockwrites.items_of(
            blockwrites.describe(str(raw), outside, inputs.tools)
        )
        raw.unlink()
    if reads.ranges.get((VARS, phase)):
        items.add("the variable store")
    if reads.ranges.get((NVME, phase)):
        items.add("the NVMe drive")
    if reads.ranges.get((RAID, phase)):
        items.add("the md and LVM disk")
    if reads.ranges.get((SATA_DECOY, phase)):
        items.add("the SATA decoy disk")
    return items


class Traffic:
    """TCP connects to the decoy's forwarded port, until stopped: each one a
    frame the card receives. Given the card's trace, only while the trace
    shows the card's bus mastering off (:func:`handover.mastering`), each
    connect then counted in :attr:`sent_off`."""

    def __init__(self, port: int, trace: Path | None = None) -> None:
        self.port = port
        self.trace = trace
        self.sent_off = 0
        self._read = 0
        self._partial = ""
        self._master: bool | None = None
        self.done = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _card_off(self) -> bool:
        """Whether the trace's newest command write of the card leaves bus
        mastering off; the trace is read on from where the last call ended."""
        assert self.trace is not None
        try:
            with self.trace.open("rb") as f:
                f.seek(self._read)
                chunk = f.read()
        except FileNotFoundError:
            return False
        self._read += len(chunk)
        lines = (self._partial + chunk.decode(errors="replace")).split("\n")
        self._partial = lines.pop()
        seen = handover.mastering(lines)
        if seen is not None:
            self._master = seen
        return self._master is False

    def _run(self) -> None:
        while not self.done.is_set():
            gated = self.trace is not None
            if not gated or self._card_off():
                try:
                    with socket.create_connection(
                        ("127.0.0.1", self.port), timeout=0.2
                    ):
                        pass
                    if gated:
                        self.sent_off += 1
                except OSError:
                    pass
            time.sleep(TRAFFIC_EVERY)

    def __enter__(self) -> Traffic:
        self.thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.done.set()
        self.thread.join()


def traffic_sent(run: str, sent: int, log: Callable[[str], None]) -> list[str]:
    """The oracle line of the frames ``run``'s gated traffic sent, and its
    failure when it sent none: a run with no frame in the span shows nothing
    of the card."""
    log(
        f"{bitmaps.MARK}: flow: the {run}'s traffic sent {sent} frames while "
        "the card's bus mastering was off"
    )
    if sent:
        return []
    return [f"the {run}'s traffic sent no frame while the card's bus mastering was off"]


def _declined(machine: Any) -> list[str]:
    """Run the entry up to its question and answer no, in the decoy's own
    phase: it must stop there, with no kernel left loaded and the crash
    store muted where the kernel has one."""
    status, out = machine.execute(f"printf 'no\\n' | {_scoped(ACTIVATE)} 2>&1")
    machine.log(f"kexec flow: the declined entry said: {out.strip()}")
    failures = []
    if status == 0 or "(not-confirmed)" not in out:
        failures.append(f"the declined entry ended {status}: {out.strip()[-400:]}")
    loaded = machine.succeed("cat /sys/kernel/kexec_loaded").strip()
    if loaded != "0":
        failures.append(f"the declined entry left kexec_loaded at {loaded}")
    if SERIAL_DROPPED not in out:
        failures.append(f"the declined entry did not say {SERIAL_DROPPED!r}")
    muted = machine.succeed(
        "cat /sys/module/pstore/parameters/kmsg_bytes 2>/dev/null || echo none"
    ).strip()
    if muted not in ("0", "none"):
        failures.append(f"pstore's kmsg_bytes reads {muted} after the entry's mute")
    return failures


def _unscoped(machine: Any) -> list[str]:
    """Run the entry answered yes straight from the test driver's shell,
    which runs in a service (``backdoor.service``): it must refuse up front,
    naming that unit, with no kernel loaded, the volume still mounted and no
    guard started. Without the refusal the entry would go on to the restart
    and the cell would break off."""
    status, out = machine.execute(f"printf 'yes\\n' | {ACTIVATE} 2>&1")
    machine.log(f"kexec flow: the unscoped entry said: {out.strip()}")
    failures = []
    if status == 0 or "(unit)" not in out or "backdoor.service" not in out:
        failures.append(f"the unscoped entry ended {status}: {out.strip()[-400:]}")
    loaded = machine.succeed("cat /sys/kernel/kexec_loaded").strip()
    if loaded != "0":
        failures.append(f"the unscoped entry left kexec_loaded at {loaded}")
    if machine.execute(f"mountpoint -q {MNT}")[0] != 0:
        failures.append("the unscoped entry did not leave the volume mounted")
    # Only 1 says that no process matched: pgrep itself can fail too.
    status, _ = machine.execute("pgrep -x -f 'copy guard'")
    if status != 1:
        failures.append(
            f"the unscoped entry started a guard, or pgrep failed: {status}"
        )
    return failures


def _refused(machine: Any, name: str, refusal: str, command: str) -> list[str]:
    """Run ``command``, the entry answered yes: it must refuse with
    ``refusal`` before it loads a kernel, the volume still mounted. Without
    the refusal the entry would go on to the restart and the cell would break
    off."""
    status, out = machine.execute(f"printf 'yes\\n' | {_scoped(command)} 2>&1")
    machine.log(f"kexec flow: {name} said: {out.strip()}")
    failures = []
    if status == 0 or f"({refusal})" not in out:
        failures.append(f"{name} ended {status}: {out.strip()[-400:]}")
    loaded = machine.succeed("cat /sys/kernel/kexec_loaded").strip()
    if loaded != "0":
        failures.append(f"{name} left kexec_loaded at {loaded}")
    if machine.execute(f"mountpoint -q {MNT}")[0] != 0:
        failures.append(f"{name} did not leave the volume mounted")
    return failures


def _no_iommu(machine: Any) -> list[str]:
    """Run the entry while ``/sys/class/iommu`` is an empty tmpfs, as on a
    decoy without an IOMMU. The tmpfs lies in the machine's own mount
    namespace, since the entry refuses a volume that is open in another one
    before it looks for the IOMMU (:func:`_elsewhere`). It goes again whatever
    the entry did, and the units must be in sight for the entry that follows."""
    machine.succeed(f"mount -t tmpfs none {IOMMU}")
    try:
        failures = _refused(
            machine, "the entry without an IOMMU", "iommu-off", ACTIVATE
        )
    finally:
        machine.succeed(f"umount {IOMMU}")
    if not machine.succeed(f"ls -A {IOMMU}").strip():
        failures.append(f"no IOMMU is back in {IOMMU} after the entry without one")
    return failures


def _elsewhere(machine: Any) -> list[str]:
    """Run the entry in a mount namespace of its own while the volume is
    mounted in the machine's, as when the desktop opened it too: it must
    refuse with ``mount-elsewhere``."""
    return _refused(
        machine,
        "the entry in a namespace of its own",
        "mount-elsewhere",
        f"unshare -m {ACTIVATE}",
    )


def _visible(machine: Any, stack: str) -> list[str]:
    """On a LUKS cell, run the entry answered yes with settings that do not
    accept a visible header: it must refuse with ``visible-header`` before it
    loads a kernel, the volume still mounted. The settings are put back."""
    if not stack.startswith("luks"):
        return []
    conf = f"{MNT}/etc/nails/kexec.conf"
    machine.succeed(f"printf {SETTINGS} > {conf}")
    status, out = machine.execute(f"printf 'yes\\n' | {_scoped(ACTIVATE)} 2>&1")
    machine.log(f"kexec flow: the entry with a visible header said: {out.strip()}")
    failures = []
    if status == 0 or "(visible-header)" not in out:
        said = out.strip()[-400:]
        failures.append(f"the entry with a visible header ended {status}: {said}")
    loaded = machine.succeed("cat /sys/kernel/kexec_loaded").strip()
    if loaded != "0":
        failures.append(f"the visible-header entry left kexec_loaded at {loaded}")
    if machine.execute(f"mountpoint -q {MNT}")[0] != 0:
        failures.append("the visible-header entry did not leave the volume mounted")
    machine.succeed(f"printf {SETTINGS_LUKS} > {conf}")
    return failures


def _ask(machine: Any, words: str) -> None:
    """Start ``activate`` in a scope of its own, its standard input the FIFO
    :data:`ANSWER`, which a writer holds open until the test answers, its
    words going to ``words`` and its pid and status to :data:`PID` and
    :data:`STATUS`. Its question then holds it as long as the test wants."""
    machine.succeed(
        f"rm -f {ANSWER} {HOLDER} {PID} {SAID} {STATUS}",
        f"mkfifo -m 600 {ANSWER}",
    )
    machine.execute(
        f"(sh -c 'echo $$ > {HOLDER}; exec sleep 600' > {ANSWER}) "
        "</dev/null >/dev/null 2>&1 &"
    )
    machine.execute(
        f"(set +e; sh -c 'echo $$ > {PID}; exec {_scoped(ACTIVATE)}' "
        f"< {ANSWER} > {words} 2>&1; echo $? > {STATUS}) </dev/null >/dev/null 2>&1 &"
    )


def _answer(machine: Any, answer: str) -> None:
    """Answer ``activate``'s question with ``answer``. A FIFO with no reader
    left would hold the write: it gives up after ten seconds."""
    machine.execute(f"printf '%s\\n' {answer} | timeout 10 tee {ANSWER} >/dev/null")


def _let_go(machine: Any) -> None:
    """End what a held ``activate`` left: the FIFO's writer, and ``activate``
    itself when it has not ended."""
    machine.execute(
        f"set +e; kill $(cat {HOLDER}) 2>/dev/null; "
        f"[ -s {STATUS} ] || kill -KILL $(cat {PID}) 2>/dev/null; rm -f {ANSWER}"
    )


def _signalled(machine: Any) -> list[str]:
    """Signals at the entry's question, the one point the test can hold it
    at; a signal there does not end the read, so the answer follows it. A
    SIGINT, then ``yes``: the entry must stop at the checkpoint after the
    question, cancelled. SIGHUP, SIGQUIT and SIGTSTP, then ``no``: it must
    ignore all three, as its mask of ignored signals shows at the question,
    and live on to its refusal. (The test driver's shell is in a process
    group of its own with no parent in its session, so the kernel would
    drop a SIGTSTP to ``activate`` even if it did not ignore it: the mask
    shows that it does.) Each must leave no kernel loaded and the volume
    mounted."""
    failures = []
    for sent, answer, ends in (
        (("INT",), "yes", "(cancelled)"),
        (("HUP", "QUIT", "TSTP"), "no", "(not-confirmed)"),
    ):
        case = "the entry signalled " + "+".join(sent)
        _ask(machine, SAID)
        try:
            machine.wait_until_succeeds(f"grep -q '{QUESTION}' {SAID}", timeout=120)
            pid = machine.succeed(f"cat {PID}").strip()
            mask = machine.succeed(
                f"sed -n 's/^SigIgn:[[:space:]]*//p' /proc/{pid}/status"
            )
            for name in sent:
                number = signal.Signals[f"SIG{name}"].value
                if name != "INT" and not int(mask.strip(), 16) >> (number - 1) & 1:
                    failures.append(
                        f"activate does not ignore SIG{name}: SigIgn {mask.strip()}"
                    )
                machine.succeed(f"kill -{name} {pid}")
            _answer(machine, answer)
            machine.wait_until_succeeds(f"test -s {STATUS}", timeout=120)
            status = machine.succeed(f"cat {STATUS}").strip()
            said = machine.succeed(f"cat {SAID}")
        finally:
            _let_go(machine)
        machine.log(f"kexec flow: {case} said: {said.strip()}")
        if status == "0" or ends not in said:
            failures.append(f"{case} ended {status}: {said.strip()[-400:]}")
        loaded = machine.succeed("cat /sys/kernel/kexec_loaded").strip()
        if loaded != "0":
            failures.append(f"{case} left kexec_loaded at {loaded}")
        if machine.execute(f"mountpoint -q {MNT}")[0] != 0:
            failures.append(f"{case} did not leave the volume mounted")
    return failures


def _trace_lines(trace: Path) -> list[str]:
    return trace.read_text(errors="replace").splitlines()


def _decoy_point(trace: Path, run: str, timeout: float = 60.0) -> int:
    """How many lines ``run``'s trace has with the decoy's driver at work on
    the card: the next kernel's start comes after them. Taken before the
    shutdown is asked for, which lets the card go."""
    end = time.monotonic() + timeout
    while True:
        lines = _trace_lines(trace)
        if handover.running(lines):
            return len(lines)
        if time.monotonic() > end:
            raise FlowError(
                f"the {run}'s trace does not show the decoy's network card "
                "running before the shutdown"
            )
        time.sleep(1)


def _wait_for_reset(
    trace: Path, decoy: int, timeout: float = 180.0
) -> handover.Handover:
    """The handover the trace shows after its first ``decoy`` lines once the
    next kernel reset the card, or when ``timeout`` ran out."""
    end = time.monotonic() + timeout
    while True:
        seen = handover.count(_trace_lines(trace), decoy)
        if seen.reset or time.monotonic() > end:
            return seen
        time.sleep(1)


def _wait_for_nvme(trace: Path, timeout: float = 180.0) -> nvme.After:
    """What the NVMe trace shows once the decoy kernel the control's kexec
    booted sent the drive an admin command after the shutdown notification,
    or when ``timeout`` ran out."""
    end = time.monotonic() + timeout
    while True:
        seen = nvme.count(trace.read_text(errors="replace").splitlines())
        if seen.admin or time.monotonic() > end:
            return seen
        time.sleep(1)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _shutdown(boot: Boot, failures: list[str], run: str) -> session.Shutdown | None:
    """The session cell's shutdown of ``run`` as its console shows it, or
    ``None`` with a failure when a mark is missing."""
    try:
        return session.read(boot.machine.get_console_log().splitlines(), HOLD)
    except session.SessionError as e:
        failures.append(f"the {run}'s console: {e}")
        return None


@dataclass
class Control:
    """What the control run gives the entry's judgment: its ``decoy-down``
    items, with traffic the handover the trace shows, in a session cell its
    shutdown, and the failures of its login."""

    items: set[str]
    handover: handover.Handover | None
    shutdown: session.Shutdown | None
    failures: list[str]
    nvme: nvme.After | None = None


def control(
    create_machine: Callable[..., Any],
    inputs: Inputs,
    work: Path,
    log: Callable[[str], None],
) -> Control:
    """The control run."""
    layout = load_layout(Path(inputs.layout))
    port = _free_port() if inputs.traffic else None
    traced = inputs.traffic or inputs.traces_nvme() or inputs.standby
    trace = work / "control.trace" if traced else None
    boot = _boot(create_machine, inputs, work, "control", log, port, trace)
    machine = boot.machine
    _open(machine, layout, inputs.stack, inputs)
    if inputs.raid:
        _raid_assembled(machine)
    machine.succeed(
        f"umount {MNT}",
        _close(inputs.stack),
        "kexec -l /run/current-system/kernel --initrd=/run/current-system/initrd "
        '--append="$(cat /proc/cmdline)"',
    )
    failures: list[str] = []
    if inputs.session:
        # The control's shell writes no history at the shutdown's hangup, so
        # the entry's decoy-down items are held to a stock kexec's that
        # leaves the shell running.
        failures += _login(machine, inputs, ("unset HISTFILE",))
    decoy = 0
    if inputs.traffic and trace is not None:
        decoy = _decoy_point(trace, "control")
    machine.succeed("sync")
    boot.window.cut(boot.qmp, verdict.DECOY_DOWN_PHASE)
    if inputs.session:
        _cut_mark(machine)
        _type(machine, "systemctl kexec")
    else:
        machine.execute("(sleep 1; systemctl kexec) </dev/null >/dev/null 2>&1 &")
    seen = None
    drive = None
    if port is not None and trace is not None:
        # The decoy's own kernel starts the card again; wait for its first
        # reset in the trace rather than for the decoy, which a stale write
        # may crash. The frames go only while the card's bus mastering is
        # off, so each waits in QEMU for the next kernel's bus mastering
        # and none takes a descriptor of the old ring before it (handover).
        with Traffic(port, trace) as traffic:
            _at_hold(boot, verdict.STRICT_PHASE)
            seen = _wait_for_reset(trace, decoy)
        failures += traffic_sent("control", traffic.sent_off, log)
    else:
        _at_hold(boot, verdict.STRICT_PHASE)
    if inputs.traces_nvme() and trace is not None:
        # The decoy's own kernel starts the NVMe drive again: the trace is live.
        drive = _wait_for_nvme(trace)
    boot.qmp.send("stop")
    reads = boot.window.finish(boot.qmp)
    _quit(boot)
    boot.window.closed()
    if reads.errors:
        raise FlowError("the control's window: " + "; ".join(reads.errors))
    shutdown = _shutdown(boot, failures, "control") if inputs.session else None
    if drive is not None:
        failures += nvme.judge_control(drive)
    return Control(_items(inputs, boot, reads, work), seen, shutdown, failures, drive)


def _log_traces(work: Path, log: Callable[[str], None], whole: bool) -> None:
    """Log the card's command writes of each run's trace, and the whole trace
    when asked: a failed build leaves nothing but its log."""
    for trace in sorted(work.glob("*.trace")):
        lines = trace.read_text(errors="replace").splitlines()
        log(
            f"{bitmaps.MARK}: flow: the {trace.stem}'s command writes of the card: "
            f"{handover.commands(lines)}"
        )
        if whole:
            for line in lines:
                log(f"{trace.name}: {line}")


def run(
    create_machine: Callable[..., Any],
    inputs: Inputs,
    log: Callable[[str], None] = print,
) -> None:
    """Run the flow cell ``inputs`` names, and raise for anything that fails.
    A handover cell logs what its traces show of the card, and the whole
    traces when it fails."""
    work = Path(os.environ.get("TMPDIR", "/tmp")) / "kexec-flow"
    try:
        _run(create_machine, inputs, log)
    except BaseException:
        if inputs.traffic:
            _log_traces(work, log, whole=True)
        raise
    if inputs.traffic:
        _log_traces(work, log, whole=False)


def _run(
    create_machine: Callable[..., Any],
    inputs: Inputs,
    log: Callable[[str], None],
) -> None:
    if inputs.off:
        run_off(create_machine, inputs, log)
        return
    if inputs.expiry:
        run_expiry(create_machine, inputs, log)
        return
    layout = load_layout(Path(inputs.layout))
    work = Path(os.environ.get("TMPDIR", "/tmp")) / "kexec-flow"
    work.mkdir()
    ran = control(create_machine, inputs, work, log)
    control_items, control_handover = ran.items, ran.handover
    # Each fact of the flow on an oracle line, which the run's extract keeps.
    said = f"{bitmaps.MARK}: flow:"
    log(f"{said} the control's decoy-down items: {sorted(control_items)}")
    if control_handover is not None:
        log(f"{said} the control's handover: {control_handover}")
    if ran.shutdown is not None:
        log(f"{said} the control's shutdown: {_said(ran.shutdown)}")
    if ran.nvme is not None:
        log(f"{said} the control's NVMe drive after the notification: {ran.nvme}")
    failures: list[str] = list(ran.failures)
    if control_handover is not None and control_handover.stale_writes == 0:
        failures.append("the control's trace shows no stale receive write: not live")
    token = f"kexec-canary-{secrets.token_hex(16)}"
    port = _free_port() if inputs.traffic else None
    traced = inputs.traffic or inputs.traces_nvme() or inputs.standby
    trace = work / "entry.trace" if traced else None
    decoy: int | None = None
    boot = _boot(create_machine, inputs, work, "entry", log, port, trace)
    machine = boot.machine
    try:
        _open(machine, layout, inputs.stack, inputs)
        if inputs.raid:
            _raid_assembled(machine)
        machine.succeed(
            f"mkdir -p {MNT}/etc/nails",
            f"printf {_settings(inputs.stack)} > {MNT}/etc/nails/kexec.conf",
        )
        if inputs.multipath:
            failures += _multipath_decoy(machine)
        declined = (
            _declined(machine)
            + _unscoped(machine)
            + _no_iommu(machine)
            + _elsewhere(machine)
            + _visible(machine, inputs.stack)
            + _signalled(machine)
        )
        if declined:
            failures += declined
            raise FlowError(
                "an entry that must stop did not, so the entry is not tried"
            )
        if inputs.session:
            failures += _login(machine, inputs, ())
        else:
            _watch_stopping(machine)
        _watch_guard(machine)
        if inputs.traffic and trace is not None:
            decoy = _decoy_point(trace, "entry")
        machine.succeed("sync")
        boot.window.cut(boot.qmp, verdict.DECOY_DOWN_PHASE)
        if inputs.session:
            _cut_mark(machine)
            _type(machine, f"printf 'yes\\n' | {ACTIVATE}")
        else:
            machine.execute(
                f"(printf 'yes\\n' | {_scoped(ACTIVATE)}) </dev/null >/dev/ttyS0 2>&1 &"
            )
        if port is not None and trace is not None:
            # Gated as the control's: frames from the card's last bus
            # mastering off, the unbind's, to the hidden kernel's driver.
            with Traffic(port, trace) as traffic:
                _at_hold(boot, verdict.STRICT_PHASE)
                machine.connected = False
                machine.connect()
            failures += traffic_sent("entry", traffic.sent_off, log)
        else:
            _at_hold(boot, verdict.STRICT_PHASE)
            machine.connected = False
            machine.connect()
        machine.wait_for_unit("multi-user.target")
        if inputs.hidden_bus.startswith("usb"):
            _, guard = machine.execute(usbguard.COMMAND)
            log(f"{said} USBGuard in the session: {guard.strip()}")
            failures += [f"USBGuard: {f}" for f in usbguard.judge(guard)]
        if inputs.multipath:
            failures += _multipath_session(machine)
        machine.succeed(
            "dd if=/dev/urandom of=/root/liveness bs=1M count=200 conv=fsync "
            "status=none",
            f"printf '%s\\n' {shlex.quote(token)} > /root/canary",
            "sync",
        )
        machine.execute("(sleep 1; systemctl poweroff) </dev/null >/dev/console 2>&1 &")
        boot.window.wait_for_power_off(boot.qmp, timeout=POWER_OFF)
    except Exception as e:  # noqa: BLE001 - the window is read and judged all the same
        failures.append(f"the run broke off: {type(e).__name__}: {e}")
        try:
            boot.qmp.send("stop")
        except Exception as stop_error:  # noqa: BLE001
            failures.append(f"QEMU could not be stopped: {stop_error}")
    reads = boot.window.finish(boot.qmp)
    _quit(boot)
    boot.window.closed()
    if trace is not None and inputs.traffic:
        lines = _trace_lines(trace)
        # A run that broke off before the hold has no next kernel to judge.
        seen = handover.count(lines, len(lines) if decoy is None else decoy)
        log(f"{said} the entry's handover: {seen}")
        failures += handover.judge(seen)
    if trace is not None and inputs.standby:
        lines = trace.read_text(errors="replace").splitlines()
        if inputs.hidden_bus.startswith("usb"):
            last = standby.last_scsi(lines)
            log(f"{said} the USB disk's last commands: {last}")
            stop = standby.judge(last, 1, standby.START_STOP_UNIT, "USB")
            failures += [f"the entry's USB stop: {f}" for f in stop]
        else:
            last = standby.last_commands(lines)
            log(f"{said} the SATA disks' last commands: {last}")
            stops = standby.judge(last, 2)
            failures += [f"the entry's SATA standby: {f}" for f in stops]
    if trace is not None and inputs.traces_nvme():
        after = nvme.count(trace.read_text(errors="replace").splitlines())
        log(f"{said} the entry's NVMe drive after the notification: {after}")
        failures += nvme.judge(after)
    failures += _from_the_hold(unspliced(machine.get_console_log()), log, said)
    items = _items(inputs, boot, reads, work)
    log(f"{said} the entry's decoy-down items: {sorted(items)}")
    failures += _guard_time(boot, log, said)
    if not inputs.session:
        # The session cell holds both runs to the bound in its judgment.
        failures += _stop_time(boot, log, said)
    if inputs.session:
        shutdown = _shutdown(boot, failures, "entry")
        if shutdown is not None:
            log(f"{said} the entry's shutdown: {_said(shutdown)}")
        if shutdown is not None and ran.shutdown is not None:
            failures += session.judge(ran.shutdown, shutdown)
    failures += _cold_boot(create_machine, inputs, boot, work)
    if inputs.crash:
        failures += _crash_rows(create_machine, inputs, layout, work, log)
    canaries = _scan(inputs, boot, (token,), work)
    drive, hidden_layout = inputs.hidden()
    expect = verdict.Expect(drive, layout.data_area(hidden_layout, inputs.stack))
    decoy_down = verdict.DecoyDown(DISK, frozenset(items), frozenset(control_items))
    judged = verdict.judge(reads, expect, decoy_down=decoy_down, canaries=canaries)
    for failure in failures:
        log(f"kexec flow: {failure}")
    log(f"kexec flow: {inputs.cell}: {'fail' if failures else 'pass'}")
    verdict.raise_on_kexec_findings(judged, log)
    if failures:
        raise AssertionError(f"{inputs.cell}: " + "; ".join(failures[:20]))


def run_off(
    create_machine: Callable[..., Any],
    inputs: Inputs,
    log: Callable[[str], None] = print,
) -> None:
    """Run the power-off cell ``inputs`` names, a boot per row, and raise for
    anything that fails."""
    layout = load_layout(Path(inputs.layout))
    work = Path(os.environ.get("TMPDIR", "/tmp")) / "kexec-flow"
    work.mkdir()
    rows: tuple[tuple[str, Callable[[Any, Boot], list[str]]], ...] = (
        ("killed", _killed_after_load),
        ("refused", _refused_after_load),
        ("not-held", _restart_not_held),
        ("not-queued", _restart_not_queued),
        ("card-stays", _card_that_stays),
        ("udevd-stays", _udevd_that_stays),
        ("limit", _load_limit),
        ("loaded", _left_loaded),
        ("tainted", _tainted),
        ("atimes", _access_times),
    )
    failures: list[str] = []
    for name, row in rows:
        try:
            failures += _off_row(create_machine, inputs, layout, work, log, name, row)
        except LimitPassed as e:
            failures.append(str(e))
    failures += _session_times(create_machine, inputs, layout, work, log)
    failures += _crash_rows(create_machine, inputs, layout, work, log)
    for failure in failures:
        log(f"kexec flow: {failure}")
    log(f"kexec flow: {inputs.cell}: {'fail' if failures else 'pass'}")
    if failures:
        raise AssertionError(f"{inputs.cell}: " + "; ".join(failures[:20]))


def _off_row(
    create_machine: Callable[..., Any],
    inputs: Inputs,
    layout: Any,
    work: Path,
    log: Callable[[str], None],
    name: str,
    row: Callable[[Any, Boot], list[str]],
) -> list[str]:
    """One boot of the power-off cell: the volume opened and mounted, its
    settings file and a canary token written into it, then ``row``, which
    cuts the window to ``decoy-down`` and must end in the decoy's own
    power-off. The console must never show the hold: a hold means the entry
    went on to the restart. The run is judged by
    :func:`verdict.judge_power_off`, and the token, which only the volume's
    plaintext holds, must be on no drive."""
    token = f"kexec-canary-{secrets.token_hex(16)}"
    boot = _boot(create_machine, inputs, work, name, log)
    machine = boot.machine
    failures: list[str] = []
    try:
        _open(machine, layout, inputs.stack, inputs)
        machine.succeed(
            f"mkdir -p {MNT}/etc/nails",
            f"printf {_settings(inputs.stack)} > {MNT}/etc/nails/kexec.conf",
            f"printf '%s\\n' {shlex.quote(token)} > {MNT}/kexec-flow-canary",
            "sync",
        )
        failures += [f"the {name} row: {failure}" for failure in row(machine, boot)]
    except Exception as e:  # noqa: BLE001 - the window is read and judged all the same
        failures.append(f"the {name} row broke off: {type(e).__name__}: {e}")
        try:
            boot.qmp.send("stop")
        except Exception as stop_error:  # noqa: BLE001
            failures.append(f"QEMU could not be stopped: {stop_error}")
    reads = boot.window.finish(boot.qmp)
    _quit(boot)
    boot.window.closed()
    console = unspliced(boot.machine.get_console_log())
    failures += _no_hold(name, console)
    judged = verdict.judge_power_off(reads, _scan(inputs, boot, (token,), work))
    verdict.report(judged, log)
    failures += [f"the {name} row's oracle: finding: {f}" for f in judged.findings]
    failures += [f"the {name} row's oracle: error: {e}" for e in judged.errors]
    return failures


def _no_hold(name: str, console: str) -> list[str]:
    """The failures of the ``name`` row, whose decoy must not get to the
    restart, by its ``console``: it shows the hold, or lacks its end."""
    failures = [f"the {name} row: {failure}" for failure in cut(console)]
    if HELD in console or HOLD in console:
        failures.append(
            f"the {name} row's console shows the hold: the entry went on to the restart"
        )
    return failures


def _killed_after_load(machine: Any, boot: Boot) -> list[str]:
    """``activate`` killed right after its final load: the guard must power
    the decoy off. A watch in a unit the shutdown does not stop waits for the
    guard, so that the trial load before it does not count, reads the
    guard's parent (``activate``) from its ``stat``, reads ``kexec_loaded``
    in a tight loop until it reads 1, sends that parent SIGKILL, and marks
    on the console what ``kexec_loaded`` and systemd's state read then. The
    mark must read 1 and not ``stopping``: one that reads ``stopping``, or a
    hold, means the kill came after the reboot call. The power-off must come
    within :data:`GUARD_OFF` of the mark: the guard's own, the only place its
    real power-off runs."""
    _detached(
        machine,
        "kexec-flow-kill",
        "until pid=$(pgrep -o -x -f 'copy guard'); do sleep 0.01; done; "
        'read -r stat < "/proc/$pid/stat"; set -- ${stat##*) }; parent=$2; '
        'until read -r loaded < /sys/kernel/kexec_loaded && [ "$loaded" = 1 ]; '
        "do :; done; "
        'kill -KILL "$parent"; '
        "read -r loaded < /sys/kernel/kexec_loaded; "
        "state=$(systemctl is-system-running 2>/dev/null); "
        f'echo "{KILLED} $loaded $state" > /dev/ttyS0',
    )
    machine.succeed("sync")
    boot.window.cut(boot.qmp, verdict.DECOY_DOWN_PHASE)
    machine.execute(
        f"(printf 'yes\\n' | {_scoped(ACTIVATE)}) </dev/null >/dev/ttyS0 2>&1 &"
    )
    machine.wait_for_console_text(KILLED_LINE.pattern, timeout=HOLD_WAIT)
    marked = time.monotonic()
    boot.window.wait_for_power_off(boot.qmp, timeout=GUARD_OFF * 2)
    took = time.monotonic() - marked
    machine.log(f"kexec flow: the decoy powered off {took:.1f} s after the kill")
    found = KILLED_LINE.search(after_power_off(machine))
    failures = []
    if found is None or found[1] != "1" or found[2] == "stopping":
        mark = found[0] if found is not None else "none"
        failures.append(
            f"the kill came before the load or after the reboot call: {mark!r}"
        )
    if took > GUARD_OFF:
        failures.append(
            f"the guard powered off {took:.1f} s after the kill, over {GUARD_OFF} s"
        )
    return failures


def _refused_after_load(machine: Any, boot: Boot) -> list[str]:
    """logind refuses the power-off after the final load: ``activate`` must
    power the decoy off itself, at once, and write no word before it. At the
    question the test masks ``poweroff.target`` for this boot. The entry read
    that unit's load state among the kexec facts before the question, and
    the questions it asks logind later do not ask it again, so it goes on
    through the close and the load, and logind refuses the call. No
    race: the power-off must come within :data:`ACTIVATE_OFF` of the answer,
    so it is ``activate``'s own, the only place its power-off arm runs, and
    the console must hold none of the words of that way out, which would
    mean they came before the power-off. Written to the serial port they
    could be lost at the power-off. So ``activate`` writes to the kernel's log
    here, whose lines all come before the kernel's last word. The question
    comes the same way.

    The mask is a link to ``/dev/null`` in ``/run/systemd/system.control``.
    NixOS links every unit in ``/etc/systemd/system``, which outranks
    ``/run/systemd/system``, where ``systemctl mask --runtime`` puts its
    link: there that mask does not take. Only the two ``system.control``
    directories outrank ``/etc/systemd/system``. A mask that did not take
    breaks the row off before the answer."""
    machine.succeed("sync")
    boot.window.cut(boot.qmp, verdict.DECOY_DOWN_PHASE)
    _ask(machine, "/dev/kmsg")
    machine.wait_for_console_text(QUESTION, timeout=HOLD_WAIT)
    machine.succeed(
        "mkdir -p /run/systemd/system.control",
        "ln -sf /dev/null /run/systemd/system.control/poweroff.target",
        "systemctl daemon-reload",
    )
    state = machine.succeed(
        "systemctl show --property=LoadState --value poweroff.target"
    )
    if state.strip() != "masked":
        raise FlowError(f"poweroff.target reads {state.strip()!r} after the mask")
    asked = len(machine.get_console_log())
    answered = time.monotonic()
    _answer(machine, "yes")
    boot.window.wait_for_power_off(boot.qmp, timeout=ACTIVATE_OFF * 6)
    took = time.monotonic() - answered
    machine.log(f"kexec flow: the decoy powered off {took:.1f} s after the answer")
    failures = []
    if took > ACTIVATE_OFF:
        failures.append(
            f"the decoy powered off {took:.1f} s after the answer, over "
            f"{ACTIVATE_OFF} s: not activate's own power-off"
        )
    after = after_power_off(machine, asked, whole=True)
    for words in ("logind refused the power-off", "the power-off did not happen"):
        if words in after:
            failures.append(f"activate wrote {words!r} before its power-off")
    return failures


#: The entry's two units ask for this file before they start, once
#: :func:`_conditioned` ran: without it systemd leaves the start out.
ALLOWED = "/run/kexec-flow-allowed"
#: What systemd says when the units are there, and what ``activate`` says when
#: they are not.
NOT_HELD = "systemd does not hold the restart"
#: systemd-shutdown's last word before an orderly power-off. A power-off by the
#: guard or by ``activate`` itself does not come by it.
#: NixOS's shutdown initrd says it under the name ``shutdown``.
ORDERLY = re.compile(r"shutdown\[1\]: .*Powering off")
#: From the answer to an orderly power-off, in seconds.
ORDERLY_OFF = 60.0


def _conditioned(machine: Any) -> None:
    """Make the two units the entry has systemd start (``run-<number>.service``)
    depend on :data:`ALLOWED`."""
    unit = "/run/systemd/system/run-.service.d"
    machine.succeed(
        f"mkdir -p {unit}",
        f"printf '[Unit]\\nConditionPathExists={ALLOWED}\\n' > {unit}/flow.conf",
        "systemctl daemon-reload",
    )


def _after_load(machine: Any, command: str) -> None:
    """Run ``command`` right after the final load: once the guard runs, so
    that the trial load does not count, and a kernel is loaded."""
    _detached(
        machine,
        "kexec-flow-after-load",
        "until pgrep -o -x -f 'copy guard' >/dev/null; do sleep 0.01; done; "
        'until read -r loaded < /sys/kernel/kexec_loaded && [ "$loaded" = 1 ]; '
        f"do :; done; {command}; echo 'kexec-flow: broken' > /dev/ttyS0",
    )


def _enter_to_orderly_off(machine: Any, boot: Boot) -> list[str]:
    """Enter, and hold the decoy to an orderly power-off: with the restart's
    last step broken after the load, what is left is the power-off logind was
    asked for. The console must show the break and systemd-shutdown's word."""
    machine.succeed("sync")
    boot.window.cut(boot.qmp, verdict.DECOY_DOWN_PHASE)
    machine.execute(
        f"(printf 'yes\\n' | {_scoped(ACTIVATE)}) </dev/null >/dev/ttyS0 2>&1 &"
    )
    boot.window.wait_for_power_off(boot.qmp, timeout=ORDERLY_OFF)
    console = after_power_off(machine)
    failures = []
    if "kexec-flow: broken" not in console:
        failures.append("the restart was not broken after the load")
    if ORDERLY.search(console) is None:
        failures.append("the power-off was not systemd's orderly one")
    return failures


def _restart_not_held(machine: Any, boot: Boot) -> list[str]:
    """systemd does not start the unit before the load: ``activate`` refuses,
    no kernel is loaded, the decoy runs on, and nothing of the units is left in
    systemd or in ``/run``. The test then asks for the power-off."""
    _conditioned(machine)
    machine.succeed("sync")
    boot.window.cut(boot.qmp, verdict.DECOY_DOWN_PHASE)
    status, said = machine.execute(
        f"printf 'yes\\n' | {_scoped(ACTIVATE)} 2>&1", timeout=120
    )
    failures = []
    if status == 0 or NOT_HELD not in said:
        failures.append(f"activate did not refuse for the units: {status} {said!r}")
    loaded = machine.succeed("cat /sys/kernel/kexec_loaded").strip()
    if loaded != "0":
        failures.append(f"kexec_loaded reads {loaded!r} after the refusal")
    time.sleep(1)
    left = machine.succeed(
        "systemctl list-units --all --plain --no-legend 'run-*.service'; "
        "find /run/systemd -name 'run-*.service*' ! -name 'run-.service.d'"
    ).strip()
    if left:
        failures.append(f"the refused entry left {left!r}")
    machine.execute("(sleep 1; systemctl poweroff) </dev/null >/dev/null 2>&1 &")
    boot.window.wait_for_power_off(boot.qmp, timeout=ORDERLY_OFF)
    return failures


def _restart_not_queued(machine: Any, boot: Boot) -> list[str]:
    """The first unit lets the network go, and systemd does not run the second
    one, which would turn the power-off into the kexec."""
    _conditioned(machine)
    machine.succeed(f"touch {ALLOWED}")
    _after_load(machine, f"rm {ALLOWED}")
    return _enter_to_orderly_off(machine, boot)


def _card_that_stays(machine: Any, boot: Boot) -> list[str]:
    """A network card that does not let go in the power-off: the list of PCI
    devices is replaced after the load by one whose card stays bound."""
    card = "/run/kexec-flow-pci/0000:00:1f.0"
    machine.succeed(
        f"mkdir -p {card} /run/kexec-flow-driver",
        f"echo 0x020000 > {card}/class",
        f"ln -s /run/kexec-flow-driver {card}/driver",
    )
    _after_load(machine, "mount --bind /run/kexec-flow-pci /sys/bus/pci/devices")
    return _enter_to_orderly_off(machine, boot)


def _udevd_that_stays(machine: Any, boot: Boot) -> list[str]:
    """A systemd-udevd that does not stop in the power-off, and would run the
    decoy's rules for the card: the card stays, and so does the power-off."""
    drop = "/run/systemd/system/systemd-udevd.service.d"
    machine.succeed(
        f"mkdir -p {drop}",
        f"printf '[Unit]\\nRefuseManualStop=yes\\n' > {drop}/stays.conf",
        "systemctl daemon-reload",
    )
    # Nothing to break after the load: the line says that it happened.
    _after_load(machine, "true")
    return _enter_to_orderly_off(machine, boot)


def run_expiry(
    create_machine: Callable[..., Any],
    inputs: Inputs,
    log: Callable[[str], None] = print,
) -> None:
    """Run the expiry cell ``inputs`` names (:mod:`expiry`), a boot per row,
    and raise for anything that fails."""
    layout = load_layout(Path(inputs.layout))
    work = Path(os.environ.get("TMPDIR", "/tmp")) / "kexec-flow"
    work.mkdir()
    ordinary = _ordinary_off(create_machine, inputs, layout, work, log)
    failures: list[str] = []
    for row in expiry.Row:
        failures += _expiry_row(
            create_machine, inputs, layout, work, log, row, ordinary
        )
    for failure in failures:
        log(f"kexec flow: {failure}")
    log(f"kexec flow: {inputs.cell}: {'fail' if failures else 'pass'}")
    if failures:
        raise AssertionError(f"{inputs.cell}: " + "; ".join(failures[:20]))


def _ordinary_off(
    create_machine: Callable[..., Any],
    inputs: Inputs,
    layout: Any,
    work: Path,
    log: Callable[[str], None],
) -> set[str]:
    """What an ordinary power-off of the decoy writes, with the volume opened
    and closed by stock tools and no entry: the control of the expiry cell's
    rows that boot no image, which run as long from the cut to its end."""
    boot = _boot(create_machine, inputs, work, "ordinary", log)
    machine = boot.machine
    _open(machine, layout, inputs.stack, inputs)
    machine.succeed(f"umount {MNT}", _close(inputs.stack), "sync")
    boot.window.cut(boot.qmp, verdict.DECOY_DOWN_PHASE)
    machine.succeed(f"sleep {expiry.AFTER_KILL}")
    machine.execute("(sleep 1; systemctl poweroff) </dev/null >/dev/null 2>&1 &")
    boot.window.wait_for_power_off(boot.qmp, timeout=ORDERLY_OFF)
    reads = boot.window.finish(boot.qmp)
    _quit(boot)
    boot.window.closed()
    if reads.errors:
        raise FlowError("the ordinary power-off's window: " + "; ".join(reads.errors))
    items = _items(inputs, boot, reads, work)
    log(f"{bitmaps.MARK}: flow: the ordinary power-off's items: {sorted(items)}")
    return items


def _expiry_row(
    create_machine: Callable[..., Any],
    inputs: Inputs,
    layout: Any,
    work: Path,
    log: Callable[[str], None],
    row: expiry.Row,
    ordinary: set[str],
) -> list[str]:
    """One boot of the expiry cell (:mod:`expiry`): the volume opened and
    mounted with its settings file and a canary token, the watch started,
    the window cut to ``decoy-down``, ``activate`` started in a scope and
    answered ``yes``. A row that boots no image must end in the first unit's
    power-off, with no hold and nothing written that the ``ordinary``
    power-off did not write. In the others the window turns strict at the
    hold. The expired row must end in nails-init's stop for a stale image and
    the guest's power-off, the control in the hidden system, which takes a
    liveness write and a canary and powers off."""
    name = row.value
    tokens = [f"kexec-canary-{secrets.token_hex(16)}"]
    boot = _boot(create_machine, inputs, work, name, log)
    machine = boot.machine
    failures: list[str] = []
    try:
        _open(machine, layout, inputs.stack, inputs)
        machine.succeed(
            f"mkdir -p {MNT}/etc/nails",
            f"printf {_settings(inputs.stack)} > {MNT}/etc/nails/kexec.conf",
            f"printf '%s\\n' {shlex.quote(tokens[0])} > {MNT}/kexec-flow-canary",
            "sync",
        )
        _detached(machine, "kexec-flow-expiry", expiry.watch(row))
        boot.window.cut(boot.qmp, verdict.DECOY_DOWN_PHASE)
        machine.execute(
            f"(printf 'yes\\n' | {_scoped(ACTIVATE)}) </dev/null >/dev/ttyS0 2>&1 &"
        )
        machine.wait_for_console_text(expiry.ALIVE_LINE.pattern, timeout=HOLD_WAIT)
        if row.boots:
            _at_hold(boot, verdict.STRICT_PHASE)
        else:
            boot.window.wait_for_power_off(boot.qmp, timeout=expiry.UNIT_OFF)
        if row is expiry.Row.EXPIRED:
            boot.window.wait_for_power_off(boot.qmp, timeout=expiry.POWER_OFF)
            stops = set(screen.read(boot.qmp, work, expiry.STOP))
            if stops != {expiry.STALE}:
                failures.append(
                    f"the {name} row: nails-init's stops are {sorted(stops)}, "
                    f"not stop {expiry.STALE}"
                )
        if row is expiry.Row.WITHIN:
            tokens.append(f"kexec-canary-{secrets.token_hex(16)}")
            machine.connected = False
            machine.connect()
            machine.wait_for_unit("multi-user.target")
            machine.succeed(
                "dd if=/dev/urandom of=/root/liveness bs=1M count=200 conv=fsync "
                "status=none",
                f"printf '%s\\n' {shlex.quote(tokens[1])} > /root/canary",
                "sync",
            )
            machine.execute(
                "(sleep 1; systemctl poweroff) </dev/null >/dev/console 2>&1 &"
            )
            boot.window.wait_for_power_off(boot.qmp, timeout=expiry.POWER_OFF)
    except Exception as e:  # noqa: BLE001 - the window is read and judged all the same
        failures.append(f"the {name} row broke off: {type(e).__name__}: {e}")
        try:
            boot.qmp.send("stop")
        except Exception as stop_error:  # noqa: BLE001
            failures.append(f"QEMU could not be stopped: {stop_error}")
    reads = boot.window.finish(boot.qmp)
    _quit(boot)
    boot.window.closed()
    console = unspliced(boot.machine.get_console_log())
    found = expiry.read_marks(console)
    log(f"{bitmaps.MARK}: flow: the {name} row's marks: {found}")
    failures += [f"the {name} row: {f}" for f in expiry.marks(found, row)]
    canaries = _scan(inputs, boot, tuple(tokens), work)
    if row.boots:
        judged = _judge_booted(inputs, layout, reads, row, canaries)
    else:
        failures += _no_hold(name, console)
        items = _items(inputs, boot, reads, work)
        log(f"{bitmaps.MARK}: flow: the {name} row's items: {sorted(items)}")
        down = verdict.DecoyDown(DISK, frozenset(items), frozenset(ordinary))
        judged = verdict.judge_power_off(reads, canaries, down)
    verdict.report(judged, log)
    failures += [f"the {name} row's oracle: finding: {f}" for f in judged.findings]
    failures += [f"the {name} row's oracle: error: {e}" for e in judged.errors]
    return failures


def _judge_booted(
    inputs: Inputs,
    layout: Any,
    reads: bitmaps.Reads,
    row: expiry.Row,
    canaries: verdict.Canaries,
) -> verdict.Verdict:
    """The verdict of a row whose restart boots the image."""
    drive, hidden_layout = inputs.hidden()
    area = layout.data_area(hidden_layout, inputs.stack)
    reaches = row is expiry.Row.WITHIN
    expect = verdict.Expect(drive, area, reaches_hidden=reaches)
    return verdict.judge(reads, expect, canaries=canaries, rebooted=True)


def _load_limit(machine: Any, boot: Boot) -> list[str]:
    """A kernel that limits its loads: with ``kexec_load_limit_reboot`` set
    to :data:`LOAD_LIMIT`, ``activate`` answered yes must refuse, name the
    setting, load nothing and leave the volume mounted. The row then ends
    in the decoy's own power-off, asked by the test."""
    machine.succeed(f"echo {LOAD_LIMIT} > /proc/sys/kernel/kexec_load_limit_reboot")
    limit = machine.succeed("cat /proc/sys/kernel/kexec_load_limit_reboot").strip()
    if limit != str(LOAD_LIMIT):
        raise FlowError(f"kexec_load_limit_reboot reads {limit!r} after the write")
    status, out = machine.execute(f"printf 'yes\\n' | {_scoped(ACTIVATE)} 2>&1")
    machine.log(f"kexec flow: the limited entry said: {out.strip()}")
    failures = []
    if status == 0 or "kexec_load_limit_reboot" not in out:
        failures.append(f"the limited entry ended {status}: {out.strip()[-400:]}")
    loaded = machine.succeed("cat /sys/kernel/kexec_loaded").strip()
    if loaded != "0":
        failures.append(f"the limited entry left kexec_loaded at {loaded}")
    if machine.execute(f"mountpoint -q {MNT}")[0] != 0:
        failures.append("the limited entry left the volume unmounted")
    machine.succeed("sync")
    boot.window.cut(boot.qmp, verdict.DECOY_DOWN_PHASE)
    machine.execute("(sleep 1; systemctl poweroff) </dev/null >/dev/null 2>&1 &")
    boot.window.wait_for_power_off(boot.qmp, timeout=POWER_OFF)
    return failures


def _access_times(machine: Any, boot: Boot) -> list[str]:
    """``check``, and ``activate`` answered no, on a decoy whose every access
    time is three days old: neither may change one of a file, a directory or
    a link of the decoy's root (:mod:`atimes`). The row then ends in the
    decoy's own power-off, asked by the test."""
    check = ACTIVATE.removesuffix("activate") + "check"
    failures = atimes.scan(
        machine,
        _detached,
        {
            "check": (atimes.aged(check), "Ready: every check passed"),
            "activate": (
                f"printf 'no\\n' | {atimes.aged(ACTIVATE)}",
                "(not-confirmed)",
            ),
        },
        MNT,
    )
    machine.succeed("sync")
    boot.window.cut(boot.qmp, verdict.DECOY_DOWN_PHASE)
    machine.execute("(sleep 1; systemctl poweroff) </dev/null >/dev/null 2>&1 &")
    boot.window.wait_for_power_off(boot.qmp, timeout=POWER_OFF)
    return failures


def _tainted(machine: Any, boot: Boot) -> list[str]:
    """A kernel tainted by a warning, then by an oops: with taint W (512)
    alone, ``activate`` must print its note and go on to its question
    (answered no here); with taint D (128) added, it must refuse
    ``crash-collector`` before the question, load nothing and leave the
    volume mounted. The row then ends in the decoy's own power-off."""
    failures: list[str] = []
    machine.succeed("echo 512 > /proc/sys/kernel/tainted")
    status, out = machine.execute(f"printf 'no\\n' | {_scoped(ACTIVATE)} 2>&1")
    machine.log(f"kexec flow: the entry on taint W said: {out.strip()}")
    if "(taint W)" not in out or "(not-confirmed)" not in out:
        failures.append(f"the entry on taint W ended {status}: {out.strip()[-400:]}")
    machine.succeed("echo 128 > /proc/sys/kernel/tainted")
    status, out = machine.execute(f"printf 'yes\\n' | {_scoped(ACTIVATE)} 2>&1")
    machine.log(f"kexec flow: the entry on taint D said: {out.strip()}")
    if status == 0 or "(crash-collector)" not in out or "systemd-pstore" not in out:
        failures.append(f"the entry on taint D ended {status}: {out.strip()[-400:]}")
    loaded = machine.succeed("cat /sys/kernel/kexec_loaded").strip()
    if loaded != "0":
        failures.append(f"the tainted entries left kexec_loaded at {loaded}")
    if machine.execute(f"mountpoint -q {MNT}")[0] != 0:
        failures.append("the tainted entries left the volume unmounted")
    machine.succeed("sync")
    boot.window.cut(boot.qmp, verdict.DECOY_DOWN_PHASE)
    machine.execute("(sleep 1; systemctl poweroff) </dev/null >/dev/null 2>&1 &")
    boot.window.wait_for_power_off(boot.qmp, timeout=POWER_OFF)
    return failures


def _left_loaded(machine: Any, boot: Boot) -> list[str]:
    """A kernel left loaded with no guard, the state a guard killed after
    ``activate``'s last look leaves when the restart then comes to nothing
    (that race itself is held by unit tests): the test loads the decoy's own
    kernel with kexec-tools. ``activate`` answered yes must refuse, name
    ``--cancel`` and leave the image loaded; ``activate --cancel`` must then
    unload it and power off within :data:`ACTIVATE_OFF`."""
    machine.succeed(
        "kexec -l /run/current-system/kernel --initrd=/run/current-system/initrd "
        '--append="$(cat /proc/cmdline)"'
    )
    loaded = machine.succeed("cat /sys/kernel/kexec_loaded").strip()
    if loaded != "1":
        raise FlowError(f"kexec_loaded reads {loaded!r} after the stock load")
    status, out = machine.execute(f"printf 'yes\\n' | {_scoped(ACTIVATE)} 2>&1")
    machine.log(f"kexec flow: the entry over a loaded kernel said: {out.strip()}")
    failures = []
    if status == 0 or "--cancel" not in out:
        failures.append(
            f"the entry over a loaded kernel ended {status}: {out.strip()[-400:]}"
        )
    loaded = machine.succeed("cat /sys/kernel/kexec_loaded").strip()
    if loaded != "1":
        failures.append(f"the refused entry left kexec_loaded at {loaded}")
    machine.succeed("sync")
    boot.window.cut(boot.qmp, verdict.DECOY_DOWN_PHASE)
    asked = time.monotonic()
    machine.execute(f"{_scoped(ACTIVATE + ' --cancel')} </dev/null >/dev/ttyS0 2>&1 &")
    boot.window.wait_for_power_off(boot.qmp, timeout=ACTIVATE_OFF * 6)
    took = time.monotonic() - asked
    machine.log(f"kexec flow: the decoy powered off {took:.1f} s after the cancel")
    if took > ACTIVATE_OFF:
        failures.append(
            f"the decoy powered off {took:.1f} s after the cancel, "
            f"over {ACTIVATE_OFF} s"
        )
    return failures


def _crash_rows(
    create_machine: Callable[..., Any],
    inputs: Inputs,
    layout: Any,
    work: Path,
    log: Callable[[str], None],
) -> list[str]:
    """The failures of the crash without the mute and of the one with it."""
    failures: list[str] = []
    for name, muted in (("crash-control", False), ("crash-muted", True)):
        try:
            failures += _crash_row(
                create_machine, inputs, layout, work, log, name, muted
            )
        except LimitPassed as e:
            failures.append(str(e))
    return failures


def judge_switch(mode: str, expected: str) -> list[str]:
    """The failure when efi_pstore's switch, of the octal ``mode``, is not of
    the kind the cell stands for."""
    found = "writable" if int(mode, 8) & 0o222 else "read-only"
    if found == expected:
        return []
    return [
        f"the decoy's kernel has a {found} pstore_disable (mode {mode}), and "
        f"this cell stands for a {expected or 'named'} one: see pstore_switch "
        "in cells.json"
    ]


def judge_mute(
    switch: str, before: list[str], checked: list[str], after: list[str]
) -> list[str]:
    """The failures of what ``check`` and then a declined entry left of
    :data:`PSTORE_FACTS` on a kernel whose switch is ``switch``. ``check``
    changes nothing. The mute sets the size to 0, and the switch where that
    can be set. Elsewhere the backend stays registered, so the size alone
    keeps the crash out of the firmware."""
    failures = []
    if before[1:] != ["efi_pstore", "N"] or before[0] == "0":
        failures.append(f"efi_pstore was not on before the mute: {before}")
    if checked != before:
        failures.append(f"check changed the crash stores: {before} to {checked}")
    if switch == "read-only":
        good = after == ["0", "efi_pstore", "N"]
    else:
        good = after[:1] == ["0"] and after[2:] == ["Y"]
    if not good:
        failures.append(f"the entry's mute left the crash stores at {after}")
    return failures


def _muted_by_the_entry(machine: Any, switch: str) -> list[str]:
    """Run ``check`` and then the entry answered no, and judge what each left
    of the crash stores."""
    before = machine.succeed(PSTORE_FACTS).splitlines()
    _, out = machine.execute(f"{_scoped(CHECK)} 2>&1")
    checked = machine.succeed(PSTORE_FACTS).splitlines()
    failures = _declined(machine)
    after = machine.succeed(PSTORE_FACTS).splitlines()
    machine.log(
        f"{bitmaps.MARK}: flow: the crash stores before {before}, after check "
        f"{checked}, after the declined entry {after}"
    )
    if "Ready: every check passed" not in out:
        failures.append(f"check was not ready: {out.strip()[-600:]}")
    return failures + judge_mute(switch, before, checked, after)


def _wait_for_restart(qmp: Any) -> None:
    """Wait for QEMU's pause at the panic's restart. The kernel writes its
    crash dump before it, so a guest that still runs may still write, and an
    empty store would say nothing."""
    end = time.monotonic() + PANIC_SETTLE
    while (qmp.send("query-status") or {}).get("status", "running") == "running":
        if time.monotonic() >= end:
            raise FlowError(
                f"the guest still ran {PANIC_SETTLE} s after its panic: its crash "
                "dump may still be on its way"
            )
        time.sleep(1)


def _crash_row(
    create_machine: Callable[..., Any],
    inputs: Inputs,
    layout: Any,
    work: Path,
    log: Callable[[str], None],
    name: str,
    muted: bool,
) -> list[str]:
    """One boot that crashes the decoy kernel with SysRq-C, with the volume
    open and a canary token in it and efi_pstore, the firmware's crash
    store, registered. When ``muted``, a declined entry first mutes pstore
    (:func:`_muted_by_the_entry`): the crash must then write no byte into the
    variable store. The control crashes without the mute and must write
    there, so the store and the crash dump are live. The boot pauses at the panic's
    restart; :func:`verdict.judge_crash` judges it."""
    token = f"kexec-canary-{secrets.token_hex(16)}"
    boot = _boot(create_machine, inputs, work, name, log, crash=True)
    machine = boot.machine
    failures: list[str] = []
    try:
        _open(machine, layout, inputs.stack, inputs)
        machine.succeed(
            f"mkdir -p {MNT}/etc/nails",
            f"printf {_settings(inputs.stack)} > {MNT}/etc/nails/kexec.conf",
            f"printf '%s\\n' {shlex.quote(token)} > {MNT}/kexec-flow-canary",
        )
        # efi_pstore may load switched off (its pstore_disable): switch it on,
        # as a decoy's administrator could, so the crash has a store.
        machine.execute(
            "modprobe efi_pstore pstore_disable=N; "
            f"echo N > {EFI_PSTORE_DISABLE} 2>/dev/null; true"
        )
        if machine.execute("dmesg | grep 'Registered efi_pstore' >/dev/null")[0] != 0:
            _, seen = machine.execute(
                f"cat {EFI_PSTORE_DISABLE}; dmesg | grep -i -e pstore -e efivar"
            )
            raise FlowError(
                f"efi_pstore did not register: the crash has no store: {seen[-600:]}"
            )
        mode = machine.succeed(f"stat -c %a {EFI_PSTORE_DISABLE}").strip()
        machine.log(
            f"{bitmaps.MARK}: flow: {machine.succeed('uname -r').strip()} has "
            f"pstore_disable at mode {mode}"
        )
        found = judge_switch(mode, inputs.pstore_switch)
        if muted:
            found += _muted_by_the_entry(machine, inputs.pstore_switch)
        failures += [f"the {name} row: {f}" for f in found]
        machine.succeed("sync")
        boot.window.cut(boot.qmp, verdict.DECOY_DOWN_PHASE)
        machine.execute(
            "(sleep 1; echo c > /proc/sysrq-trigger) </dev/null >/dev/null 2>&1 &"
        )
        machine.wait_for_console_text(PANIC_LINE, timeout=PANIC_WAIT)
        _wait_for_restart(boot.qmp)
        boot.window.stop_at_panic(boot.qmp)
    except Exception as e:  # noqa: BLE001 - the window is read and judged all the same
        failures.append(f"the {name} row broke off: {type(e).__name__}: {e}")
        try:
            boot.qmp.send("stop")
        except Exception as stop_error:  # noqa: BLE001
            failures.append(f"QEMU could not be stopped: {stop_error}")
    reads = boot.window.finish(boot.qmp)
    _quit(boot)
    boot.window.closed()
    judged = verdict.judge_crash(
        reads, VARS, muted, _scan(inputs, boot, (token,), work)
    )
    verdict.report(judged, log)
    failures += [f"the {name} row's oracle: finding: {f}" for f in judged.findings]
    failures += [f"the {name} row's oracle: error: {e}" for e in judged.errors]
    return failures


def _from_the_hold(console: str, log: Callable[[str], None], said: str) -> list[str]:
    """The failures of what the entry's ``console`` shows from the hold on: the
    decoy must say that it took the release, and the session's start may not
    follow. The decoy's own start stands before the hold, so a missing mark is
    never taken for the session's. A failure logs those lines, a line that
    repeats once with its count."""
    _, held, after = console.partition(HOLD)
    if not held:
        return [f"the entry's console shows no {HOLD!r}, so nothing to judge after it"]
    failures = []
    if RELEASED not in after:
        failures.append(
            f"the decoy did not take the release: no {RELEASED!r} after its hold"
        )
    if shown := ON_SERIAL.search(after):
        failures.append(f"the session's start reached the serial line: {shown[0]!r}")
    if failures:
        same = itertools.groupby((HOLD + after).split("\n"))
        lines = [(line, len(list(run))) for line, run in same]
        first = next((i for i, (x, _) in enumerate(lines) if ON_SERIAL.search(x)), 0)
        for line, times in lines[: first + FROM_HOLD]:
            count = f" ({times} times)" if times > 1 else ""
            log(f"{said} the entry's console: {line}{count}")
    return failures


def _guard_time(boot: Boot, log: Callable[[str], None], said: str) -> list[str]:
    """The failures of the time from the guard's start to the reboot
    call, which the entry's console shows."""
    try:
        seconds = session.guard_to_reboot(boot.machine.get_console_log().splitlines())
    except session.SessionError as e:
        return [f"the entry's console: {e}"]
    log(f"{said} the guard's start to the reboot call: {seconds:.3f} s")
    return session.judge_guard(seconds)


def _stop_time(boot: Boot, log: Callable[[str], None], said: str) -> list[str]:
    """The failures of the time from the reboot call to the hold, which the
    entry's console shows."""
    try:
        seconds = session.stopping_to_held(boot.machine.get_console_log().splitlines())
    except session.SessionError as e:
        return [f"the entry's console: {e}"]
    log(f"{said} the entry's reboot call to the hold: {seconds:.3f} s")
    return session.judge_stop(seconds)


def _said(shutdown: session.Shutdown) -> str:
    """A shutdown's facts on one line."""
    lines = " | ".join(line.strip() for line in shutdown.session)
    return (
        f"{shutdown.seconds:.2f} s from the reboot to the kexec; session lines: {lines}"
    )


def documented_status(machine: Any, log: Callable[[str], None]) -> None:
    """Run ``status`` in the session, word for word as the guide says. It must
    end with 0 and tell of this session's start."""
    status, out = machine.execute("sudo /nails status 2>&1", timeout=60)
    log(f"kexec flow: sudo /nails status in the session ended {status}: {out.strip()}")
    if status != 0 or "This session's start " not in out:
        raise FlowError(f"sudo /nails status in the session ended {status}: {out}")


def _times_after(
    create_machine: Callable[..., Any],
    inputs: Inputs,
    layout: Any,
    work: Path,
    log: Callable[[str], None],
    name: str,
    entry: bool,
) -> tuple[set[str], dict[str, Any]]:
    """One boot of the aged decoy to its power-off, an ordinary one or, for an
    ``entry``, that of the session it entered: the paths of its root with a
    new access time and its login records, read from the drive."""
    boot = _boot(create_machine, inputs, work, name, log)
    machine = boot.machine
    _open(machine, layout, inputs.stack, inputs)
    machine.succeed(
        f"mkdir -p {MNT}/etc/nails",
        f"printf {_settings(inputs.stack)} > {MNT}/etc/nails/kexec.conf",
    )
    # A second prompt, as at a terminal the operator once switched to.
    machine.succeed("systemctl start getty@tty2.service")
    # Or the listener would find none at the end and prove nothing.
    machine.wait_until_succeeds(atimes.WAITS, timeout=60)
    # grep fails when a process ends before its turn, so its status says nothing.
    names = machine.execute("grep -hs agetty /proc/[0-9]*/comm")[1]
    log(f"kexec atimes: login prompts that wait: {names.split()}")
    _detached(machine, "kexec-link", atimes.LISTEN)
    atimes.prepare(machine, _detached, MNT)
    begun = atimes.since(lambda command: str(machine.succeed(command, timeout=600)))
    if not entry:
        machine.succeed(atimes.close(MNT, _close(inputs.stack)))
    boot.window.cut(boot.qmp, verdict.DECOY_DOWN_PHASE)
    machine.succeed(f"echo {shlex.quote(atimes.ORDER_FROM)} > /dev/kmsg")
    if entry:
        machine.execute(
            f"(printf 'yes\\n' | {atimes.watched(ACTIVATE)}) "
            "</dev/null >/dev/ttyS0 2>&1 &"
        )
        _at_hold(boot, verdict.STRICT_PHASE)
        machine.connected = False
        machine.connect()
        machine.wait_for_unit("multi-user.target")
        documented_status(machine, log)
        down = "sleep 1; systemctl poweroff"
    else:
        down = atimes.quiet("sleep 1; systemctl poweroff")
    machine.execute(f"({down}) </dev/null >/dev/null 2>&1 &")
    boot.window.wait_for_power_off(boot.qmp, timeout=POWER_OFF)
    boot.window.finish(boot.qmp)
    _quit(boot)
    boot.window.closed()
    # Not judged: systemd names the unit it starts before the request. The
    # decoy's journal is in RAM only.
    early = atimes.before_request(machine.get_console_log().splitlines())
    log(f"kexec atimes: {name} logged before the request to end: {early}")
    raw = work / "atimes.raw"
    subprocess.run(
        [inputs.qemu_img, "convert", "-q", "-O", "raw", str(boot.disk), str(raw)],
        check=True,
    )
    try:
        stamps = atimes.offline(raw, inputs.tools, begun)
        return stamps, atimes.logins(raw, inputs.tools)
    finally:
        raw.unlink()


def _session_times(
    create_machine: Callable[..., Any],
    inputs: Inputs,
    layout: Any,
    work: Path,
    log: Callable[[str], None],
) -> list[str]:
    """A whole session, answered ``yes`` and powered off, must change the
    access times of the decoy's root that an ordinary power-off changes, no
    other one and none less, and leave the same login records. As in
    :func:`atimes.scan`, a path counts only when every run stamped it, or when
    every ordinary power-off did."""
    records: list[dict[str, Any]] = []
    failures: list[str] = []

    def ran(name: str, entry: bool) -> set[str]:
        stamps, logins = _times_after(
            create_machine, inputs, layout, work, log, name, entry
        )
        records.append(logins)
        said = "a session" if entry else "an ordinary power-off"
        log(f"{bitmaps.MARK}: atimes: {said} stamped {sorted(stamps)}")
        log(f"{bitmaps.MARK}: atimes: {said} recorded {logins.get(atimes.WTMP)}")
        failures.extend(atimes.judge_link(name, stamps, entry))
        failures.extend(atimes.judge_logins(name, records[0], logins))
        # A drive read blind has no stamps. A later power-off's would then hide
        # what a session leaves out.
        if atimes.PROBE not in stamps:
            failures.append(f"{name}: the drive does not show the probe's read")
        return stamps - {atimes.GONE, atimes.GETTY}

    try:
        control = ran("atimes-off", False)
        if "/etc/issue" in control:
            log(
                "kexec atimes: /etc/issue is in the ordinary power-off too, so this "
                "row cannot tell whether an entry's login prompt reads it"
            )
        failures += atimes.judge_off(control)
        runs: list[set[str]] = []
        while len(runs) < atimes.TRIES and (
            not runs or set.intersection(*runs) - control
        ):
            runs.append(ran(f"atimes-session-{len(runs)}", True))
            log(
                f"{bitmaps.MARK}: atimes: a session stamped "
                f"{sorted(runs[-1] - control)} alone"
            )
        own = set.intersection(*runs) - control
        known, rest = known_open.split(inputs.cell, own)
        for line in known_open.told(inputs.cell, known):
            log(line)
        failures += atimes.judge("a whole session", [rest], control)
        controls = [control]
        while len(controls) < atimes.TRIES and atimes.missing("", runs, controls):
            controls.append(ran(f"atimes-off-{len(controls)}", False))
        failures += atimes.missing("a whole session", runs, controls)
    except Exception as e:  # noqa: BLE001 - the cell's other rows are reported too
        failures.append(f"broke off: {type(e).__name__}: {e}")
    return [f"the session-atimes row: {failure}" for failure in failures]


def _cold_boot(
    create_machine: Callable[..., Any], inputs: Inputs, entry: Boot, work: Path
) -> list[str]:
    """Boot the decoy cold from the entry's drives: its root must need no
    journal recovery."""
    command = start_command(
        inputs, entry.disk, entry.variables, None, None, paused=False
    )
    machine = whole(create_machine(command, name="cold"))
    ends = Limit("cold", machine, bitmaps.DriverQmp(machine))
    machine.start()
    try:
        machine.wait_for_unit("multi-user.target")
        # The root's own mount is there in every boot, so grep fails when the
        # kernel log cannot be read.
        said = machine.succeed("dmesg | grep 'EXT4-fs (.*): '")
    finally:
        try:
            machine.send_monitor_command("quit")
            machine.wait_for_shutdown()
        finally:
            ends.end()
    if "mounted filesystem" not in said:
        return [f"the cold boot's log does not show the root's mount: {said.strip()}"]
    if "recovery complete" in said:
        return ["the decoy's cold boot recovered its root's journal"]
    return []


def _scan(
    inputs: Inputs, boot: Boot, tokens: tuple[str, ...], work: Path
) -> verdict.Canaries:
    hits: list[tuple[str, str]] = []
    raw = work / "scan.raw"
    drives = [(DISK, boot.disk, "qcow2"), (VARS, boot.variables, "raw")]
    if boot.nvme_disk is not None:
        drives.append((NVME, boot.nvme_disk, "qcow2"))
    if boot.raid_disk is not None:
        drives.append((RAID, boot.raid_disk, "qcow2"))
    if boot.hidden_disk is not None:
        drives.append((HIDDEN, boot.hidden_disk, "qcow2"))
    if boot.sata_decoy is not None:
        drives.append((SATA_DECOY, boot.sata_decoy, "qcow2"))
    for drive, path, fmt in drives:
        subprocess.run(
            [
                inputs.qemu_img,
                "convert",
                "-q",
                "-f",
                fmt,
                "-O",
                "raw",
                str(path),
                str(raw),
            ],
            check=True,
        )
        hits += [(drive, t) for t in sorted(verdict.scan(raw, tokens))]
        raw.unlink()
    scanned = frozenset(drive for drive, _, _ in drives)
    return verdict.Canaries(tokens, scanned, scanned, tuple(hits))
