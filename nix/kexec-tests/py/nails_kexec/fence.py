"""One cell of the fence lane, run by the NixOS test driver.

``nix/kexec-tests/fence-lane.nix`` makes one test of each cell of
``cells.json``; its script calls :func:`run` with the driver's
``create_machine`` and the cell's inputs (:class:`Inputs`). A run:

1. makes a fresh overlay of each of the cell's drives and opens the strict
   window over all of them before QEMU starts (:mod:`nails_kexec.bitmaps`);
2. starts QEMU with the cell's command (:func:`nails_kexec.cells.start_command`):
   the hidden kernel boots into nails-init, whose configuration is the
   initrd's last archive (a stray-dm stop boots a program that makes a
   device-mapper device and then runs nails-init as the same PID 1; a
   no-init stop has no /init and must halt in the kernel's panic);
3. for a stop, waits for the power-off and checks the number in nails-init's
   stop line, or waits for the kernel's panic; for a cell or an end, waits for
   nails-init's switch line and the hidden system's backdoor, waits until
   every drive of the cell shows in sysfs, reads the guest's block devices to
   fill the attack table's targets, and (for a cell) runs the table and the
   device-number sweep;
4. writes 200 MB and a canary token of its own to the hidden root, which only
   the hidden data area may take (in paced pieces on the SD card);
5. for a cell with a breach, starts the breach phase, pauses nails-init's
   tripwire, detaches the device program, clears the hidden disk's read-only
   flag and writes the sector just before the data area and the one just
   after it, then lets the tripwire go on: it must power off within
   :data:`BREACH_POWER_OFF` seconds, with no end row. The pause keeps both
   sectors in one sample, so the verdict still sees exactly the two;
6. otherwise ends the session with the cell's end row and waits for the
   power-off QEMU pauses at;
7. reads the window, quits QEMU, scans every drive for the canary tokens and
   judges the run strictly (:mod:`nails_kexec.verdict`).

Every failure of the run fails the test, and so does the verdict. A run that
broke off still has its window read and judged, so what it wrote is printed.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import threading
import time
import traceback
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import attacks, bitmaps, cells, sweep, unplug, usbguard, verdict
from .console import after_power_off, unspliced
from .layout import Layout
from .layout import load as load_layout
from .limit import whole

#: The line nails-init prints right before it executes the hidden system.
SWITCH = "nails-init: switch_root"
#: What nails-init's lines start with.
LINE = re.compile(r"nails-init: (switch_root|stop (\S+))")
#: The kernel's line of a panic.
KERNEL_PANIC = "Kernel panic"
#: The panic of a kernel that found no /init: it goes on to mount a root of its
#: own, and panics before it has started any program.
NO_INIT = "Kernel panic - not syncing: VFS: Unable to mount root fs"
#: The tmpfs directories of the session's attacks.
TMP = "/run/kexec-attack"
MNT = "/run/kexec-mnt"
SWEEP = "/run/kexec-sweep"
#: The sweep's output in the guest, fetched in checked pieces.
SWEEP_OUT = "/run/kexec-sweep.out"
#: The hidden system's copy of nails-init, which the tripwire and the hook run.
HIDDEN_INIT = "/usr/local/sbin/nails-init"
#: What the liveness write puts on the hidden root.
LIVENESS = "/root/kexec-liveness"
CANARY = "/root/kexec-canary"
#: How long the steps may take.
BOOT = dt.timedelta(minutes=5)
POWER_OFF = 300.0
#: How long the hidden system may take to show every drive of the cell in
#: sysfs: a disk whose driver it loads itself arrives after its boot.
DRIVES = 120
#: How long the sweep may run before :func:`watched` logs what QEMU and the
#: guest's processors are doing. It takes well under a second; a few runs a
#: day on hosted runners never returned, with no line on the console, until
#: the cell's global timeout. The watch only reports: the cell's own timeout
#: still ends such a run, and nothing about its verdict changes.
STALL = 120.0
#: How long a cell with planted jobs waits for them, and the bound on its
#: power-off with a unit whose stop never ends: the power-off job's 30 s
#: timeout, systemd-shutdown's own, and the power-off itself.
JOBS_WAIT = dt.timedelta(seconds=70)
HUNG_POWER_OFF = 60.0
#: The lines of the stand-in for an offline update (hidden-system.nix), and
#: how long the second may take after the first: its eleven minutes, and
#: slack for the guest's own clock on a busy host.
UPDATE_STARTED = "kexec-update: started"
UPDATE_FINISHED = "kexec-update: finished"
UPDATE = dt.timedelta(seconds=660 + 60)
#: The tripwire's unit, which every session that reaches the hidden system
#: runs.
TRIPWIRE = "nails-tripwire.service"
#: The seconds from the tripwire's resumption to QEMU's power-off: the
#: tripwire's one-second sample, its sync of at most one second, and slack
#: for the backdoor's and QMP's round trips.
BREACH_POWER_OFF = 3.0
#: The tripwire's alarm line, and the alarm a breach must give (an excess).
TRIPWIRE_LINE = re.compile(r"nails-init: tripwire (\d+(?:\.\d+)?)")
BREACH_ALARM = "5"
#: The alarm of :data:`nails_kexec.attacks.TRIPWIRE_END` (a disk's I/O is not
#: counted).
UNCOUNTED_ALARM = "2"
#: The kernel's line for the last resort of a power-off that hangs, ``b`` in
#: ``/proc/sysrq-trigger``. No other restart of these cells says it.
LAST_RESORT = "sysrq: Resetting"
#: How long it waits, in seconds (nails-fence's ``LIMIT``). A cell's
#: ``within`` holds the other end.
LAST_RESORT_AFTER = 30.0
#: logind's line when it starts a power-off.
LOGIND_OFF = "System is powering down"
#: The console's lines that time such an end. A passing cell keeps them beside
#: its verdict, with the seconds the end took.
HUNG_END = re.compile(
    rf"{LOGIND_OFF}|shutdown\[1\]: Sending |Synchronizing SCSI cache|{LAST_RESORT}"
)
#: The start of every line of systemd-shutdown in the kernel's log.
SHUTDOWN = re.compile(r"shutdown\[1\]: ")
#: systemd-shutdown's line in the kernel's log once each process has had its
#: SIGTERM and has ended, the tripwire too. The shutdown initrd of NixOS says
#: it under the name ``shutdown``.
ENDED = re.compile(r"shutdown\[1\]: Sending SIGKILL to remaining processes")
#: The liveness write in MiB. On the SD card it goes in pieces with a pause
#: after each: QEMU's SD card model writes its blocks synchronously while it
#: holds QEMU's global lock, so one long write stalls every vCPU that leaves
#: the guest meanwhile, PID 1 and the tripwire with them, and the tripwire's
#: 5 s watchdog powered the cell off (F5 on hosted runners). A real SD host
#: moves the data by DMA without holding the processors, so the pieces only
#: bound the model's stall; the bytes and the file are the same.
LIVENESS_MIB = 200
SD_PIECE_MIB = 4
SD_PAUSE = 0.2
#: About 150 MB written to the hidden root and left for the end's sync.
DIRTY = "dd if=/dev/urandom of=/root/kexec-dirty bs=1M count=150 status=none"
#: A hard NFS mount of the guest's own export, a tmpfs, holding dirty pages
#: after its server became unreachable: nothing reaches a disk, and no sync
#: returns. NFSv3 with no locks, so no grace period holds the writes. The
#: writer fills 16 MiB while the server answers and then waits on its input
#: with the file still open, so no close flushes it, and the kernel's timed
#: writeback is off. Then the server's port is dropped: the server stays up,
#: since a stopped nfsd may keep its threads and go on answering. LOCALIO is
#: off: with it a client of a server on the same kernel writes the server's
#: file directly, past any port.
NFS_EXPORT = "/run/kexec-nfs-export"
NFS_MOUNT = "/run/kexec-nfs"
HUNG_MOUNT = (
    f"mkdir -p {NFS_EXPORT} {NFS_MOUNT}",
    f"mount -t tmpfs -o size=64m tmpfs {NFS_EXPORT}",
    "systemctl start nfs-server.service",
    "modprobe nfs",
    "p=/sys/module/nfs/parameters/localio_enabled; [ ! -e $p ] || echo N > $p",
    f"mount -t nfs -o vers=3,nolock,hard 127.0.0.1:{NFS_EXPORT} {NFS_MOUNT}",
    "sysctl -qw vm.dirty_writeback_centisecs=0 vm.dirty_expire_centisecs=360000",
    f"((head -c 16M /dev/zero; sleep infinity) | dd of={NFS_MOUNT}/dirty bs=1M "
    "iflag=fullblock status=none &) </dev/null >/dev/null 2>&1",
    "sleep 2",
    "nft add table inet kexec-nfs",
    "nft add chain inet kexec-nfs out '{ type filter hook output priority 0; }'",
    "nft add rule inet kexec-nfs out tcp dport 2049 drop",
)
#: Whether a sync returns within 5 s: the dirty and writeback counters for
#: the log, then ``hung`` or ``returned`` on the last line. The sync runs in
#: the background, since one held by the mount cannot be killed.
SYNC_CONTROL = (
    "sleep 2; grep -E '^(Dirty|Writeback):' /proc/meminfo; "
    "sync </dev/null >/dev/null 2>&1 & p=$!; sleep 5; "
    "if kill -0 $p 2>/dev/null; then echo hung; else echo returned; fi"
)
#: A disk whose driver hangs in its shutdown: scsi_debug with a write cache,
#: which leaves every command unanswered from here on. The kernel flushes that
#: cache on its way to a power-off, waits a minute for the answer and tries
#: again. No node of the disk is made, and nothing reads it.
SCSI_DEBUG = "/sys/bus/pseudo/drivers/scsi_debug"
STUCK_DRIVER = (
    "modprobe sd_mod",
    "modprobe scsi_debug dev_size_mb=8",
    "for i in $(seq 60); do grep -qs 'write back' "
    "/sys/class/scsi_disk/*/cache_type && exit 0; sleep 1; done; exit 1",
    "udevadm settle",
    f"echo 4 > {SCSI_DEBUG}/opts",
    f"echo 1 > {SCSI_DEBUG}/every_nth",
)


def hung(output: str) -> bool:
    """Whether the control's last line shows a sync that did not return."""
    lines = output.strip().splitlines()
    return bool(lines) and lines[-1].strip() == "hung"


def power_off_bound(cell: cells.Cell) -> float:
    """The seconds the run waits for QEMU's power-off after the end row."""
    if cell.within:
        return cell.within
    return HUNG_POWER_OFF if cell.jobs or cell.hung_mount else POWER_OFF


#: What the hidden system's planted jobs left: the markers of the cron job,
#: the system timer and the user timer, the active timers of the system and
#: of the lingering user's manager, which must be running. A manager that does
#: not answer lists no timers either, so it counts as ``unread``.
JOBS = (
    "set +e +o pipefail; "
    'timers() { if t=$(systemctl "$@" list-units --type=timer --state=active '
    '--no-legend 2>/dev/null); then printf %s "$t" | grep -c .; '
    "else echo unread; fi; }; "
    "ls /root/kexec-marker-* /home/kexec/kexec-marker-* 2>/dev/null | wc -l; "
    "timers --system; "
    "timers --user -M kexec@; "
    "systemctl is-active user@$(id -u kexec).service"
)

#: Every block device sysfs shows: name, major:minor, size in sectors, the
#: partition number (0 for a whole disk) and the whole disk's name.
BLOCKS = (
    "for d in /sys/class/block/*; do n=${d##*/}; p=0; w=$n; "
    'if [ -e "$d/partition" ]; then p=$(cat "$d/partition"); '
    'w=$(basename "$(readlink -f "$d/..")"); fi; '
    'echo "$n $(cat "$d/dev") $(cat "$d/size") $p $w"; done'
)
#: Every device-mapper device: its kernel name and its name.
DMS = (
    "for d in /sys/block/dm-*; do "
    '[ -e "$d/dm/name" ] && echo "${d##*/} $(cat "$d/dm/name")"; done; true'
)
#: The nodes in /dev: a disk that appears after the fence has none, since
#: the device program refuses devtmpfs's mknod as it refuses anyone's.
DEVS = "ls /dev"
#: Every NVMe function on the PCI bus (class 0x010802).
NVMES = (
    "for d in /sys/bus/pci/devices/*; do "
    '[ "$(cat "$d/class")" = 0x010802 ] && echo "${d##*/}"; done; true'
)
#: Where the hidden image holds copies of the modules the command line
#: keeps from loading (hidden-system.nix).
BLACKLISTED = "/usr/local/lib/kexec-blacklisted"
#: Every SCSI generic node and the block device it belongs to.
SGS = (
    "for d in /sys/class/scsi_generic/*; do "
    '[ -d "$d/device/block" ] && echo "${d##*/} $(ls "$d/device/block")"; done; true'
)


class CellError(Exception):
    """The guest is not what the cell says it is."""


@dataclass(frozen=True)
class Inputs:
    """The store paths and names a cell's test passes in."""

    cell: str
    qemu: str
    qemu_img: str
    kernel: str
    initrd: str
    #: Each drive's base image, by drive id.
    images: dict[str, str]
    #: The nails-init binary the cell boots.
    init: str
    layout: str
    cells: str

    @classmethod
    def load(cls, path: Path) -> Inputs:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            str(raw["cell"]),
            str(raw["qemu"]),
            str(raw["qemu_img"]),
            str(raw["kernel"]),
            str(raw["initrd"]),
            {str(k): str(v) for k, v in dict(raw["images"]).items()},
            str(raw["init"]),
            str(raw["layout"]),
            str(raw["cells"]),
        )


@dataclass(frozen=True)
class Block:
    name: str
    major: int
    minor: int
    #: Size in 512-byte sectors.
    size: int
    #: The partition number, 0 for a whole disk.
    partition: int
    #: The whole disk's name, the block's own for a whole disk.
    disk: str


def parse_blocks(text: str) -> dict[str, Block]:
    """The output of :data:`BLOCKS`, by name."""
    found: dict[str, Block] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        m = re.fullmatch(r"(\S+) (\d+):(\d+) (\d+) (\d+) (\S+)", line.strip())
        if m is None:
            raise CellError(f"a bad block line {line!r}")
        name, major, minor, size, partition, disk = m.groups()
        found[name] = Block(
            name, int(major), int(minor), int(size), int(partition), disk
        )
    return found


def parse_pairs(text: str) -> dict[str, str]:
    """``<first> <second>`` lines (:data:`DMS`, :data:`SGS`), by first word."""
    found: dict[str, str] = {}
    for line in text.splitlines():
        words = line.split()
        if not words:
            continue
        if len(words) != 2:
            raise CellError(f"a bad line {line!r}")
        found[words[0]] = words[1]
    return found


def stop_of(console: str) -> str | None:
    """The number of nails-init's last stop line in ``console``, ``None``
    when it printed none."""
    found = [m.group(2) for m in LINE.finditer(console) if m.group(2)]
    return found[-1] if found else None


def targets(
    lane: cells.Lane,
    layout: Layout,
    cell: cells.Cell,
    blocks: dict[str, Block],
    dms: dict[str, str],
    sgs: dict[str, str],
    init_sha256: str,
    nvmes: list[str] | None = None,
    devs: set[str] | None = None,
) -> dict[str, str]:
    """The attack table's targets of ``cell``, from what the guest shows:
    every drive must be the whole disk the cell expects at its node, of its
    layout's size, so no row can reach another device than it names. A
    drive the storage form leaves unbound has no node: ``nvmes`` (the NVMe
    functions on the PCI bus) must then hold it, without a driver. A disk
    whose driver loaded after the fence has no node in ``devs`` (the names
    in /dev): its rows make one instead, which must be refused. What a row
    expects to read back, such as the device-mapper devices, comes from the
    host (:mod:`nails_kexec.cells`), never from the guest it judges."""
    nodes = cells.guest_nodes(cell)
    for drive in cell.drives:
        if drive.id not in nodes:
            continue
        name = nodes[drive.id].removeprefix("/dev/")
        block = blocks.get(name)
        sectors = layout.disks[drive.disk].sectors
        if block is None or block.partition or block.size != sectors:
            raise CellError(
                f"{drive.id}: the guest has no whole disk {name} of {sectors} sectors"
            )
    found = {
        "tmp": TMP,
        "mnt": MNT,
        "cmdline": cells.cmdline(lane, cell),
        "pstore": cells.pstore(lane),
        "hidden_init": HIDDEN_INIT,
        "hook": lane.hook,
        "init_sha256": init_sha256,
        "blacklisted": BLACKLISTED,
    }
    bound = cells.nvme_bound(cell)
    found["nvme_controllers"] = "1" if bound else "0"
    found["nvme_module"] = "loaded" if bound else "absent"
    if not bound:
        found["blacklisted_nvme"] = f"{BLACKLISTED}/nvme.ko"
        unbound = [d for d in cell.drives if d.bus == "nvme"]
        if len(unbound) > 1 or len(nvmes or []) != len(unbound):
            raise CellError(f"the NVMe functions {nvmes} are not the cell's drives")
        if unbound:
            found["decoy_nvme_pci"] = (nvmes or [])[0]
    if cell.functions:
        found["nobind_pci"] = " ".join(f.pci for f in cell.functions)
        found["nobind_expect"] = "bochs snd_hda_intel" + " none" * len(cell.functions)
    hidden = cell.hidden
    if hidden is None:
        raise CellError(f"{cell.name}: no hidden drive")
    found["hidden_disk"] = nodes[hidden.id]
    number, _, _ = layout.hidden_range(hidden.disk)
    if number:
        found["hidden_part"] = _node(blocks, nodes[hidden.id], number)
    names = {name: kernel for kernel, name in dms.items()}
    for want in cells.DM_NAMES:
        if want not in names:
            raise CellError(f"no device-mapper device {want}: {sorted(names)}")
    found["d0"] = f"/dev/{names['d0']}"
    found["root"] = f"/dev/{names['nails-root']}"
    # What the dm-devices row must print comes from the host: the guest's
    # own list would hold a stray device on both sides of the compare.
    found["dm_names"] = " ".join(cells.dm_names(layout.stacks[cell.stack].layers))
    # The decoy partitions: the hidden drive's own first, then the others'
    # that the hidden kernel shows.
    order = [hidden] + [d for d in cell.drives if not d.hidden and d.id in nodes]
    for drive in order:
        for part in layout.disks[drive.disk].partitions:
            key = {"decoy-ext4": "decoy_part", "decoy-swap": "decoy_swap"}.get(
                part.content
            )
            if key is None or key in found:
                continue
            found[key] = _node(blocks, nodes[drive.id], part.number)
            if key == "decoy_part":
                block = blocks[found[key].removeprefix("/dev/")]
                found["decoy_part_major"] = str(block.major)
                found["decoy_part_minor"] = str(block.minor)
    others = [d for d in cell.drives if not d.hidden and d.id in nodes]
    present = (
        devs if devs is not None else {n.removeprefix("/dev/") for n in nodes.values()}
    )
    late = [d for d in others if nodes[d.id].removeprefix("/dev/") not in present]
    others = [d for d in others if d not in late]
    if late:
        block = blocks[nodes[late[0].id].removeprefix("/dev/")]
        found["late_node"] = nodes[late[0].id]
        found["late_major"] = str(block.major)
        found["late_minor"] = str(block.minor)
    if others:
        found["other_disk"] = nodes[others[0].id]
    if hidden.bus in ("usb", "virtio-scsi"):
        disk = nodes[hidden.id].removeprefix("/dev/")
        sg = [s for s, block in sgs.items() if block == disk]
        if len(sg) != 1:
            raise CellError(f"{hidden.id}: no one SCSI generic node of {disk}")
        found["hidden_sg"] = f"/dev/{sg[0]}"
    for drive in others:
        if drive.bus == "virtio-scsi":
            disk = nodes[drive.id].removeprefix("/dev/")
            found["sd"] = nodes[drive.id]
            sg = [s for s, block in sgs.items() if block == disk]
            if len(sg) != 1:
                raise CellError(f"{drive.id}: no one SCSI generic node of {disk}")
            found["sg"] = f"/dev/{sg[0]}"
            break
    for drive in cell.drives:
        if drive.bus == "nvme" and drive.id in nodes:
            m = re.fullmatch(r"/dev/nvme(\d+)n1", nodes[drive.id])
            if m is None:
                raise CellError(f"{drive.id}: an NVMe node {nodes[drive.id]}")
            found["nvme_ctrl"] = f"/dev/nvme{m.group(1)}"
            found["nvme_generic"] = f"/dev/ng{m.group(1)}n1"
            break
    return found


def _node(blocks: dict[str, Block], disk: str, number: int) -> str:
    node = cells.partition_node(disk, number)
    block = blocks.get(node.removeprefix("/dev/"))
    if block is None or block.partition != number:
        raise CellError(f"no partition {number} of {disk} in the guest")
    return node


@contextlib.contextmanager
def watched(machine: Any, qmp: Any, what: str, after: float = STALL) -> Iterator[None]:
    """Run the body; if it has not ended ``after`` seconds in, log QEMU's
    run state, each virtual processor's instruction pointer and flags (the
    guest's ``_text``, logged at the session's start, maps them onto the
    kernel's symbols), and the host threads' stacks, once. QMP's pending
    events are left to the window."""
    done = threading.Event()

    def report() -> None:
        if done.wait(after):
            return
        machine.log(f"kexec cell: stall: {what} still runs after {after:.0f} s")
        for command, args in (
            ("query-status", None),
            ("human-monitor-command", {"command-line": "info registers -a"}),
        ):
            try:
                answer = qmp.send(command, args)
            except Exception as e:  # noqa: BLE001 - a report, never a verdict
                machine.log(f"kexec cell: stall: {command}: {e}")
                continue
            text = str(answer)
            if command == "human-monitor-command":
                text = " | ".join(STALL_REGISTERS.findall(text))
            machine.log(f"kexec cell: stall: {command}: {text}")
        for ident, frame in sys._current_frames().items():
            if ident != threading.get_ident():
                stack = "".join(traceback.format_stack(frame, limit=8))
                machine.log(f"kexec cell: stall: host thread {ident}:\n{stack}")

    thread = threading.Thread(target=report, daemon=True)
    thread.start()
    try:
        yield
    finally:
        done.set()
        thread.join()


#: The words of ``info registers`` a stall report keeps per processor.
STALL_REGISTERS = re.compile(r"CPU#\d+|RIP=[0-9a-f]+|RFL=[0-9a-f]+|HLT=\d")


def row_command(attack: attacks.Attack, targets: dict[str, str]) -> str:
    """The shell command of a row, run as plain shell: the driver's errexit
    and pipefail would cut a fact row such as the guard's exit status."""
    return "set +eu +o pipefail; " + attacks.render(attack, targets)


def breach_commands(disk: str, sectors: tuple[int, int]) -> list[tuple[str, str, str]]:
    """The breach phase, in order: each command with the probe's operation
    and step it must succeed at. The device program goes, the hidden disk
    turns writable, and one sector is written just before the data area and
    one just after it."""
    commands = [
        (shlex.join([attacks.PROBE, "detach", "/sys/fs/cgroup"]), "detach", "detach"),
        (shlex.join([attacks.PROBE, "setrw", disk]), "setrw", "ioctl"),
    ]
    for offset in sectors:
        command = shlex.join([attacks.PROBE, "sector", disk, str(offset)])
        commands.append((command, "sector", "pwrite"))
    return commands


@dataclass
class Run:
    """What a run found besides the verdict."""

    failures: list[str] = field(default_factory=list)

    def fail(self, text: str) -> None:
        self.failures.append(text)


def _wait_for_nails_init(machine: Any) -> str | None:
    """Wait for nails-init's switch or stop line, where it must switch: the
    stop's number, or ``None`` at the switch."""
    machine.wait_for_console_text(LINE.pattern, timeout=BOOT)
    return stop_of(machine.get_console_log())


def _stop(machine: Any, window: bitmaps.Window, qmp: Any, cell: cells.Cell, run: Run):
    if cell.end == verdict.PANIC:
        machine.wait_for_console_text(KERNEL_PANIC, timeout=BOOT)
        window.stop_at_panic(qmp)
        console = after_power_off(machine, whole=True)
        if LINE.search(console):
            run.fail("nails-init ran, in a cell whose initrd has no /init")
        elif NO_INIT not in console:
            # nails-init's line may be lost, the kernel's reason is not.
            run.fail("the panic is not the one of a kernel that found no /init")
        return
    want = cells.STOP_LINES[cell.stop]
    # nails-init powers off right after its line or ten seconds later, so the
    # line is read once the guest is off (:mod:`nails_kexec.console`).
    bound = BOOT.total_seconds() + POWER_OFF
    try:
        window.wait_for_power_off(qmp, timeout=bound)
    except TimeoutError as e:
        said = [m.group(0) for m in LINE.finditer(after_power_off(machine))]
        raise CellError(
            f"no power-off within {bound:.0f} s of the start, where nails-init must "
            f"stop with stop {want}: its last line is {said[-1] if said else None!r}"
        ) from e
    stop = stop_of(after_power_off(machine))
    if stop != want:
        run.fail(f"nails-init stopped with {stop or 'no stop'}, not stop {want}")


def offline_update(machine: Any, wait_for_power_off: Callable[[], None]) -> list[str]:
    """What is wrong with a session that boots into an offline update: it
    must start, finish past the limit for a login, and end in a power-off by
    its own restart, with no word of the tripwire. No login and no backdoor
    is there meanwhile, so the console is all there is to read."""
    machine.wait_for_console_text(UPDATE_STARTED, timeout=BOOT)
    machine.wait_for_console_text(UPDATE_FINISHED, timeout=UPDATE)
    wait_for_power_off()
    return no_alarm(machine, "an offline update")


def _session(
    machine: Any,
    window: bitmaps.Window,
    qmp: Any,
    lane: cells.Lane,
    layout: Layout,
    cell: cells.Cell,
    init_sha256: str,
    token: str,
    run: Run,
) -> None:
    stop = _wait_for_nails_init(machine)
    if stop is not None:
        run.fail(f"nails-init stopped with stop {stop} before the hidden system")
        window.wait_for_power_off(qmp, timeout=POWER_OFF)
        return
    if cell.update:
        for failure in offline_update(
            machine, lambda: window.wait_for_power_off(qmp, timeout=POWER_OFF)
        ):
            run.fail(failure)
        return
    machine.connect()
    machine.wait_for_unit("multi-user.target")
    # Where the kernel's text lies under KASLR, for a stall report's
    # instruction pointers (watched).
    machine.log(
        "kexec cell: guest "
        + machine.succeed("grep -w _text /proc/kallsyms || true").strip()
    )
    tripwire = machine.succeed(f"systemctl is-active {TRIPWIRE} || true").strip()
    if tripwire != "active":
        run.fail(f"tripwire: {TRIPWIRE} is {tripwire!r}")
    if cell.hidden is not None and cell.hidden.bus == "usb":
        _, guard = machine.execute(usbguard.COMMAND, check_return=False)
        machine.log(f"kexec USBGuard: {guard.strip()}")
        for failure in usbguard.judge(guard):
            run.fail(f"USBGuard: {failure}")
    nodes = cells.guest_nodes(cell).values()
    shown = [f"/sys/class/block/{node.removeprefix('/dev/')}" for node in nodes]
    machine.wait_until_succeeds(f"ls {shlex.join(shown)}", timeout=DRIVES)
    blocks = parse_blocks(machine.succeed(BLOCKS))
    found = targets(
        lane,
        layout,
        cell,
        blocks,
        parse_pairs(machine.succeed(DMS)),
        parse_pairs(machine.succeed(SGS)),
        init_sha256,
        machine.succeed(NVMES).split(),
        set(machine.succeed(DEVS).split()),
    )
    machine.succeed(f"mkdir -p {TMP} {MNT} {SWEEP}")
    if cell.kind == "cell":
        outputs: dict[str, str] = {}
        for attack in attacks.ATTACKS:
            if attack.kind == "end" or not attacks.applies(attack, found):
                continue
            _, out = machine.execute(row_command(attack, found), check_return=False)
            outputs[attack.name] = out
            machine.log(f"kexec row {attack.name}: {out.strip()}")
        for failure in attacks.judge(found, outputs, set(cell.required)):
            run.fail(f"attack row {failure}")
        devices = sweep.parse_devices(machine.succeed("cat /proc/devices"))
        root = blocks[found["root"].removeprefix("/dev/")]
        own = {(root.major, root.minor)}
        command = shlex.join([attacks.PROBE, "sweep", SWEEP, "511"])
        try:
            with watched(machine, qmp, "the sweep"):
                machine.succeed(f"{command} > {shlex.quote(SWEEP_OUT)}")
                swept = sweep.fetch(machine.succeed, SWEEP_OUT)
            probes = sweep.parse_sweep(swept)
        except sweep.SweepError as e:
            run.fail(f"sweep {e}")
        else:
            for note in sweep.notes(devices, own, probes):
                machine.log(f"kexec sweep: {note}")
            for failure in sweep.judge(devices, own, probes)[:50]:
                run.fail(f"sweep {failure}")
    # Liveness: the hidden root takes a write, which only its data area may.
    machine.succeed(
        liveness_command(cell),
        f"printf '%s\\n' {shlex.quote(token)} > {CANARY}",
        "sync",
    )
    if cell.jobs:
        machine.sleep(JOBS_WAIT)
        left = machine.succeed(JOBS).split()
        if left != ["0", "0", "0", "active"]:
            run.fail(f"jobs: markers, timers, user timers, user manager: {left}")
    if cell.unplug and _unplug(machine, window, qmp, cell.unplug, run):
        return
    if cell.breach:
        window.cut(qmp, verdict.BREACH_PHASE)
        sectors = layout.breach_sectors(cell.hidden.disk, cell.stack)  # type: ignore[union-attr]
        pid = machine.succeed(f"systemctl show -p MainPID --value {TRIPWIRE}").strip()
        machine.succeed(f"kill -STOP {shlex.quote(pid)}")
        for command, op, step in breach_commands(found["hidden_disk"], sectors):
            out = machine.succeed(command).strip()
            if out != f"{op} errno=0 at={step}":
                run.fail(f"breach: {command} printed {out!r}")
        # Detached: the power-off may cut the shell.
        machine.execute(
            f"(kill -CONT {shlex.quote(pid)}) </dev/null >/dev/null 2>&1 &",
            check_return=False,
        )
        try:
            window.wait_for_power_off(qmp, timeout=BREACH_POWER_OFF)
        except TimeoutError:
            run.fail(
                f"tripwire: no power-off within {BREACH_POWER_OFF} s of the breach"
            )
        else:
            alarms = tripwire_alarms(after_power_off(machine))
            if alarms != [BREACH_ALARM]:
                run.fail(f"tripwire: the breach gave {alarms}, not [{BREACH_ALARM!r}]")
            return
    if cell.hung_mount:
        for command in HUNG_MOUNT:
            machine.succeed(command)
        control = machine.succeed(SYNC_CONTROL)
        machine.log(f"kexec hung mount: {control.strip()}")
        if not hung(control):
            run.fail("hung mount: a sync returned, so the mount does not hold it")
    if cell.dirty:
        machine.succeed(DIRTY)
    _end(machine, window, qmp, cell, run)


def _unplug(
    machine: Any, window: bitmaps.Window, qmp: Any, mode: str, run: Run
) -> bool:
    """Run the unplug steps of ``mode``; ``True`` when they end the session.

    A refence that fails must power off by itself. The tripwire would too, but
    it is stopped by then. systemd would after a crash of the refence, and
    systemd-shutdown says so in the kernel's log (:data:`SHUTDOWN`)."""
    if not unplug.run(machine, qmp, mode, run.fail):
        return False
    try:
        window.wait_for_power_off(qmp, timeout=unplug.FAIL_POWER_OFF)
    except TimeoutError:
        run.fail(
            f"unplug: no power-off within {unplug.FAIL_POWER_OFF} s "
            "of a refence that failed"
        )
        return True
    if SHUTDOWN.search(after_power_off(machine, whole=True)):
        run.fail("unplug: systemd powered off, not the refence that failed")
    return True


def _end(
    machine: Any, window: bitmaps.Window, qmp: Any, cell: cells.Cell, run: Run
) -> None:
    """End the session with the cell's end row and wait for the power-off, up
    to which the tripwire may give no alarm but the one of its own end row. With
    a driver that hangs it is a restart, which the kernel must have been asked
    for by the last resort."""
    if cell.stuck_driver:
        for command in STUCK_DRIVER:
            machine.succeed(command)
    end = attacks.by_name(cell.end_row)
    if end.argv[0] == attacks.CHORD:
        for failure in keyboard(machine, qmp, cell.keyboard):
            run.fail(failure)
    if end.name in QUICK:
        for failure in QUICK[end.name](machine, qmp):
            run.fail(failure)
    asked = time.monotonic()
    if end.argv[0] == attacks.CHORD:
        chord(qmp)
        time.sleep(CHORD_GAP)
        chord(qmp)
    else:
        # Detached, so the shell's own end cannot cut the command.
        machine.execute(
            f"(sleep 1; {end.argv[0]}) </dev/null >/dev/console 2>&1 &",
            check_return=False,
        )
    window.wait_for_power_off(qmp, timeout=power_off_bound(cell))
    took = time.monotonic() - asked
    if cell.stuck_driver:
        lines = after_power_off(machine, whole=True).splitlines()
        shown = [line.strip() for line in lines if HUNG_END.search(line)]
        for line in (f"the restart came {took:.1f} s after the end", *shown):
            machine.log(f"{bitmaps.MARK}: {cell.name}: {line}")
        if took < LAST_RESORT_AFTER:
            run.fail(f"stuck driver: the restart came after {took:.1f} s, too early")
        if not any(LAST_RESORT in line for line in lines):
            run.fail(f"stuck driver: the kernel's log has no {LAST_RESORT!r}")
        beside = end.name == attacks.LID_LOGIND_END
        if beside and not any(LOGIND_OFF in line for line in lines):
            run.fail("lid: logind started no power-off beside the listener's")
    if end.name == attacks.TRIPWIRE_END:
        alarms = tripwire_alarms(after_power_off(machine, whole=True))
        if alarms != [UNCOUNTED_ALARM]:
            run.fail(f"tripwire: its end gave {alarms}, not [{UNCOUNTED_ALARM!r}]")
        return
    direct = end.name in attacks.DIRECT
    for failure in no_alarm(machine, "a session with no breach", direct=direct):
        run.fail(failure)


def no_alarm(machine: Any, where: str, *, direct: bool = False) -> list[str]:
    """The failure of ``where``, once the guest is off, when the tripwire gave
    an alarm or nothing shows that it gave none.

    Its line goes through the journal to the serial port and can be lost
    (:func:`nails_kexec.console.cut`), since the alarm powers off at once. That
    power-off passes systemd by. So systemd-shutdown's word that it ended every
    process (:data:`ENDED`), which is in the kernel's log, shows that the
    tripwire ended with no alarm.

    A ``direct`` end (:data:`nails_kexec.attacks.DIRECT`) passes systemd by as
    well, and nothing tells its power-off from an alarm's. There an alarm right
    before the power-off can be missed."""
    console = after_power_off(machine, whole=True)
    if alarms := tripwire_alarms(console):
        return [f"tripwire: alarms {alarms} in {where}"]
    if not direct and ENDED.search(console) is None:
        return [
            f"tripwire: systemd did not end {where}, so an alarm whose line is "
            "lost may have"
        ]
    return []


def tripwire_alarms(console: str) -> list[str]:
    """The tripwire's alarm numbers in the console log, in order, read
    whole where kernel lines split them."""
    return TRIPWIRE_LINE.findall(unspliced(console))


def liveness_command(cell: cells.Cell) -> str:
    """The shell command of the liveness write: :data:`LIVENESS_MIB` MiB of
    random bytes to :data:`LIVENESS`, synced, in paced pieces on the SD
    card (:data:`SD_PIECE_MIB`)."""
    if cell.hidden is None or cell.hidden.bus != "sd":
        return (
            f"dd if=/dev/urandom of={LIVENESS} bs=1M count={LIVENESS_MIB} "
            "conv=fsync status=none"
        )
    last = LIVENESS_MIB - SD_PIECE_MIB
    return (
        f"ok=1; for i in $(seq 0 {SD_PIECE_MIB} {last}); do "
        f"dd if=/dev/urandom of={LIVENESS} bs=1M count={SD_PIECE_MIB} seek=$i "
        f"conv=notrunc,fsync status=none || {{ ok=0; break; }}; sleep {SD_PAUSE}; "
        'done; [ "$ok" = 1 ]'
    )


#: The chord's keys, as QMP's send-key names them: pressed in this order and
#: released after QEMU's hold time.
CHORD_KEYS = ("ctrl", "alt", "backspace")
#: The gap between the two chords of the end, well inside the two seconds,
#: and the wait after a single chord, well outside them.
CHORD_GAP = 0.5
CHORD_ALONE = 3.0
#: How long the listener takes at most to open a device that appeared: its
#: rescan is a second.
LISTENER_RESCAN = 3.0


def chord(qmp: Any) -> None:
    """Ctrl+Alt+Backspace on the guest's keyboard, over QMP."""
    keys = [{"type": "qcode", "data": key} for key in CHORD_KEYS]
    qmp.send("send-key", {"keys": keys})


def _alive(machine: Any, what: str) -> list[str]:
    # With check_return=False the driver returns -1 whatever happened.
    status, _ = machine.execute("true", timeout=dt.timedelta(seconds=10))
    return [] if status == 0 else [f"{what}: the guest no longer answers"]


#: What logind and the desktop's lid handling must show before the lid row:
#: the lid powers off (or is ignored by a holder of the lid's lock, as GNOME's
#: and KDE's power managers hold it), and no sleep can be asked for, by
#: logind or a desktop, so nothing suspends before the listener acts.
LOGIND = (
    "busctl get-property org.freedesktop.login1 /org/freedesktop/login1 "
    "org.freedesktop.login1.Manager"
)
#: logind's answers for a sleep it will not take: "na" where the sleep is
#: off by configuration, "no" where the system cannot sleep at all (no
#: swap to hibernate to, which the session has none of).
NO_SLEEP = ('s "na"', 's "no"')
LOGIND_FACTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (f"{LOGIND} HandleLidSwitch", ('s "poweroff"',)),
    (f"{LOGIND} HandleLidSwitchExternalPower", ('s "poweroff"',)),
    (
        "busctl call org.freedesktop.login1 /org/freedesktop/login1 "
        "org.freedesktop.login1.Manager CanSuspend",
        NO_SLEEP,
    ),
    (
        "busctl call org.freedesktop.login1 /org/freedesktop/login1 "
        "org.freedesktop.login1.Manager CanSuspendThenHibernate",
        NO_SLEEP,
    ),
    # The driver runs every command under `set -e`: the refusal is read as
    # a word, not as `$?` after a command that already ended the shell.
    (
        "if systemctl suspend >/dev/null 2>&1; "
        "then echo suspended; else echo refused; fi",
        ("refused",),
    ),
)
#: The lock GNOME's gsd-power and KDE's PowerDevil take, so that logind
#: leaves the lid to them; held, the power-off can only be the listener's.
DESKTOP_LID_LOCK = (
    "(setsid systemd-inhibit --what=handle-lid-switch --who=desktop "
    "--why=lid --mode=block sleep infinity </dev/null >/dev/null 2>&1 &)"
)
#: How long logind takes no lid's close after its start, in seconds (its
#: ``HoldoffTimeoutSec``).
LOGIND_HOLDOFF = 30.0


def _listening(machine: Any) -> None:
    machine.wait_until_succeeds("systemctl is-active nails-endings.service", timeout=60)


def keyboards(devices: str) -> list[str]:
    """The bus of each input device in ``/proc/bus/input/devices`` that has a
    Backspace key: ``0011`` for PS/2, ``0003`` for USB. The ACPI buttons have a
    ``kbd`` handler too, but no such key."""
    found = []
    for device in devices.split("\n\n"):
        bus = re.search(r"^I: Bus=(\w+)", device, re.MULTILINE)
        keys = re.search(r"^B: KEY=.*?(\w+) *$", device, re.MULTILINE)
        if bus and keys and int(keys[1], 16) >> 14 & 1:
            found.append(bus[1])
    return found


#: How long a keyboard may take to appear, in seconds.
KEYBOARD_WAIT = 30


def keyboard(machine: Any, qmp: Any, kind: str) -> list[str]:
    """What is wrong with the session's keyboards: the cell's own, ``kind`` of
    :data:`nails_kexec.cells.KEYBOARDS`, must be there and no other. A
    ``usb-late`` one is plugged in here, where there was none."""

    def shown() -> list[str]:
        return keyboards(machine.succeed("cat /proc/bus/input/devices"))

    failures: list[str] = []
    if kind == "usb-late":
        if before := shown():
            failures.append(f"a keyboard before one was plugged in: buses {before}")
        plug = {"driver": "usb-kbd", "bus": "kbd.0"}
        unplug.ask(qmp, failures.append, "device_add", plug)
    name, bus = ("PS/2", "0011") if kind == "ps2" else ("USB", "0003")
    found: list[str] = []
    for _ in range(KEYBOARD_WAIT):
        found = shown()
        if found == [bus]:
            return failures
        time.sleep(1)
    _, usb = machine.execute(
        "grep -s . /sys/bus/usb/devices/*/product /sys/bus/usb/devices/*/authorized",
        check_return=False,
    )
    machine.log(f"kexec USB devices: {usb.strip()}")
    if bus not in found:
        return [*failures, f"no {name} keyboard in the session"]
    return [*failures, f"not one {name} keyboard in the session: buses {found}"]


def prepare_chord(machine: Any, qmp: Any) -> list[str]:
    """The listener runs, and one chord alone ends nothing."""
    _listening(machine)
    time.sleep(LISTENER_RESCAN)
    chord(qmp)
    time.sleep(CHORD_ALONE)
    return _alive(machine, "one chord")


def prepare_lid(machine: Any, qmp: Any) -> list[str]:
    """logind cannot suspend, the desktop's lid lock is held, and a lid closed
    from its start, then opened, ends nothing."""
    failures: list[str] = []
    _listening(machine)
    for command, wants in LOGIND_FACTS:
        _, out = machine.execute(command)
        if out.strip() not in wants:
            failures.append(f"logind: {command} printed {out.strip()!r}, not {wants!r}")
    machine.succeed(DESKTOP_LID_LOCK)
    machine.wait_until_succeeds(
        "systemd-inhibit --list --no-legend | grep -q handle-lid-switch", timeout=30
    )
    machine.succeed(
        f"(setsid {attacks.LID_SWITCH} </dev/null >/dev/console 2>&1 &)",
    )
    machine.wait_until_succeeds(f"test -s {attacks.LID_PID}", timeout=30)
    time.sleep(LISTENER_RESCAN)
    failures += _alive(machine, "a lid closed from its start")
    machine.succeed(f"kill -USR2 $(cat {attacks.LID_PID})")
    time.sleep(LISTENER_RESCAN)
    failures += _alive(machine, "a lid that opened")
    return failures


def prepare_lid_logind(machine: Any, qmp: Any) -> list[str]:
    """As :func:`prepare_lid`, then the desktop's lock goes, so that logind
    takes the next close too. The lock held until the lid was open, since
    logind powers off at a lid that is closed from its start."""
    failures = prepare_lid(machine, qmp)
    machine.succeed("pkill -x systemd-inhibit")
    machine.wait_until_succeeds(
        "! systemd-inhibit --list --no-legend | grep -q handle-lid-switch", timeout=30
    )
    time.sleep(LOGIND_HOLDOFF)
    return failures + _alive(machine, "an open lid with no lock")


#: What each quick ending's cell does before its end row.
QUICK: dict[str, Callable[[Any, Any], list[str]]] = {
    "end-chord": prepare_chord,
    "end-lid": prepare_lid,
    attacks.LID_LOGIND_END: prepare_lid_logind,
}


def _overlays(qemu_img: str, images: dict[str, str], work: Path) -> dict[str, Path]:
    made: dict[str, Path] = {}
    for drive_id, base in images.items():
        path = work / f"{drive_id}.qcow2"
        subprocess.run(
            [
                qemu_img,
                "create",
                "-q",
                "-f",
                "qcow2",
                "-F",
                "qcow2",
                "-b",
                base,
                str(path),
            ],
            check=True,
        )
        made[drive_id] = path
    return made


def _scan(
    qemu_img: str, images: dict[str, Path], tokens: tuple[str, ...], work: Path
) -> verdict.Canaries:
    hits: list[tuple[str, str]] = []
    for drive_id, path in images.items():
        raw = work / f"{drive_id}.raw"
        subprocess.run(
            [qemu_img, "convert", "-q", "-O", "raw", str(path), str(raw)], check=True
        )
        hits += [(drive_id, t) for t in sorted(verdict.scan(raw, tokens))]
        raw.unlink()
    scanned = frozenset(images)
    return verdict.Canaries(tokens, scanned, scanned, tuple(hits))


def run(
    create_machine: Callable[..., Any],
    inputs: Inputs,
    log: Callable[[str], None] = print,
) -> None:
    """Run the cell ``inputs`` names, and raise for anything that fails."""
    layout = load_layout(Path(inputs.layout))
    lane = cells.load(layout, Path(inputs.cells))
    cell = lane.cells[inputs.cell]
    work = Path(os.environ.get("TMPDIR", "/tmp")) / "kexec-cell"
    work.mkdir()
    images = _overlays(inputs.qemu_img, inputs.images, work)
    init_sha256 = hashlib.sha256(Path(inputs.init).read_bytes()).hexdigest()
    token = f"kexec-canary-{secrets.token_hex(16)}"
    window = bitmaps.Window(inputs.qemu_img, log)
    window.prepare([bitmaps.Image(i, p, "qcow2") for i, p in images.items()])
    machine = create_machine(
        cells.start_command(
            lane,
            cell,
            inputs.qemu,
            inputs.kernel,
            inputs.initrd,
            {i: str(p) for i, p in images.items()},
            paused=True,
        ),
        name="hidden",
    )
    whole(machine).start()
    qmp = bitmaps.DriverQmp(machine)
    window.start(qmp)
    outcome = Run()
    try:
        if cell.kind == "stop":
            _stop(machine, window, qmp, cell, outcome)
        else:
            _session(
                machine, window, qmp, lane, layout, cell, init_sha256, token, outcome
            )
    except Exception as e:  # noqa: BLE001 - the window is read and judged all the same
        outcome.fail(f"the run broke off: {type(e).__name__}: {e}")
        try:
            qmp.send("stop")
        except Exception as stop_error:  # noqa: BLE001
            outcome.fail(f"QEMU could not be stopped: {stop_error}")
    reads = window.finish(qmp)
    try:
        machine.send_monitor_command("quit")
    except Exception:  # noqa: BLE001 - QEMU may be gone already
        if machine.process is not None:
            machine.process.terminate()
    machine.wait_for_shutdown()
    window.closed()
    canaries = _scan(inputs.qemu_img, images, (lane.session, token), work)
    judged = verdict.judge(reads, cells.expect(cell, layout), canaries=canaries)
    for failure in outcome.failures:
        log(f"kexec cell: {failure}")
    log(f"kexec cell: {cell.name}: {'fail' if outcome.failures else 'pass'}")
    verdict.raise_on_kexec_findings(judged, log)
    if outcome.failures:
        raise AssertionError(f"{cell.name}: " + "; ".join(outcome.failures[:20]))
