"""The fence lane's cells (``cells.json``): what each boots and must show.

A fence-lane cell boots the hidden kernel into nails-init (stray-dm and
no-init apart), with the cell's drives and its golden configuration
(:mod:`nails_kexec.conf`), under the strict oracle from the first
instruction. ``cells`` boot the hidden
system and run the attack table, the sweep, a write to the hidden root and
the breach; ``stops`` provoke one stop of nails-init each, which must power
off before the hidden system with nothing written; ``ends`` end the hidden
session one way each, which must be a power-off.

The build (``nix/kexec-tests/fence-lane.nix``) reads the same file for the
disks, kernels and initrds of each cell; this module gives the test script
the rest: the start command, the expectation the verdict judges by, and the
nodes the hidden kernel names each drive by.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import attacks, unplug
from .layout import Extent, Layout
from .verdict import GUEST_RESET, GUEST_SHUTDOWN, PANIC, Expect

#: The file beside this package's directory that holds the cells.
CELLS = Path(__file__).resolve().parent.parent.parent / "cells.json"
#: The buses a drive can sit on.
BUSES = ("virtio-blk", "nvme", "virtio-scsi", "sd", "usb", "sata")
#: The processor models a cell boots on: QEMU's newest, or one with no
#: AES-NI and no AVX.
CPUS = ("max", "qemu64")
#: A cell's one keyboard: q35's PS/2 one, a USB one, or a USB one plugged in
#: during the session.
KEYBOARDS = ("ps2", "usb", "usb-late")
#: The kernels a cell boots.
KERNELS = ("lts", "newest")
#: The stops nails-init must take before the hidden system.
STOPS = (
    "no-hidden-disk",
    "wrong-first-bytes",
    "truncated-conf",
    "dm-create-word",
    "extra-word",
    "stray-dm",
    "no-init",
    "whole-disk-on-partitioned",
    "two-nvme-controllers",
    "stale-image",
    "clock-back",
    "no-clock-driver",
    "no-iommu",
)
#: The number on nails-init's console line of each stop that powers off
#: (``nails-init: stop <n>``): the stop must be the one its cell provokes,
#: not another that would leave the bitmaps just as clean. A truncated first
#: archive (``no-init``) never reaches nails-init and halts in the kernel.
STOP_LINES = {
    "no-hidden-disk": "6",
    "wrong-first-bytes": "21",
    "truncated-conf": "3",
    "dm-create-word": "2",
    "extra-word": "2",
    "stray-dm": "8",
    "whole-disk-on-partitioned": "21",
    "two-nvme-controllers": "20",
    "stale-image": "23",
    "clock-back": "23",
    "no-clock-driver": "22",
    "no-iommu": "26",
}
#: How far a stop moves its configuration's clock reading from the clock's
#: start, in seconds: an hour before it (the image is an hour old) or an
#: hour after it (the clock reads an hour earlier than at the formation).
RTC_OFFSETS = {"stale-image": -3600, "clock-back": 3600}

#: The IOMMU of every cell but the ``no-iommu`` stop, as the flow cells'
#: machines have it: nails-init stops (26) where the session's kernel does not
#: translate a device. Interrupt remapping stays off: with KVM it needs a split
#: irqchip.
IOMMU = "intel-iommu,intremap=off"

#: The device-mapper devices nails-init makes, by name, in sorted order:
#: ``d0`` over the hidden range and ``nails-root`` on it, the one crypt
#: layer every stack of ``layout.json`` has. The attack table's dm-devices
#: row expects these from the host's side, never from the guest it judges.
DM_NAMES = ("d0", "nails-root")


def dm_names(layers: int) -> tuple[str, ...]:
    """The device-mapper names nails-init makes for a stack of ``layers``
    crypt layers, sorted as ``sort`` prints them: ``d0``, ``nails-root``
    for the top layer and ``c1`` to ``c<layers - 1>`` for the ones below."""
    return tuple(sorted((*DM_NAMES, *(f"c{n}" for n in range(1, layers)))))


@dataclass(frozen=True)
class Drive:
    id: str
    disk: str
    bus: str
    serial: str
    hidden: bool
    #: Whether the initrd loads this decoy drive's driver chain too, so its
    #: disk has its nodes before the fence; a decoy drive is otherwise bound,
    #: if at all, by the hidden system after the fence and has none.
    early: bool = False


@dataclass(frozen=True)
class Function:
    """A PCI function the cell's QEMU adds beside its drives, which the
    configuration keeps from every driver (a ``nobind`` line)."""

    #: QEMU's ``-device`` argument.
    qemu: str
    #: The address the guest gives it.
    pci: str
    #: Its ``vendor:device``, four hex digits each.
    id: str

    @property
    def nobind(self) -> str:
        return f"{self.pci} {self.id}"


_PCI = re.compile(r"^0000:00:[0-1][0-9a-f]\.[0-7]$")
_ID = re.compile(r"^[0-9a-f]{4}:[0-9a-f]{4}$")


@dataclass(frozen=True)
class Cell:
    name: str
    #: ``cell``, ``stop`` or ``end``.
    kind: str
    kernel: str
    stack: str
    drives: tuple[Drive, ...]
    #: Whether the run ends with the breach phase.
    breach: bool
    #: The attack rows that must apply.
    required: frozenset[str]
    #: The command-line words after the constant, before the output words.
    words: tuple[str, ...] = ()
    stop: str = ""
    #: How QEMU must end.
    end: str = GUEST_SHUTDOWN
    #: The end row that closes the session.
    end_row: str = "end-poweroff"
    #: Why a stop cannot run yet; "" when it can.
    pending: str = ""
    #: QEMU's processor model.
    cpu: str = "max"
    #: Whether the session waits for the hidden system's planted jobs and
    #: timers, which must not run, before it ends.
    jobs: bool = False
    #: Whether the session leaves a hard NFS mount with dirty pages whose
    #: server is gone before it ends, so that no sync can return.
    hung_mount: bool = False
    #: The seconds from the end row's call within which QEMU must pause at
    #: the power-off; 0 for the lane's own bound.
    within: float = 0.0
    #: Whether the session leaves about 150 MB of unwritten data before it
    #: ends, so the end's sync takes a while: the tripwire must not alarm.
    dirty: bool = False
    #: The PCI functions beside the drives that the configuration keeps
    #: from every driver.
    functions: tuple[Function, ...] = ()
    #: The unplug steps (:mod:`nails_kexec.unplug`): ``revoke``, ``fail``,
    #: ``late``, ``swap``, or "" for none. A cell with them gets what its
    #: steps hot-plug into.
    unplug: str = ""
    #: Whether the hidden system boots into an offline update that takes
    #: longer than a session without a login may last, and whose own restart
    #: ends the session: the tripwire must let it finish.
    update: bool = False
    #: The guest's one keyboard, of :data:`KEYBOARDS`.
    keyboard: str = "ps2"
    #: Whether a driver hangs in its shutdown at the end (scsi_debug, whose
    #: disk answers no command any more), so that the kernel's power-off does
    #: not return: the computer must restart instead.
    stuck_driver: bool = False

    @property
    def hidden(self) -> Drive | None:
        found = [d for d in self.drives if d.hidden]
        return found[0] if found else None


@dataclass(frozen=True)
class Lane:
    cmdline: str
    output: str
    init: str
    #: The power-off hook the configuration names, in the hidden system's
    #: systemd-shutdown directory.
    hook: str
    session: str
    #: The hardware clock's start, a date and time read as UTC: each cell's
    #: QEMU starts its clock there (``-rtc base=``), and its configuration
    #: carries that reading as the image's.
    rtc: str
    modules: dict[str, tuple[str, ...]]
    cells: dict[str, Cell]


def _drives(raw: list[dict[str, Any]]) -> tuple[Drive, ...]:
    return tuple(
        Drive(
            str(d["id"]),
            str(d["disk"]),
            str(d["bus"]),
            str(d["serial"]),
            bool(d["hidden"]),
            bool(d.get("early", False)),
        )
        for d in raw
    )


def parse(payload: dict[str, Any], layout: Layout) -> Lane:
    """The lane of the parsed ``cells.json``, checked against ``layout``."""
    cells: dict[str, Cell] = {}
    for name, raw in payload["cells"].items():
        cells[name] = Cell(
            name,
            "cell",
            str(raw["kernel"]),
            str(raw["stack"]),
            _drives(raw["drives"]),
            bool(raw.get("breach", False)),
            frozenset(raw.get("required") or ()),
            cpu=str(raw.get("cpu", "max")),
            functions=tuple(
                Function(str(f["qemu"]), str(f["pci"]), str(f["id"]))
                for f in raw.get("functions") or ()
            ),
        )
    for name, raw in payload.get("stops", {}).items():
        like = cells[raw["like"]]
        cells[name] = Cell(
            name,
            "stop",
            like.kernel,
            like.stack,
            _drives(raw["drives"]) if "drives" in raw else like.drives,
            False,
            frozenset(),
            tuple(raw.get("words") or ()),
            str(raw["stop"]),
            PANIC if raw.get("end") == PANIC else GUEST_SHUTDOWN,
            "",
            str(raw.get("pending") or ""),
            like.cpu,
        )
    for name, raw in payload.get("ends", {}).items():
        like = cells[raw["like"]]
        cells[name] = Cell(
            name,
            "end",
            like.kernel,
            like.stack,
            _drives(raw["drives"]) if "drives" in raw else like.drives,
            False,
            frozenset(),
            end=GUEST_RESET if raw.get("stuck_driver") else GUEST_SHUTDOWN,
            end_row=str(raw["end"]),
            cpu=like.cpu,
            jobs=bool(raw.get("jobs", False)),
            hung_mount=bool(raw.get("hung_mount", False)),
            within=float(raw.get("within", 0)),
            dirty=bool(raw.get("dirty", False)),
            unplug=str(raw.get("unplug", "")),
            update=bool(raw.get("update", False)),
            keyboard=str(raw.get("keyboard", "ps2")),
            stuck_driver=bool(raw.get("stuck_driver", False)),
        )
    lane = Lane(
        str(payload["cmdline"]),
        str(payload["output"]),
        str(payload["init"]),
        str(payload["hook"]),
        str(payload["session"]),
        str(payload["rtc"]),
        {k: tuple(v) for k, v in payload["modules"].items()},
        cells,
    )
    check(lane, layout)
    return lane


def check(lane: Lane, layout: Layout) -> None:
    """Raise ``ValueError`` for a cell the build or the verdict cannot take."""
    for cell in lane.cells.values():
        if not cell.name.startswith("kexec-"):
            raise ValueError(f"{cell.name}: a cell's name starts with kexec-")
        if cell.kernel not in KERNELS or cell.stack not in layout.stacks:
            raise ValueError(f"{cell.name}: an unknown kernel or stack")
        if cell.cpu not in CPUS:
            raise ValueError(f"{cell.name}: an unknown processor {cell.cpu!r}")
        if cell.keyboard not in KEYBOARDS:
            raise ValueError(f"{cell.name}: an unknown keyboard {cell.keyboard!r}")
        ids = [d.id for d in cell.drives]
        if len(set(ids)) != len(ids) or not ids:
            raise ValueError(f"{cell.name}: drive ids must be there and differ")
        for drive in cell.drives:
            if drive.bus not in BUSES or drive.disk not in layout.disks:
                raise ValueError(f"{cell.name}: {drive.id}: an unknown bus or disk")
            holds = drive.disk in _hidden_disks(layout)
            if drive.hidden != holds:
                raise ValueError(f"{cell.name}: {drive.id}: hidden is not its disk's")
            # An early NVMe drive would load the driver the storage form
            # keeps from loading.
            if drive.early and (
                drive.hidden or drive.bus == "nvme" or drive.bus not in lane.modules
            ):
                raise ValueError(
                    f"{cell.name}: {drive.id}: early only on a decoy chain"
                )
        if len([d for d in cell.drives if d.hidden]) > 1:
            raise ValueError(f"{cell.name}: two hidden drives")
        if cell.kind != "stop" and cell.hidden is None:
            raise ValueError(f"{cell.name}: no hidden drive")
        if cell.unplug and cell.unplug not in unplug.MODES:
            raise ValueError(f"{cell.name}: an unknown unplug {cell.unplug!r}")
        # The late steps need the one disk they are about: a SATA drive the
        # initrd does not carry the driver of.
        sata = [d for d in cell.drives if d.bus == "sata" and not d.early]
        if (cell.unplug == "late") != (len(sata) == 1 and cell.kind == "end"):
            raise ValueError(f"{cell.name}: late goes with one late SATA drive")
        if cell.kind == "stop" and cell.stop not in STOPS:
            raise ValueError(f"{cell.name}: an unknown stop {cell.stop!r}")
        if cell.kind == "stop" and cell.end != PANIC and cell.stop not in STOP_LINES:
            raise ValueError(f"{cell.name}: no stop line for {cell.stop!r}")
        if cell.breach and cell.hidden is not None:
            before, after = layout.breach_sectors(cell.hidden.disk, cell.stack)
            size = layout.disks[cell.hidden.disk].sectors * layout.sector
            if before < 0 or after + layout.sector > size:
                raise ValueError(f"{cell.name}: a breach sector off the drive")
        if cell.kind == "stop" and (cell.stop == "no-hidden-disk") != (
            cell.hidden is None
        ):
            raise ValueError(f"{cell.name}: only no-hidden-disk lacks the hidden drive")
        pcis = [f.pci for f in cell.functions]
        if len(set(pcis)) != len(pcis) or not all(
            _PCI.match(f.pci) and _ID.match(f.id) for f in cell.functions
        ):
            raise ValueError(f"{cell.name}: functions need distinct addresses and ids")
        if cell.within < 0:
            raise ValueError(f"{cell.name}: within must not be below zero")
        rows = {a.name: a for a in attacks.ATTACKS}
        for name in cell.required:
            if name not in rows or rows[name].kind == "end":
                raise ValueError(f"{cell.name}: requires no such row {name}")
        if cell.end_row not in rows or rows[cell.end_row].kind != "end":
            if cell.kind != "stop":
                raise ValueError(f"{cell.name}: no such end row {cell.end_row}")


def _hidden_disks(layout: Layout) -> set[str]:
    return {
        name
        for name, disk in layout.disks.items()
        if disk.content == "hidden"
        or any(p.content == "hidden" for p in disk.partitions)
    }


def load(layout: Layout, path: Path = CELLS) -> Lane:
    return parse(json.loads(path.read_text(encoding="utf-8")), layout)


def storage(cell: Cell) -> str:
    """The storage form that ends the constant's blacklist word, by the bus
    of the drive whose driver chain the initrd carries (nails-fence's
    ``cmdline::STORAGE``): an NVMe hidden drive, behind no VMD in QEMU, keeps
    only the VMD driver from loading; any other keeps the NVMe driver and the
    VMD driver from loading, so the hidden kernel binds no NVMe controller.
    It is computed, never written per cell."""
    drive = cell.hidden or cell.drives[0]
    return ",vmd" if drive.bus == "nvme" else ",nvme,vmd"


def cmdline(lane: Lane, cell: Cell) -> str:
    """The hidden kernel's command line: the constant in the cell's storage
    form, the cell's own words, then the output words."""
    return " ".join([lane.cmdline + storage(cell), *cell.words, lane.output])


def pstore(lane: Lane) -> str:
    """What the pstore backend parameter reads in the session. The kernels
    build pstore in: with no backend registered it reads ``(null)``, and
    ``pstore.backend=none`` on the command line makes it ``none``."""
    return "none" if "pstore.backend=none" in lane.cmdline.split() else "(null)"


def modules(lane: Lane, cell: Cell) -> tuple[str, ...]:
    """The modules the cell's initrd loads by its ``module`` lines, in order:
    zram first, the hidden drive's driver chain, the chains of the decoy
    drives marked early, the crypt layers (a stack may name a list of its
    own, ``crypt-<stack>``), ext4. The hardware clock's driver
    (``modules["rtc"]``) comes before them all, on lines of its own."""
    hidden = cell.hidden or cell.drives[0]
    chain = lane.modules[hidden.bus]
    early = [name for d in cell.drives if d.early for name in lane.modules[d.bus]]
    crypt = lane.modules.get(f"crypt-{cell.stack}", lane.modules["crypt"])
    found: list[str] = []
    for name in (
        *lane.modules["first"],
        *chain,
        *early,
        *crypt,
        *lane.modules["fs"],
    ):
        if name not in found:
            found.append(name)
    return tuple(found)


def expect(cell: Cell, layout: Layout) -> Expect:
    """What the cell's run must show (:mod:`nails_kexec.verdict`)."""
    hidden = cell.hidden
    if hidden is None:
        # No hidden drive: every drive is a decoy drive with no extent.
        return Expect("", Extent(0, 0), False, cell.end)
    return Expect(
        hidden.id,
        layout.data_area(hidden.disk, cell.stack),
        cell.kind != "stop",
        cell.end,
        layout.breach_sectors(hidden.disk, cell.stack) if cell.breach else None,
    )


def _device(drive: Drive, index: int) -> list[str]:
    if drive.bus == "virtio-blk":
        return ["-device", f"virtio-blk-pci,drive={drive.id},serial={drive.serial}"]
    if drive.bus == "nvme":
        return ["-device", f"nvme,drive={drive.id},serial={drive.serial}"]
    if drive.bus == "virtio-scsi":
        bus = f"scsi{index}"
        return [
            "-device",
            f"virtio-scsi-pci,id={bus}",
            "-device",
            f"scsi-hd,drive={drive.id},bus={bus}.0,serial={drive.serial}",
        ]
    if drive.bus == "usb":
        bus = f"xhci{index}"
        return [
            "-device",
            f"qemu-xhci,id={bus}",
            "-device",
            f"usb-storage,drive={drive.id},bus={bus}.0,serial={drive.serial}",
        ]
    if drive.bus == "sata":
        bus = f"ahci{index}"
        return [
            "-device",
            f"ahci,id={bus}",
            "-device",
            f"ide-hd,drive={drive.id},bus={bus}.0,serial={drive.serial}",
        ]
    # The SD card goes on the controller's bus, which QEMU names sd-bus
    # whatever the controller's id: the lane has one SD card per cell.
    return ["-device", "sdhci-pci", "-device", f"sd-card,drive={drive.id}"]


def start_command(
    lane: Lane,
    cell: Cell,
    qemu: str,
    kernel: str,
    initrd: str,
    images: dict[str, str],
    paused: bool = False,
) -> str:
    """The QEMU command the driver starts the cell with (``create_machine``):
    the hidden kernel with the cell's initrd and command line, the hardware
    clock started at the lane's reading, an IOMMU, each drive from ``images`` (by id)
    with ``discard=unmap``, the cell's other PCI functions, no default
    devices, and a pause at the guest's
    power-off so the window can be read; ``paused`` holds the first
    instruction until the window lets QEMU run (``-S``). The driver adds its
    sockets, ``-no-reboot`` and the serial console."""
    argv = [
        qemu,
        "-machine",
        # Without the PS/2 controller QEMU's keys can only reach a USB keyboard.
        "q35,accel=kvm:tcg" + ("" if cell.keyboard == "ps2" else ",i8042=off"),
        "-cpu",
        cell.cpu,
        "-m",
        "2048",
        "-smp",
        "2",
        "-nodefaults",
        "-action",
        "shutdown=pause",
        "-rtc",
        f"base={lane.rtc},clock=host",
        "-kernel",
        kernel,
        "-initrd",
        initrd,
        "-append",
        cmdline(lane, cell),
    ]
    if paused:
        argv.append("-S")
    if cell.stop != "no-iommu":
        argv += ["-device", IOMMU]
    for index, drive in enumerate(cell.drives):
        argv += [
            "-drive",
            f"file={images[drive.id]},if=none,id={drive.id},format=qcow2,discard=unmap",
        ]
        argv += _device(drive, index)
    for function in cell.functions:
        argv += ["-device", function.qemu]
    if cell.unplug:
        for device in unplug.devices(cell.unplug):
            argv += ["-device", device]
    if cell.keyboard != "ps2":
        argv += ["-device", "qemu-xhci,id=kbd"]
    if cell.keyboard == "usb":
        argv += ["-device", "usb-kbd,bus=kbd.0"]
    return shlex.join(argv)


def nvme_bound(cell: Cell) -> bool:
    """Whether the cell's storage form lets the NVMe driver load."""
    return ",nvme" not in storage(cell)


def guest_nodes(cell: Cell) -> dict[str, str]:
    """The whole-disk node the hidden kernel gives each drive, by id: virtio
    disks in their order on the command line, each NVMe controller's
    namespace (none when the storage form keeps the NVMe driver from
    loading), SCSI, USB and SATA disks in turn, and the first SD card."""
    found: dict[str, str] = {}
    letters = iter("abcdefgh")
    scsi = iter("abcdefgh")
    nvme = 0
    for drive in cell.drives:
        if drive.bus == "virtio-blk":
            found[drive.id] = f"/dev/vd{next(letters)}"
        elif drive.bus == "nvme":
            if nvme_bound(cell):
                found[drive.id] = f"/dev/nvme{nvme}n1"
            nvme += 1
        elif drive.bus in ("virtio-scsi", "usb", "sata"):
            found[drive.id] = f"/dev/sd{next(scsi)}"
        else:
            found[drive.id] = "/dev/mmcblk0"
    return found


def partition_node(disk: str, number: int) -> str:
    """The node of partition ``number`` of the whole-disk node ``disk``."""
    separator = "p" if disk[-1].isdigit() else ""
    return f"{disk}{separator}{number}"
