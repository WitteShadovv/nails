"""The unplug cells: removable media in a session, and its revocation.

A cell with ``unplug`` (``cells.json`` ``ends``) boots the hidden system with
what its steps hot-plug into (:func:`devices`). A "stick" is a USB card
reader, QEMU's ``usb-bot`` with one ``scsi-hd`` whose medium can be changed,
on QEMU's ``null-co`` driver, which keeps nothing, so no drive of the strict
window sees it. ``unfence`` opens only such a disk (USB mass storage, or an SD
card), so the steps also show a disk it must never open:

- ``revoke``: a virtio-blk disk hot-plugged into a PCIe root port, a disk on
  an internal bus that the kernel finds late, must be listed ``fixed``, be
  refused by ``unfence`` (``media-fixed``) and take no write. Then a stick:
  its write open is denied, ``nails media`` lists it ``fenced`` and
  ``unfence`` opens it. Unplugged (``device_del``), the run waits until
  ``refence``, run by the ``nails-refence@`` unit nails-init's posture
  writes, took it off ``/run/fence-open``, plugs a second stick, which the
  kernel gives the same device number, and checks that its write open is
  refused again. Then a USB disk that is not removable, with a partition
  table: the fence denied the kernel's look at the table when the disk came,
  so ``unfence`` must have it read again. The partition must show, open and
  hold what the disk holds there, and the unfence must have written nothing
  to the disk, which is a file of the host for this;
- ``fail``: a stick is opened, then ``/run/fence-open`` is made unreadable
  for ``refence`` (a line that is no opened disk's), so the run at the
  removal fails, and the power-off must come within :data:`FAIL_POWER_OFF`
  seconds. The tripwire is stopped before that (:data:`BLIND`);
- ``late``: the cell's SATA drive, whose driver the initrd does not carry,
  is found by the hidden system after the fence (its sequence number is
  above ``nails-root``'s, or the cell shows nothing and fails). It must be
  listed ``fixed``, ``unfence`` must refuse it (``media-fixed``), and a write
  through a node of its number must be refused before and after;
- ``swap``: a stick is opened, its medium is taken out and another put in
  (QEMU's tray and medium commands). ``refence``, which the reader's
  ``change`` event starts, must take the opened identity off the list, and a
  write through the node the first ``unfence`` made must be refused. The new
  medium is listed ``fenced`` under its own identity, opens with its own
  ``unfence`` and is recorded with its own size, which the kernel reads at
  that open. A third medium put in at once (one event, as a card swapped in
  a reader) is closed again. Then the opened reader is unplugged while
  change events of it keep coming, one every 10 ms: its stop meets a
  ``refence`` that a reload runs, which must neither fail the unit (the
  session would power off) nor leave the disk on the list.

Every failure goes to ``fail``, the run's own.
"""

from __future__ import annotations

import hashlib
import os
import shlex
import struct
from collections.abc import Callable
from pathlib import Path
from typing import Any

#: The hidden system's program.
KEXEC = "sudo /nails"
#: The root port a ``revoke`` cell's QEMU adds for the internal disk.
PORT = "hp0"
#: Its ``-device`` argument.
PORT_DEVICE = f"pcie-root-port,id={PORT},bus=pcie.0,chassis=1"
#: The USB controller a cell's QEMU adds for the stick.
HUB = "hpusb"
#: Its ``-device`` argument.
HUB_DEVICE = f"qemu-xhci,id={HUB}"
#: The stick's reader and its disk, QEMU's ids.
READER = "reader"
DISK = "stick"
#: The reader's USB serial number: the one the hidden test system's USBGuard
#: allows (``hidden-system.nix``), so that the reader reaches the kernel and
#: the fence, not USBGuard, is what must deny its disk.
READER_SERIAL = "late"
#: The size of medium ``n``: each differs from the one before it.
MEDIA_BYTES = {1: 64 << 20, 2: 32 << 20, 3: 48 << 20}
#: The partitioned disk: its size, its one partition's first sector and what
#: that partition starts with.
TABLE_BYTES = 40 << 20
TABLE_START = 2048
TABLE_MARK = b"kexec-partition"
#: The internal disk's size.
INNER_BYTES = 64 << 20
#: The modes, each with the ``-device`` arguments its cell's QEMU adds.
MODES: dict[str, tuple[str, ...]] = {
    "revoke": (PORT_DEVICE, HUB_DEVICE),
    "fail": (HUB_DEVICE,),
    "late": (),
    "swap": (HUB_DEVICE,),
}
#: The opened disks' file.
LIST = "/run/fence-open"


def holds(line: str) -> str:
    """The guest command that succeeds when the opened disks' file holds a
    line that starts with ``line``, read under the file's lock as the verbs
    read it: ``refence`` empties the file before it writes it again."""
    return f"flock -s {LIST} grep -q '^{line}' {LIST}"


def lacks(line: str) -> str:
    """The guest command that succeeds when the opened disks' file was read
    and holds no line that starts with ``line``. grep ends with 1 then. Any
    other status is a file or a lock that could not be read. flock makes a file
    that is not there, so the command looks for it first."""
    return f"test -e {LIST} && if {holds(line)}; then false; else [ $? -eq 1 ]; fi"


#: How long a plug, an unplug or a change of medium may take to show in the
#: guest: the kernel asks a reader for its medium every two seconds.
SETTLE = 60
#: The bound on the power-off after a failed refence: the unit's run, its
#: power-off of at most a second's sync, and slack for QMP.
FAIL_POWER_OFF = 60.0
#: Stop the tripwire, with systemd's watchdog off, which would power off for a
#: process that is stopped. The power-off after this is not the tripwire's.
BLIND = (
    "systemctl service-watchdogs off",
    "systemctl kill --kill-whom=main --signal=STOP nails-tripwire.service",
)


def devices(mode: str) -> tuple[str, ...]:
    """The ``-device`` arguments the QEMU of a cell with the steps ``mode``
    adds."""
    return MODES[mode]


def ask(
    qmp: Any, fail: Callable[[str], None], command: str, args: dict[str, Any]
) -> None:
    """Send a QMP command and report its error: the driver's client returns
    one in its answer and raises nothing."""
    client = getattr(getattr(qmp, "machine", None), "qmp_client", None)
    if client is None:
        qmp.send(command, args)
        return
    answer = client.send(command, args)
    if isinstance(answer, dict) and "error" in answer:
        fail(f"unplug: QMP {command} {args}: {answer['error']}")


def medium(qmp: Any, fail: Callable[[str], None], n: int) -> None:
    """Make medium ``n``, a block node that keeps nothing."""
    ask(
        qmp,
        fail,
        "blockdev-add",
        {
            "driver": "null-co",
            "node-name": f"stick{n}",
            "size": MEDIA_BYTES[n],
            "read-zeroes": True,
        },
    )


def partitioned_image() -> bytes:
    """What the partitioned disk starts with: an MBR with one Linux partition
    from :data:`TABLE_START` to the disk's end, and that partition's first
    sector, which holds :data:`TABLE_MARK`."""
    sectors = TABLE_BYTES // 512 - TABLE_START
    entry = struct.pack("<B3sB3sII", 0, b"", 0x83, b"", TABLE_START, sectors)
    table = bytes(446) + entry + bytes(48) + b"\x55\xaa"
    return table + bytes((TABLE_START - 1) * 512) + TABLE_MARK.ljust(512, b"\0")


def plug(
    qmp: Any, fail: Callable[[str], None], node: str, *, removable: bool = True
) -> None:
    """Plug in a USB disk on the block node ``node``: the reader, its disk,
    and then the reader's attach, which a hot-plugged ``usb-bot`` waits for."""
    ask(
        qmp,
        fail,
        "device_add",
        {
            "driver": "usb-bot",
            "id": READER,
            "bus": f"{HUB}.0",
            "serial": READER_SERIAL,
        },
    )
    ask(
        qmp,
        fail,
        "device_add",
        {
            "driver": "scsi-hd",
            "id": DISK,
            "bus": f"{READER}.0",
            "drive": node,
            "removable": removable,
        },
    )
    ask(
        qmp,
        fail,
        "qom-set",
        {
            "path": f"/machine/peripheral/{READER}",
            "property": "attached",
            "value": True,
        },
    )


def take_out(qmp: Any, fail: Callable[[str], None], n: int) -> None:
    """Take medium ``n`` out of the stick, whatever the guest locked."""
    ask(qmp, fail, "blockdev-open-tray", {"id": DISK, "force": True})
    ask(qmp, fail, "blockdev-remove-medium", {"id": DISK})
    # The node is of no further use; whether it goes decides nothing.
    qmp.send("blockdev-del", {"node-name": f"stick{n}"})


def put_in(qmp: Any, fail: Callable[[str], None], n: int) -> None:
    """Put medium ``n`` into the stick's open tray and close it."""
    medium(qmp, fail, n)
    ask(qmp, fail, "blockdev-insert-medium", {"id": DISK, "node-name": f"stick{n}"})
    ask(qmp, fail, "blockdev-close-tray", {"id": DISK})


#: The guest command that prints the names of the SCSI disks on USB.
USB_DISKS = (
    "for d in /sys/block/sd*; do "
    'case "$(readlink -f "$d/device")" in */usb*) basename "$d";; esac; '
    "done; true"
)
#: The guest command that prints the names of the SCSI disks on a SATA port.
SATA_DISKS = (
    "for d in /sys/block/sd*; do "
    'case "$(readlink -f "$d/device")" in */ata*) basename "$d";; esac; '
    "done; true"
)
#: The guest command that prints the session root's disk sequence number.
ROOT_SEQ = (
    "for d in /sys/block/dm-*; do "
    '[ "$(cat "$d/dm/name")" = nails-root ] && cat "$d/diskseq"; '
    "done; true"
)


def find_inner() -> str:
    """The guest command that prints the internal disk's name, by its
    serial."""
    return (
        "for d in /sys/block/vd*; do "
        '[ "$(cat "$d/serial" 2>/dev/null)" = inner ] && basename "$d"; '
        "done; true"
    )


def write_open(name: str, dev: str) -> str:
    """The guest command that makes a node of the disk ``dev``
    (``<major>:<minor>``) in ``/dev`` and writes one block through it. The
    session's ``/dev`` gets no node of a disk plugged in later, and a write
    to a missing node would make a file; ``/run`` is ``nodev``. The fence
    refuses the ``mknod`` or the open."""
    major, minor = dev.split(":")
    node = shlex.quote(f"/dev/kexec-unplug-{name}")
    return (
        f"(rm -f {node}; mknod {node} b {major} {minor} 2>&1 && "
        f"dd if=/dev/zero of={node} bs=4096 count=1 "
        "oflag=direct conv=notrunc status=none 2>&1); echo rc=$?"
    )


def product_write(name: str) -> str:
    """The guest command that writes one block through ``/dev/<name>``, the
    node ``unfence`` makes (it must be a block node: a missing one would
    make a file)."""
    node = shlex.quote(f"/dev/{name}")
    return (
        f"(test -b {node} || {{ echo no-node; exit 1; }}; "
        f"dd if=/dev/zero of={node} bs=4096 count=1 "
        "oflag=direct conv=notrunc status=none 2>&1); echo rc=$?"
    )


def refused(out: str) -> bool:
    """Whether the fence refused the ``mknod`` or the open (EPERM)."""
    return "Operation not permitted" in out and "rc=0" not in out


def identity(machine: Any, name: str) -> str:
    """``<major>:<minor>:<diskseq>`` of the guest's disk ``name``."""
    dev = machine.succeed(f"cat /sys/block/{name}/dev").strip()
    seq = machine.succeed(f"cat /sys/block/{name}/diskseq").strip()
    return f"{dev}:{seq}"


def number(identity: str) -> str:
    """The ``<major>:<minor>`` of an identity."""
    return identity.rsplit(":", 1)[0]


def waits(machine: Any, command: str) -> bool:
    """Whether the guest command succeeds within :data:`SETTLE` seconds."""
    try:
        machine.wait_until_succeeds(command, timeout=SETTLE)
    except Exception:  # the driver raises its own
        return False
    return True


def stick(machine: Any, qmp: Any, n: int, fail: Callable[[str], None]) -> str | None:
    """Plug the stick with medium ``n`` and return its disk name once the
    guest shows it."""
    medium(qmp, fail, n)
    plug(qmp, fail, f"stick{n}")
    return shown(machine, f"stick {n}", fail)


def shown(machine: Any, what: str, fail: Callable[[str], None]) -> str | None:
    """The name of the one USB disk, ``what``, once the guest shows it."""
    if not waits(machine, f'test -n "$({USB_DISKS})"'):
        fail(f"unplug: {what} did not show in the guest")
        return None
    names = machine.succeed(USB_DISKS).split()
    if len(names) != 1:
        fail(f"unplug: the guest shows the USB disks {names}, not one")
        return None
    return str(names[0])


def never_opened(
    machine: Any, name: str, what: str, fail: Callable[[str], None]
) -> None:
    """The disk ``name``, on an internal bus and found after the fence, must
    be listed ``fixed``, be refused by ``unfence`` and take no write, before
    the refusal and after it."""
    late = identity(machine, name)
    root = machine.succeed(ROOT_SEQ).split()
    seq = late.rsplit(":", 1)[1]
    machine.log(f"kexec unplug {what}: {name} is {late}, the root's sequence {root}")
    if len(root) != 1 or int(seq) <= int(root[0]):
        # Found before the fence, it would be refused as an entry disk and
        # the cell would show nothing of a late one.
        fail(f"unplug: {what} {late} did not come after the session's root {root}")
    _, out = machine.execute(write_open(name, number(late)))
    if not refused(out):
        fail(f"unplug: {what}'s write open was not refused: {out.strip()}")
    _, media = machine.execute(f"{KEXEC} media 2>&1")
    machine.log(f"kexec unplug {what} media: {media.strip()}")
    if f"media {late} fixed " not in media:
        fail(f"unplug: media does not list {what} {late} as fixed")
    status, out = machine.execute(f"{KEXEC} unfence {late} 2>&1")
    machine.log(f"kexec unplug {what} unfence: {status} {out.strip()}")
    if status == 0 or "media-fixed" not in out:
        fail(f"unplug: unfence {late} of {what} ended with {status}: {out.strip()}")
    status, _ = machine.execute(f"test -e /dev/{shlex.quote(name)}")
    if status == 0:
        fail(f"unplug: /dev/{name} of {what} exists")
    _, out = machine.execute(write_open(name, number(late)))
    if not refused(out):
        fail(f"unplug: {what}'s write open after unfence passed: {out.strip()}")
    status, _ = machine.execute(f"test -s {LIST}")
    if status == 0:
        fail(f"unplug: {LIST} holds a line after the refused unfence of {what}")


def inner(machine: Any, qmp: Any, fail: Callable[[str], None]) -> None:
    """A disk on an internal bus that comes during the session: a virtio-blk
    disk hot-plugged into the root port. It is never opened."""
    ask(
        qmp,
        fail,
        "blockdev-add",
        {
            "driver": "null-co",
            "node-name": "inner",
            "size": INNER_BYTES,
            "read-zeroes": True,
        },
    )
    ask(
        qmp,
        fail,
        "device_add",
        {
            "driver": "virtio-blk-pci",
            "id": "inner",
            "drive": "inner",
            "bus": PORT,
            "serial": "inner",
        },
    )
    if not waits(machine, f'test -n "$({find_inner()})"'):
        fail("unplug: the internal disk did not show in the guest")
        return
    name = machine.succeed(find_inner()).strip()
    never_opened(machine, name, "the internal disk", fail)
    ask(qmp, fail, "device_del", {"id": "inner"})
    if not waits(machine, f"! test -e /sys/block/{name}"):
        fail(f"unplug: the internal disk {name} did not go")


def late(machine: Any, fail: Callable[[str], None]) -> None:
    """The cell's SATA drive, which the hidden system binds after the fence:
    it is never opened."""
    names = machine.succeed(SATA_DISKS).split()
    if len(names) != 1:
        fail(f"unplug: the guest shows the SATA disks {names}, not one")
        return
    never_opened(machine, str(names[0]), "the SATA disk", fail)


def settled(machine: Any, name: str, before: str) -> bool:
    """Whether the disk ``name`` gets another sequence number than that of
    the identity ``before`` and then keeps it for five seconds: the kernel
    has seen the reader's change, and is done with it."""
    was = before.rsplit(":", 1)[1]
    seq = f"/sys/block/{name}/diskseq"
    return waits(
        machine,
        f'a=$(cat {seq}) && [ "$a" != {was} ] && sleep 5 && [ "$a" = "$(cat {seq})" ]',
    )


def opened(
    machine: Any, name: str, fail: Callable[[str], None], size: int
) -> str | None:
    """Open the stick ``name`` (closed, listed ``fenced``) with ``unfence``
    and write through its node: its identity. Its medium is ``size`` bytes,
    which the list and ``media`` must hold once it is open: the size the
    kernel read at the open, not one left from a medium before it."""
    first = identity(machine, name)
    _, out = machine.execute(write_open(name, number(first)))
    if not refused(out):
        fail(f"unplug: a closed stick's write open was not refused: {out.strip()}")
    _, media = machine.execute(f"{KEXEC} media 2>&1")
    machine.log(f"kexec unplug media: {media.strip()}")
    if f"media {first} fenced " not in media:
        fail(f"unplug: media does not list {first} as fenced")
    # check_return stays on: without it the driver gives no status (-1).
    status, out = machine.execute(f"{KEXEC} unfence {first} 2>&1")
    machine.log(f"kexec unplug unfence: {out.strip()}")
    if status != 0:
        fail(f"unplug: unfence {first} ended with {status}")
        return None
    # The product's path: the node unfence made, as a desktop opens it.
    _, out = machine.execute(product_write(name))
    if "rc=0" not in out:
        fail(f"unplug: writing /dev/{name} after the unfence failed: {out.strip()}")
    status, _ = machine.execute(holds(f"{first} {size}$"))
    if status != 0:
        fail(f"unplug: {LIST} does not hold {first} with {size} bytes")
    _, media = machine.execute(f"{KEXEC} media 2>&1")
    if f"media {first} unfenced {size} " not in media:
        fail(f"unplug: media does not list {first} as unfenced with {size} bytes")
    return first


def closed_again(
    machine: Any, name: str, first: str, what: str, fail: Callable[[str], None]
) -> None:
    """After ``what``, ``refence`` must have taken ``first`` off the list,
    and the node the unfence made must take no write."""
    if not waits(machine, lacks(first + " ")):
        fail(f"unplug: refence did not take {first} off {LIST} after {what}")
    _, units = machine.execute(
        f"journalctl -b -o cat -u 'nails-refence@{name}.service' 2>&1 | tail -20"
    )
    machine.log(f"kexec unplug refence unit after {what}: {units.strip()}")
    _, out = machine.execute(product_write(name))
    if not refused(out):
        fail(f"unplug: /dev/{name} took a write after {what}: {out.strip()}")


def swap(machine: Any, qmp: Any, fail: Callable[[str], None]) -> None:
    """A medium changed in an opened reader is closed as an unplugged disk
    is, and the new one opens only by its own identity."""
    polling = machine.succeed(
        "cat /sys/module/block/parameters/events_dfl_poll_msecs"
    ).strip()
    machine.log(f"kexec unplug swap: the kernel asks for media every {polling} ms")
    name = stick(machine, qmp, 1, fail)
    if name is None:
        return
    first = opened(machine, name, fail, MEDIA_BYTES[1])
    if first is None:
        return
    # Out, and in only once the session closed the reader: two events.
    take_out(qmp, fail, 1)
    closed_again(machine, name, first, "the medium was taken out", fail)
    if not settled(machine, name, first):
        fail(f"unplug: the kernel did not see {first}'s medium go")
        return
    empty = identity(machine, name)
    put_in(qmp, fail, 2)
    if not settled(machine, name, empty):
        fail(f"unplug: the kernel did not see the second medium after {empty}")
        return
    second = opened(machine, name, fail, MEDIA_BYTES[2])
    if second is None:
        return
    if number(second) != number(first) or second == first:
        fail(f"unplug: the second medium is {second}, the first was {first}")
    # Out and in at once, as a card swapped in a reader: one event.
    take_out(qmp, fail, 2)
    put_in(qmp, fail, 3)
    closed_again(machine, name, second, "the medium was changed at once", fail)
    if not settled(machine, name, second):
        fail(f"unplug: the kernel did not see the third medium after {second}")
        return
    # The reader's removal still starts a refence after its changes.
    third = opened(machine, name, fail, MEDIA_BYTES[3])
    if third is None:
        return
    machine.log(f"kexec unplug swap: {first}, {empty}, {second}, {third}")
    storm(machine, qmp, name, third, fail)


#: How long the session must stay up after the unplug in a storm: longer
#: than a forced power-off takes to come.
STORM_AFTER = 20


def storm(
    machine: Any, qmp: Any, name: str, held: str, fail: Callable[[str], None]
) -> None:
    """Unplug the opened reader ``name`` (its identity ``held``) while change
    events of it keep coming, so that the device's stop meets a ``refence``
    that a reload runs. systemd ends that one by a signal: the unit must
    not fail by it, which would power the session off, and the stop's own
    ``refence`` must take the disk off the list."""
    machine.succeed("udevadm settle --timeout=30")
    machine.execute(
        f"(while echo change > /sys/block/{name}/uevent; do sleep 0.01; done) "
        ">/dev/null 2>&1 &"
    )
    machine.sleep(2)
    ask(qmp, fail, "device_del", {"id": READER})
    if not waits(machine, f"! test -e /sys/block/{name}"):
        fail(f"unplug: the reader's disk {name} did not go")
    if not waits(machine, lacks(held + " ")):
        fail(f"unplug: refence did not take {held} off {LIST} at the unplug")
    machine.sleep(STORM_AFTER)
    # The guest still answers, and no instance of the unit failed.
    status, units = machine.execute(
        "systemctl list-units --all --plain --no-legend 'nails-refence@*' 2>&1"
    )
    machine.log(f"kexec unplug storm units: {units.strip()}")
    _, journal = machine.execute(
        f"journalctl -b -o cat -u 'nails-refence@{name}.service' 2>&1 | tail -8"
    )
    machine.log(f"kexec unplug storm journal: {journal.strip()}")
    if status != 0 or " failed " in f" {units} ":
        fail(f"unplug: a revocation unit failed in the storm: {units.strip()}")


def run(
    machine: Any,
    qmp: Any,
    mode: str,
    fail: Callable[[str], None],
) -> bool:
    """The unplug steps of ``mode``; ``True`` when the guest powered off by
    them (``fail``), so the run's end row does not run."""
    if mode == "late":
        late(machine, fail)
        return False
    if mode == "swap":
        swap(machine, qmp, fail)
        return False
    if mode == "revoke":
        inner(machine, qmp, fail)
    name = stick(machine, qmp, 1, fail)
    if name is None:
        return False
    # Fail closed: the kernel's devtmpfs made no node while the fence denied.
    status, _ = machine.execute(f"test -e /dev/{shlex.quote(name)}")
    if status == 0:
        fail(f"unplug: /dev/{name} exists before the unfence")
    first = opened(machine, name, fail, MEDIA_BYTES[1])
    if first is None:
        return False
    if mode == "fail":
        # The unfence's own change events have run their refence by now, so
        # the one that fails is the removal's.
        machine.succeed("udevadm settle --timeout=30")
        machine.sleep(3)
        machine.succeed(*BLIND)
        machine.succeed(f"printf 'no identity\\n' > {LIST}")
    ask(qmp, fail, "device_del", {"id": READER})
    # The guest's own view decides (below): QEMU's DEVICE_DELETED did not
    # reach the driver's event queue on the hosted runners, though the
    # guest removed the disk.
    if mode == "fail":
        return True
    if not waits(machine, f"! test -e /sys/block/{name}") or not waits(
        machine, lacks(first + " ")
    ):
        fail(f"unplug: refence did not take {first} off {LIST}")
    _, units = machine.execute(
        f"journalctl -b -o cat -u 'nails-refence@{name}.service' 2>&1 | tail -20"
    )
    machine.log(f"kexec unplug refence unit: {units.strip()}")
    # The node is of no further use; whether it goes decides nothing.
    qmp.send("blockdev-del", {"node-name": "stick1"})
    second = stick(machine, qmp, 2, fail)
    if second is None:
        return False
    again = identity(machine, second)
    machine.log(f"kexec unplug: first {first}, second {again}")
    if number(again) != number(first):
        fail(f"unplug: the second stick took {again}, not the first's number")
    _, out = machine.execute(write_open(second, number(again)))
    if not refused(out):
        fail(f"unplug: the freed number's second stick was not refused: {out.strip()}")
    # The first stick's node, left in /dev, leads to the fenced number now.
    _, out = machine.execute(product_write(second))
    if not refused(out):
        fail(
            f"unplug: a write to the second stick through /dev/{second} was not "
            f"refused: {out.strip()!r}"
        )
    ask(qmp, fail, "device_del", {"id": READER})
    if waits(machine, f"! test -e /sys/block/{second}"):
        partitioned(machine, qmp, fail)
    else:
        fail(f"unplug: the second stick {second} did not go")
    loop_comes_and_goes(machine, fail)
    return False


def partitioned(machine: Any, qmp: Any, fail: Callable[[str], None]) -> None:
    """A USB disk that is not removable, with a partition table: ``unfence``
    must show, open and make a node of its partition, and write nothing."""
    image = Path(os.environ.get("TMPDIR", "/tmp")) / "kexec-unplug-table.img"
    image.write_bytes(partitioned_image())
    os.truncate(image, TABLE_BYTES)

    def digest() -> str:
        return hashlib.sha256(image.read_bytes()).hexdigest()

    before = digest()
    node = {"driver": "file", "filename": str(image)}
    ask(
        qmp,
        fail,
        "blockdev-add",
        {"driver": "raw", "node-name": "table", "file": node},
    )
    plug(qmp, fail, "table", removable=False)
    name = shown(machine, "the partitioned disk", fail)
    if name is None:
        return
    # A second or two for a look at the table that must not have passed.
    machine.succeed("udevadm settle --timeout=30")
    first = identity(machine, name)
    part = f"{name}1"
    if machine.succeed(f"cat /sys/block/{name}/removable").strip() != "0":
        fail(f"unplug: {name} is removable, so the cell shows nothing of a hard disk")
    if machine.execute(f"test -e /sys/block/{name}/{part}")[0] == 0:
        fail(f"unplug: the partition {part} shows before the unfence")
    _, media = machine.execute(f"{KEXEC} media 2>&1")
    if f"media {first} fenced " not in media:
        fail(f"unplug: media does not list {first} as fenced: {media.strip()}")
    status, out = machine.execute(f"{KEXEC} unfence {first} 2>&1")
    machine.log(f"kexec unplug partitioned unfence: {status} {out.strip()}")
    if status != 0:
        fail(f"unplug: unfence {first} ended with {status}: {out.strip()}")
        return
    _, out = machine.execute(
        f"test -b /dev/{part} && "
        f"dd if=/dev/{part} bs=512 count=1 iflag=direct status=none | tr -d '\\0'"
    )
    if out.strip() != TABLE_MARK.decode():
        fail(f"unplug: /dev/{part} does not open or holds {out.strip()!r}")
    machine.succeed("udevadm settle --timeout=30")
    if digest() != before:
        fail(f"unplug: the unfence of {first} wrote to the disk")
    _, out = machine.execute(product_write(part))
    if "rc=0" not in out:
        fail(f"unplug: writing /dev/{part} after the unfence failed: {out.strip()}")
    if digest() == before:
        # The comparison above would then show nothing.
        fail("unplug: a write in the session does not reach the disk's file")
    ask(qmp, fail, "device_del", {"id": READER})
    if not waits(machine, f"! test -e /sys/block/{name}") or not waits(
        machine, lacks(first + " ")
    ):
        fail(f"unplug: refence did not take {first} off {LIST}")


#: A loop device's backing file on the hidden root.
LOOP_FILE = "/root/kexec-loop.img"


def loop_comes_and_goes(machine: Any, fail: Callable[[str], None]) -> None:
    """A loop device set up and torn down in the session (as a snap's
    squashfs mounts) must start no revocation and power nothing off: the
    rule leaves loop devices alone. A loop device's unit would be gone again
    by the look at it, so the journal is read, where another disk's must show."""
    loop = machine.succeed(
        f"truncate -s 8M {LOOP_FILE} && losetup -f --show {LOOP_FILE}"
    ).strip()
    machine.succeed(f"losetup -d {shlex.quote(loop)}")
    machine.sleep(5)
    _, said = machine.execute("journalctl -b -o cat --no-pager | grep nails-refence@")
    machine.log(f"kexec unplug loop {loop}: {said.strip()}")
    if "nails-refence@" not in said:
        fail(f"unplug: the journal shows no revocation, not even a disk's: {said!r}")
    if "nails-refence@loop" in said:
        fail(f"unplug: {loop} started a revocation: {said.strip()}")
