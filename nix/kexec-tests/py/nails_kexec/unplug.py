"""The unplug cells: removable media in a session, and its revocation.

A cell with ``unplug`` (``cells.json`` ``ends``) boots the hidden system with
a PCIe root port free for hot-plug. In the session the run plugs in a
"stick" (a virtio-blk disk on QEMU's ``null-co`` driver, which keeps nothing,
so no drive of the strict window sees it), and checks that the fence denies
its write open, that ``nails-kexec media`` lists it as ``fenced`` and that
``nails-kexec unfence`` opens it. Then it unplugs the stick (``device_del``)
and:

- ``revoke``: waits until ``refence``, run by the ``nails-refence@`` unit
  nails-init's posture writes, took the identity off ``/run/fence-open``,
  plugs a second stick into the same port, which the kernel gives the same
  device number, and checks that its write open is refused again;
- ``fail``: first makes ``/run/fence-open`` unreadable for ``refence`` (a
  line that is no identity), so the run at the removal fails, and requires
  the power-off within :data:`FAIL_POWER_OFF` seconds.

Every failure goes to ``fail``, the run's own.
"""

from __future__ import annotations

import shlex
from collections.abc import Callable
from typing import Any

#: The hidden system's nails-kexec.
KEXEC = "/usr/local/sbin/nails-kexec"
#: The root port the cell's QEMU adds for the stick.
PORT = "hp0"
#: Its ``-device`` argument.
PORT_DEVICE = f"pcie-root-port,id={PORT},bus=pcie.0,chassis=1"
#: The stick's size.
STICK_BYTES = 64 << 20
#: The opened identities' file.
LIST = "/run/fence-open"
#: How long a plug or an unplug may take to show in the guest.
SETTLE = 60
#: The bound on the power-off after a failed refence: the unit's run, its
#: power-off of at most a second's sync, and slack for QMP.
FAIL_POWER_OFF = 60.0


def plug(qmp: Any, n: int) -> None:
    """Plug stick ``n`` into the root port."""
    qmp.send(
        "blockdev-add",
        {
            "driver": "null-co",
            "node-name": f"stick{n}",
            "size": STICK_BYTES,
            "read-zeroes": True,
        },
    )
    qmp.send(
        "device_add",
        {
            "driver": "virtio-blk-pci",
            "id": "stick",
            "drive": f"stick{n}",
            "bus": PORT,
            "serial": f"stick{n}",
        },
    )


def find(n: int) -> str:
    """The guest command that prints stick ``n``'s disk name, by its serial."""
    return (
        "for d in /sys/block/vd*; do "
        f'[ "$(cat $d/serial 2>/dev/null)" = stick{n} ] && basename $d; '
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


def stick(machine: Any, qmp: Any, n: int, fail: Callable[[str], None]) -> str | None:
    """Plug stick ``n`` and return its disk name once the guest shows it."""
    plug(qmp, n)
    try:
        machine.wait_until_succeeds(f"test -n \"$({find(n)})\"", timeout=SETTLE)
    except Exception:  # the driver raises its own
        fail(f"unplug: stick {n} did not show in the guest")
        return None
    return machine.succeed(find(n)).strip()


def run(
    machine: Any,
    qmp: Any,
    mode: str,
    fail: Callable[[str], None],
) -> bool:
    """The unplug steps of ``mode``; ``True`` when the guest powered off by
    them (``fail``), so the run's end row does not run."""
    name = stick(machine, qmp, 1, fail)
    if name is None:
        return False
    first = identity(machine, name)
    dev = first.rsplit(":", 1)[0]
    _, out = machine.execute(write_open(name, dev))
    if not refused(out):
        fail(f"unplug: a new stick's write open was not refused: {out.strip()}")
    # Fail closed: the kernel's devtmpfs made no node while the fence denied.
    status, _ = machine.execute(f"test -e /dev/{shlex.quote(name)}")
    if status == 0:
        fail(f"unplug: /dev/{name} exists before the unfence")
    _, media = machine.execute(f"{KEXEC} media 2>&1")
    machine.log(f"kexec unplug media: {media.strip()}")
    if f"media {first} fenced " not in media:
        fail(f"unplug: media does not list {first} as fenced")
    # check_return stays on: without it the driver gives no status (-1).
    status, out = machine.execute(f"{KEXEC} unfence {first} 2>&1")
    machine.log(f"kexec unplug unfence: {out.strip()}")
    if status != 0:
        fail(f"unplug: unfence {first} ended with {status}")
        return False
    # The product's path: the node unfence made, as a desktop opens it.
    _, out = machine.execute(product_write(name))
    if "rc=0" not in out:
        fail(f"unplug: writing /dev/{name} after the unfence failed: {out.strip()}")
    if mode == "fail":
        machine.succeed(f"printf 'no identity\\n' > {LIST}")
    qmp.send("device_del", {"id": "stick"})
    # The guest's own view decides (below): QEMU's DEVICE_DELETED did not
    # reach the driver's event queue on the hosted runners, though the
    # guest removed the disk.
    if mode == "fail":
        return True
    try:
        machine.wait_until_succeeds(f"! test -e /sys/block/{name}", timeout=SETTLE)
        machine.wait_until_succeeds(f"! grep -qx {first} {LIST}", timeout=SETTLE)
    except Exception:
        fail(f"unplug: refence did not take {first} off {LIST}")
    _, units = machine.execute(
        f"journalctl -b -o cat -u 'nails-refence@{name}.service' 2>&1 | tail -20"
    )
    machine.log(f"kexec unplug refence unit: {units.strip()}")
    qmp.send("blockdev-del", {"node-name": "stick1"})
    second = stick(machine, qmp, 2, fail)
    if second is None:
        return False
    again = identity(machine, second)
    machine.log(f"kexec unplug: first {first}, second {again}")
    if again.rsplit(":", 1)[0] != first.rsplit(":", 1)[0]:
        fail(f"unplug: the second stick took {again}, not the first's number")
    _, out = machine.execute(write_open(second, again.rsplit(":", 1)[0]))
    if not refused(out):
        fail(f"unplug: the freed number's second stick was not refused: {out.strip()}")
    # The first stick's node, left in /dev, leads to the fenced number now.
    _, out = machine.execute(product_write(second))
    if "rc=0" in out:
        fail(f"unplug: /dev/{second} wrote to the second stick: {out.strip()}")
    loop_comes_and_goes(machine, fail)
    return False


#: A loop device's backing file on the hidden root.
LOOP_FILE = "/root/kexec-loop.img"


def loop_comes_and_goes(machine: Any, fail: Callable[[str], None]) -> None:
    """A loop device set up and torn down in the session (as a snap's
    squashfs mounts) must start no revocation and power nothing off: the
    rule leaves loop devices alone."""
    loop = machine.succeed(
        f"truncate -s 8M {LOOP_FILE} && losetup -f --show {LOOP_FILE}"
    ).strip()
    machine.succeed(f"losetup -d {shlex.quote(loop)}")
    machine.sleep(5)
    # The guest still answers, and no instance of the unit is there.
    _, units = machine.execute(
        "systemctl list-units --all --plain 'nails-refence@loop*'"
    )
    machine.log(f"kexec unplug loop {loop}: {units.strip()}")
    if "nails-refence@loop" in units:
        fail(f"unplug: {loop} started a revocation: {units.strip()}")
