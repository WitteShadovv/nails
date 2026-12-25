"""The access times of the decoy's files around ``check`` and ``activate``.

A read stamps a file's access time under ``relatime``, the default, only when
the stamp is older than the file's last change or more than a day old. A test
decoy is minutes old, so no read of its shows there: this module first sets
every access time of the decoy's root three days back, links and directories
too, and then compares every one of them around a command.

The comparison must not stamp anything itself, and what it cannot avoid must
not hide a read of the command it watches. So a process holds a mount
namespace in which every disk mount is ``noatime`` (:data:`HOLD`), and every
tool of the test runs from there; only the watched command goes back to the
decoy's own namespace (:func:`watched`, :func:`aged`). What a control command stamps the
same way (``nsenter``, the loader) is the harness's own and is taken off.

Any other program of the decoy can read a file at the same moment. A path
counts only when it was stamped in every one of :data:`TRIES` runs, each after
the access times were set back again: what the command reads, it reads every
time.

A whole session ends the decoy, so nothing there can compare: the decoy's
drive is read on the host instead, once the machine is off (:func:`offline`).
What an ordinary power-off of the decoy stamps the same way is taken off, one
of an owner who first unmounts and closes the volume (:func:`close`): its
going is a device event, at which systemd-udevd lists its rules' directories
and dates them. An entry sends the same event when it closes the volume. On a
real decoy the volume's opening has dated them already, and the closing dates
them again only a day later, with or without NAILS; here the opening comes
before the times are set back. The comparison cannot see a second event of the
entry's own that dates the same directories.
What each ordinary power-off stamps must not be missing after a session either.
The login records are compared too, and a listener shows whether a login prompt
still waited when the network card went away (:data:`LISTEN`).
"""

from __future__ import annotations

import re
import shlex
import struct
import subprocess
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from itertools import groupby
from math import ceil
from pathlib import Path
from typing import Any

from nails_e2e import blockwrites

from nails_kexec.bitmaps import MARK, DriverQmp
from nails_kexec.limit import Limit

#: How often a command that stamped something runs, to tell its own reads from
#: those of another program.
TRIES = 3
#: The most paths a failure names.
SHOWN = 40
#: Where the noatime namespace shows the root without what is mounted on it,
#: the file of the pid that holds the namespace, and the two listings.
ROOT = "/run/kexec-atimes/root"
PID = "/run/kexec-atimes/pid"
BEFORE = "/run/kexec-atimes/before"
AFTER = "/run/kexec-atimes/after"
#: When the access times were last set back, in seconds.
BEGUN = "/run/kexec-atimes/begun"
#: The pid of the program that keeps a command's scope alive.
KEPT = "/run/kexec-atimes/kept"
#: The file the control reads: a scan that does not show it sees nothing.
PROBE = "/etc/kexec-atimes-probe"
#: The account the plants belong to, which root does not own the files of.
HOME = "/home/kexec-atimes"
#: Files the entry reads on a decoy that has them, each with its text: the
#: settings of every directory it looks in, and a user's own keyring.
PLANTS = {
    PROBE: "probe",
    "/etc/clonetab": "# no device",
    "/etc/crypttab": "# no device",
    "/etc/crypttab.initramfs": "# no device",
    "/etc/default/kexec": "# no setting",
    "/etc/integritytab": "# no device",
    "/etc/veritytab": "# no device",
    "/etc/lvm/archive/other_00000-1.vg": "# no volume",
    "/etc/modprobe.d/kexec-atimes.conf": "# no setting",
    "/usr/lib/modprobe.d/kexec-atimes.conf": "# no setting",
    "/etc/systemd/system.conf.d/kexec-atimes.conf": "[Manager]",
    "/usr/lib/systemd/system.conf.d/kexec-atimes.conf": "[Manager]",
    f"{HOME}/.local/share/keyrings/login.keyring": "[keyring]",
    f"{HOME}/.bashrc": "# no setting",
    "/etc/nixos/configuration.nix": "{ }",
    "/etc/nixos/hosts/one.nix": "{ }",
    f"{HOME}/nixos/two.nix": "{ }",
    "/var/lib/udisks2/other": "# no disk",
}
#: Links in ``/etc/nixos`` and where each leads: a directory elsewhere, a file
#: beside it, a dangling one, and what a build leaves there, a link to a whole
#: system in the store. A lookup dates a link, and a listing its directory.
LINKS = {
    "/etc/nixos/mine": f"{HOME}/nixos",
    "/etc/nixos/flake.nix": "hosts/one.nix",
    "/etc/nixos/gone.nix": "nowhere",
    "/etc/nixos/result": "$(readlink -f /run/current-system)",
}
#: What the decoy itself holds that the entry reads, a link on NixOS, and the
#: directories it lists.
OWN = (
    *LINKS,
    "/etc/nixos",
    "/etc/nixos/hosts",
    "/etc/lvm/archive",
    "/etc/modprobe.d",
    "/var/lib/udisks2",
    "/etc/passwd",
    "/etc/os-release",
    "/etc/systemd/system.conf",
    # The link every name lookup and every unit of a NixOS decoy goes through.
    "/etc/static",
)


class AtimeError(Exception):
    """The scan could not be made."""


def plant(nixos: bool = True) -> list[str]:
    """The commands that write :data:`PLANTS` and the account; without
    ``nixos`` no account, which the installed system would get too, and
    nothing in ``/etc/nixos``, which is the cell's own then."""
    commands = [
        f"mkdir -p $(dirname {path}) && printf '%s\\n' {shlex.quote(text)} > {path}"
        for path, text in PLANTS.items()
        if nixos or not path.startswith("/etc/nixos/")
    ]
    if nixos:
        commands += [f"ln -sfn {to} {link}" for link, to in LINKS.items()]
        commands.append(
            f"echo 'atimes:x:1000:100::{HOME}:/run/current-system/sw/bin/bash' "
            ">> /etc/passwd"
        )
    return [*commands, f"chown -R 1000:100 {HOME}"]


#: The disk file systems of the decoys, as ``findmnt -t`` takes them.
DISKS = "ext4,btrfs,xfs"
#: Makes the namespace and stays in it. ``unshare`` makes its mounts private.
#: It lets go of the volume, which it would keep from closing.
HOLD = (
    f"mkdir -p {ROOT}; ! mountpoint -q {{volume}} || umount {{volume}} || exit 1; "
    f"for at in $(findmnt -rno TARGET -t {DISKS}); do "
    'mount -o remount,bind,noatime "$at" || exit 1; done; '
    f"mount --bind / {ROOT} || exit 1; "
    # Another disk or subvolume (Fedora's /home) shows below the root too; a
    # second mount of the root's own files (/nix/store) is there already.
    f"for at in $(findmnt -rno TARGET -t {DISKS}); do "
    '[ "$(stat -c %d "$at")" = "$(stat -c %d /)" ] || '
    f'mount --bind "$at" "{ROOT}$at" || exit 1; done; '
    f"echo $$ > {PID}.part && mv {PID}.part {PID}; exec sleep infinity"
)


def hold(volume: str) -> str:
    """The command that holds the namespace, without the mount ``volume``."""
    script = HOLD.replace("{volume}", volume)
    return f"exec unshare -m sh -c {shlex.quote(script)}"


def quiet(command: str) -> str:
    """``command`` as a shell runs it in the ``noatime`` namespace. Debian's
    ``sh`` is dash, which has no ``$(< file)``; ``cat`` would be a program of
    the decoy that is read outside the namespace."""
    enter = f'nsenter -t "$at" -m sh -c {shlex.quote(command)}'
    return f"{{ read -r at < {PID} && {enter}; }}"


#: Unmounts in the decoy's own namespace, from a program that was read whole
#: in the ``noatime`` one: a tool started there would date itself.
UNMOUNT = """import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
def must(result):
    if result:
        sys.exit(os.strerror(ctypes.get_errno()))
decoy = os.open("/proc/1/ns/mnt", os.O_RDONLY)
must(libc.setns(decoy, 0x20000))
must(libc.umount2(sys.argv[1].encode(), 0))
"""


def close(volume: str, command: str, nixos: bool = True) -> str:
    """Unmount ``volume`` and close it with ``command``, as an owner who uses
    an encrypted drive without NAILS does, and leave the access times of the
    tools alone: what is left is what the decoy itself reads at the drive's
    going. It waits first, because systemd-udevd looks at its directories at
    most once in three seconds."""
    if nixos:
        # The store, where the tools and their libraries are, is mounted
        # read-only, which keeps their access times.
        unmount = f"nsenter -t 1 -m umount {volume}"
    else:
        unmount = f"python3 -I -S -c {shlex.quote(UNMOUNT)} {volume}"
    return quiet(f"sleep 4 && {unmount} && {command}")


def watched(command: str) -> str:
    """``command`` in a scope of its own and in the decoy's own namespace,
    started by tools that run in the ``noatime`` one."""
    return quiet(f"systemd-run --scope --quiet nsenter -t 1 -m {command}")


def listing(to: str) -> str:
    """List every file of the root with its access time into ``to``."""
    return f"find {ROOT} -printf '%A@ /%P\\n' > {to}"


#: Set every access time three days back, but those of immutable files, which
#: keep theirs, and list them all.
AGE = (
    f"date +%s > {BEGUN}; "
    f"find {ROOT} -print0 | xargs -0 touch -h -a -d @$(($(date +%s) - 259200)) "
    f"2>/dev/null; {listing(BEFORE)}"
)
#: The paths of :data:`BEFORE` that were read since the access times were set
#: back: those whose time is another one now, and those another program read
#: before the first listing. A second read does not move such a time again, so
#: without them the control misses what the harness's own start reads. On NixOS
#: every name lookup goes through ``/etc/nsswitch.conf`` and the link
#: ``/etc/static``: the control showed the first and missed the second.
CHANGED = (
    f"{listing(AFTER)}; "
    f'awk -v begun="$(cat {BEGUN})" '
    '\'{ at = $1; sub(/^[^ ]* /, "") } NR == FNR { was[$0] = at; next } '
    f"($0 in was) && (was[$0] != at || at >= begun)' {BEFORE} {AFTER}"
)


#: Keep the scope up with a program that is no child of the command, which has
#: the command's place and may wait for its children. It holds no output open.
KEEP = f"(sleep infinity >/dev/null 2>&1 & echo $! > {KEPT})"
#: Let the scope end, and give systemd a second to be done with it before the
#: next times are set back.
RELEASE = (
    f"[ ! -e {KEPT} ] || "
    f'{{ read -r kept < {KEPT} && kill "$kept" && rm {KEPT} && sleep 1; }}'
)


def aged(command: str) -> str:
    """:func:`watched`, with every access time set back once the scope is up:
    what systemd and the services it asks read to start it is not counted, so
    a read of theirs hides none of the command's. The scope stays up after the
    command, until :data:`RELEASE`: systemd looks into ``/etc/systemd/system``
    when a scope ends, on NixOS through ``/etc/static``, and that would count
    for the control and hide the same read of a command."""
    script = f"{{ {AGE}; {KEEP}; }} </dev/null; exec nsenter -t 1 -m {command}"
    scope = "systemd-run --scope --quiet --expand-environment=no sh -c"
    return quiet(f"{scope} {shlex.quote(script)}")


def stamped(
    machine: Any, name: str, run: Callable[[], None], known: set[str] | None = None
) -> set[str]:
    """The paths of the decoy's root that have another access time since
    ``run``, an :func:`aged` command, set them back. The paths go to the log
    under ``name``. Who read what (:func:`readers`) follows only where it can
    explain something: when a path is not in ``known``, what the control
    stamped, and in the first control, which has no ``known``. There the record
    must hold the read of the probe, or it is dead and would explain nothing."""
    with bounded(machine, "reset"):
        machine.succeed(quiet(FORGET))
    run()
    paths = set(machine.succeed(quiet(CHANGED), timeout=600).splitlines())
    machine.log(f"{MARK}: atimes: {name} stamped {sorted(paths)}")
    lines: list[str] = []
    if known is None or paths - known:
        trace, whole = record(machine)
        found = events(trace)
        if known is None and whole and PROBE[1:] not in str(found):
            raise AtimeError(f"the trace recorded no read of {PROBE}")
        pids = " ".join(sorted({pid for _, pid, _, _ in found}, key=int))
        units = machine.succeed(quiet(UNITS.replace("PIDS", pids))) if pids else ""
        lines = readers(trace, units)
    machine.succeed(quiet(RELEASE))
    for line in lines:
        machine.log(f"{MARK}: atimes: {name}: {line}")
    return paths


#: The kernel's own record of who read what, in a trace buffer of the
#: harness's. ``read`` is the place where the kernel dates a file, link or
#: directory (``touch_atime``): the last two parts of its path, and the mount's
#: flags, which tell the harness's own ``noatime`` reads apart. ``name`` is
#: every absolute path below ``/etc`` or ``/var/run`` a program asks for. The
#: offsets are those of ``struct path``, ``vfsmount`` and ``dentry``. Each probe
#: is set up on its own: a kernel that refuses one still has the others.
TRACING = "/sys/kernel/tracing"
TRACE = f"{TRACING}/instances/kexec-atimes"
#: What of ``read`` is kept: the paths a control or a command was seen to date.
NAMES = (
    "static",
    "system",
    "group",
    "nsswitch.conf",
    "run",
    "issue",
    "network",
    "hwdb.bin",
    "rules.d",
    PROBE.rsplit("/", 1)[1],
)
PROBES = {
    "read": (
        "p:kexec_atimes/read touch_atime name=+0(+40(+8($arg1))):string "
        "parent=+0(+40(+24(+8($arg1)))):string flags=+16(+0($arg1)):x32",
        " || ".join(f'name == "{name}"' for name in NAMES),
    ),
    "name": (
        "r:kexec_atimes/name getname_flags name=+0(+0($retval)):string",
        'name ~ "/etc/*" || name ~ "/var/run*"',
    ),
}
WATCH = "; ".join(
    (
        f"mountpoint -q {TRACING} || mount -t tracefs nodev {TRACING}",
        f"mkdir -p {TRACE}",
        f"echo mono > {TRACE}/trace_clock",
        *(
            f"{{ echo {shlex.quote(probe)} >> {TRACING}/kprobe_events && "
            f"echo {shlex.quote(kept)} > {TRACE}/events/kexec_atimes/{event}/filter && "
            f"echo 1 > {TRACE}/events/kexec_atimes/{event}/enable; }} "
            f"|| echo no probe {event}"
            for event, (probe, kept) in PROBES.items()
        ),
        *(
            f"echo 1 > {TRACE}/events/sched/sched_process_{event}/enable "
            f"|| echo no event {event}"
            for event in ("exec", "fork")
        ),
    )
)
#: There once a read of the record never ended. The record is left alone then.
STUCK = "/run/kexec-atimes/stuck"
#: Empty the record and let it run.
FORGET = (
    f"[ ! -e {TRACE}/trace ] || [ -e {STUCK} ] || "
    f"{{ echo > {TRACE}/trace && echo 1 > {TRACE}/tracing_on; }}"
)
#: The seconds one read of the record may take, those the guest waits for it, and
#: the most bytes kept of it.
READ_LIMIT = 60
READ_WAIT = READ_LIMIT + 15
READ_BYTES = 8_000_000
#: The seconds the host waits for all of that. The guest's own limits end before.
HOST_WAIT = 180.0
#: The bytes of the record one answer carries. QEMU does not wait for a driver
#: that reads too slowly: it drops what the guest's shell says while the driver's
#: socket is full. That holds some 100 kB. A record in one answer can lose lines
#: that way, or its end, for which the driver then waits for ever.
PIECE = 32_768
#: What the log says of a read that was stopped or failed.
ENDED = "the read of the record ended with"
#: Say where each of these processes and their children stands in the kernel.
TELL = (
    'tell() { for p in "$@"; do '
    "echo $(cat /proc/$p/comm)-$p $(grep State: /proc/$p/status) "
    "in $(cat /proc/$p/wchan) $(cat /proc/$p/stack), "
    "$(tell $(cat /proc/$p/task/$p/children)); done; } 2>/dev/null"
)
#: Stop the record, write it to a file and print the file's name and size. A read
#: of a record that still runs can meet lines that are written over meanwhile. A
#: read or the stop may stand still where no signal ends it. So everything that
#: touches the record runs in the background and holds nothing of the driver's
#: shell open. The answer names what stood still, and where.
READERS = (
    f"{TELL}; to=/run/kexec-atimes/record.$$; "
    f'if [ -e {STUCK} ]; then echo "{ENDED} nothing before"; else '
    f"{{ {{ [ ! -e {TRACE}/trace ] || {{ echo 0 > {TRACE}/tracing_on && "
    f"timeout -k 5 {READ_LIMIT} sed '/^#/d' {TRACE}/trace; }} || "
    f'echo "{ENDED} $?"; }} | head -c {READ_BYTES} > "$to"; : > "$to.whole"; }} '
    "</dev/null >/dev/null 2>&1 & "
    f'n=0; while [ ! -e "$to.whole" ] && [ $n -lt {READ_WAIT} ]; '
    "do sleep 1; n=$((n + 1)); done; "
    'if [ -e "$to.whole" ]; then echo "$to $(wc -c < "$to")"; '
    f'else : > {STUCK}; echo "{ENDED} nothing:" $(tell $!); fi; fi'
)
#: What :data:`READERS` prints of a record that was read.
WRITTEN = re.compile(r"(/\S+) +(\d+)")
#: Print the unit of each of the record's programs that still runs.
UNITS = (
    "for p in PIDS; do "
    'if read -r unit < "/proc/$p/cgroup"; then echo "$p ${unit##*:}"; fi; '
    "done 2>/dev/null; true"
)
#: ``<program>-<pid> [cpu] flags seconds: event: what``.
EVENT = re.compile(r"^\s*(.+)-(\d+)\s+\[\d+\]\s+\S+\s+([\d.]+): (\w+): (.*)$", re.M)
#: What a whole ``read`` and a whole ``name`` say. The kernel writes ``(fault)``
#: for a text it could not read.
READ = re.compile(r'name="([^"]*)" parent="([^"]*)" flags=0x([0-9a-f]+)$')
NAME = re.compile(r'name="([^"]*)"$')
#: The ``MNT_NOATIME`` and ``MNT_READONLY`` of a mount's flags. A read on a
#: read-only mount, which many services have of ``/etc``, dates nothing.
NOATIME = 0x08
READONLY = 0x40


#: Where a read lies in a run, by how many ``find`` were started before it: one
#: sets the times back, the next lists them, and :data:`CHANGED` starts a last
#: one. Only a read during or after the first can be what a run stamped.
PHASES = ("before", "as the times are set back", "after")


@contextmanager
def bounded(machine: Any, what: str) -> Iterator[None]:
    """End the machine when ``what`` is done to the record takes too long. The
    guest's own limits do not help when the guest stands still or when the end of
    its answer is lost."""
    ends = Limit("access-time trace", machine, DriverQmp(machine), HOST_WAIT, what)
    try:
        yield
    finally:
        ends.end()


def record(machine: Any) -> tuple[str, bool]:
    """The kernel's record so far, which stops until :data:`FORGET`, and whether
    all of it was read. It helps whoever reads the log and judges nothing, so a
    read that fails is logged and breaks nothing off."""
    trace = ""
    with bounded(machine, "read"):
        status, said = machine.execute(quiet(READERS), timeout=READ_LIMIT + 30)
        if kept := WRITTEN.fullmatch(said.strip()):
            path, size = kept[1], int(kept[2])
            for at in range(ceil(size / PIECE)):
                piece = f"dd if={path} bs={PIECE} skip={at} count=1 2>/dev/null"
                trace += machine.execute(quiet(piece), timeout=30)[1]
            machine.execute(quiet(f"rm {path} {path}.whole"), timeout=30)
            said = trace[-200:].strip().rsplit("\n", 1)[-1]
    if status or not kept or ENDED in said:
        machine.log(f"{MARK}: atimes: the trace was not read ({status}): {said}")
        return trace, False
    if lost := max(0, size - len(trace.encode())):
        machine.log(f"{MARK}: atimes: {lost} of the trace's {size} bytes were lost")
        return trace, False
    if size >= READ_BYTES:
        machine.log(f"{MARK}: atimes: the trace was cut at {READ_BYTES} bytes")
        return trace, False
    return trace, True


def events(trace: str) -> list[tuple[str, str, str, str]]:
    """The reads and lookups of the record ``trace`` outside the harness's
    ``noatime`` mounts, in order: when (:data:`PHASES`), the pid, its program,
    and what. An event that is cut or names a fault is shown as it is."""
    found = []
    finds = 0
    for comm, pid, seconds, event, what in EVENT.findall(trace):
        at = f"{seconds} {PHASES[min(finds, len(PHASES) - 1)]}"
        if event == "sched_process_exec":
            finds += bool(re.search(r"filename=\S*/find( |$)", what))
        elif event == "read" and (said := READ.search(what)):
            name, parent, mount = said[1], said[2], int(said[3], 16)
            if not mount & NOATIME:
                where = " on a read-only mount" if mount & READONLY else ""
                found.append((at, pid, comm, f"read {parent}/{name}{where}"))
        elif event == "name" and (said := NAME.search(what)):
            found.append((at, pid, comm, f"asked for {said[1]}"))
        elif event in PROBES:
            found.append((at, pid, comm, f"left a broken {event}: {what}"))
    return found


def readers(trace: str, units: str) -> list[str]:
    """A line for each program and path of ``trace``, at its first read of
    each phase: with the program's unit from ``units`` while it still runs, else the
    programs that started it."""
    unit = dict(line.split(" ", 1) for line in units.splitlines() if " " in line)
    parent: dict[str, str] = {}
    ran: dict[str, str] = {}
    for comm, pid, _, event, what in EVENT.findall(trace):
        if event == "sched_process_fork" and (
            child := re.search(r"child_pid=(\d+)", what)
        ):
            parent[child[1]] = pid
            ran.setdefault(pid, comm)
        elif event == "sched_process_exec" and (
            file := re.search(r"filename=(\S+)", what)
        ):
            ran[pid] = file[1]

    def origin(pid: str) -> str:
        line: list[str] = []
        while pid in parent and pid not in unit and len(line) < 8:
            pid = parent[pid]
            line.append(f"{ran.get(pid, '?')}-{pid}")
        where = [f"in {unit[pid]}"] if pid in unit else []
        return " ".join(["from " + " < ".join(line)] * bool(line) + where)

    lines, seen = [], set()
    for at, pid, comm, what in events(trace):
        read = (pid, what, at.split(" ", 1)[1])
        if read not in seen:
            seen.add(read)
            lines.append(f"{at}: {comm}-{pid} ({origin(pid) or 'ended'}) {what}")
    broken = [
        line
        for line in trace.split("\n")
        if line.strip() and not line.startswith("#") and not EVENT.match(line)
    ]
    lines += [f"not a whole line: {line.strip()}" for line in broken[:SHOWN]]
    if len(broken) > SHOWN:
        lines.append(f"{len(broken) - SHOWN} more lines that are not whole")
    return lines


def judge_control(control: set[str]) -> list[str]:
    """What is wrong with the paths the control stamped: the probe it read
    must be there, and no other file the entry reads may be, since the
    comparison takes them off."""
    failures = []
    if PROBE not in control:
        failures.append(f"the access-time scan does not show the read of {PROBE}")
    hidden = sorted(control & ({*PLANTS, *OWN} - {PROBE}))
    if hidden:
        failures.append(f"the access-time control stamped {', '.join(hidden)}")
    return failures


def judge(name: str, runs: list[set[str]], control: set[str]) -> list[str]:
    """The failure of the command ``name``, whose ``runs`` stamped these
    paths: every path each of them stamped and the control did not."""
    own = sorted(set.intersection(*runs) - control) if runs else []
    if not own:
        return []
    more = f" and {len(own) - SHOWN} more" if len(own) > SHOWN else ""
    paths = ", ".join(own[:SHOWN])
    return [f"{name} changed {len(own)} access times: {paths}{more}"]


#: Succeeds once the boot is over and the network at rest: systemd has no job
#: left, a login prompt waits, the network has an address and none is still
#: being checked, and for five seconds no link and no address changed. A
#: prompt reads ``/etc/issue`` at each such change. Nor did the kernel send a
#: device event for five seconds: without a wireless regulatory database it
#: asks for one every 3.3 seconds, some ten times after the module loads, and
#: systemd-udevd lists its rules' directories at an event.
AT_REST = (
    '[ -z "$(systemctl list-jobs --no-legend)" ] && '
    "grep -qsx -e agetty -e .agetty-wrapped /proc/[0-9]*/comm && "
    '[ -n "$(ip -o -4 addr show scope global)" ] && '
    '[ -z "$(ip -o addr show tentative)" ] && '
    '[ -z "$(timeout 5 ip -o monitor link address)" ] && '
    """[ -z "$(timeout 5 udevadm monitor --kernel | grep '^KERNEL\\[')" ]"""
)
#: One device event, more than three seconds after the last. systemd-udevd
#: looks at an event, at most once in three seconds, whether its settings
#: changed, and reads them all again if so: the plant in ``/etc/modprobe.d`` is
#: such a change, which it must have taken up before the times are set back.
DEVICE_EVENT = "sleep 4; udevadm trigger --action=change --settle /dev/null"


def settle(machine: Any) -> None:
    """Wait for the boot, the network and systemd-udevd, so that what they
    read late is not dated in one run and not in another. Fails when they do
    not come to rest."""
    machine.wait_until_succeeds(AT_REST, timeout=120)
    machine.succeed(DEVICE_EVENT, timeout=60)


def prepare(
    machine: Any,
    detached: Callable[[Any, str, str], None],
    volume: str,
    nixos: bool = True,
) -> None:
    """The plants and the ``noatime`` namespace on a ``relatime`` decoy whose
    volume is mounted at ``volume``, and then a decoy at rest."""
    options = machine.succeed("findmnt -no OPTIONS /").strip().split(",")
    if "relatime" not in options:
        raise AtimeError(f"the decoy's root is not relatime: {options}")
    machine.succeed(*plant(nixos))
    detached(machine, "kexec-atimes", hold(volume))
    machine.wait_until_succeeds(f"test -s {PID}", timeout=60)
    said = machine.succeed(f"{quiet(WATCH)} 2>&1").strip()
    machine.log(f"{MARK}: atimes: the trace is set up: {said or 'all of it'}")
    settle(machine)


#: Set the access times back, read the probe and print the time before it all.
SINCE = f"date +%s && {AGE} && sync"


def since(succeed: Callable[[str], str]) -> int:
    """Age every access time and read the probe, which :func:`offline` must
    show; the decoy's clock just before. systemd-udevd looks at its rules'
    directories at a device event, and not within three seconds of its last
    look. After the wait a look from before the ageing holds none back, so the
    volume's closing dates them in every run, or an event before it has."""
    begun = int(succeed(quiet(SINCE)).split()[0])
    succeed(quiet("sleep 4"))
    succeed(f"read -r _ < {PROBE}")
    return begun


def _inodes(raw: Path, start: int, layout: Any) -> Iterator[tuple[int, int, int]]:
    """Each inode in use of the ext4 at ``start``: its number, its access
    time and the time it was made, in seconds."""
    size = layout.inode_size
    with raw.open("rb") as disk:
        for first, _, group in layout.tables:
            disk.seek(start + first * layout.block_size)
            table = disk.read(layout.inodes_per_group * size)
            for slot in range(len(table) // size):
                at = slot * size
                mode, atime, links = (
                    struct.unpack_from("<H", table, at)[0],
                    struct.unpack_from("<I", table, at + 8)[0],
                    struct.unpack_from("<H", table, at + 26)[0],
                )
                if mode and links:
                    made = struct.unpack_from("<I", table, at + 144)[0]
                    number = group * layout.inodes_per_group + slot + 1
                    yield number, atime, made


def offline(raw: Path, tools: dict[str, str], begun: int) -> set[str]:
    """The paths on the raw disk ``raw`` whose access time is ``begun`` or
    later, on every ext4 it holds. A file made since is not one the decoy had,
    so it does not count."""
    found: set[str] = set()
    for start, _, _ in blockwrites.partitions(str(raw), tools):
        device = f"{raw}?offset={start}" if start else str(raw)
        layout, _ = blockwrites._layout(device, tools)
        if layout is None or layout.inode_size < 160:
            continue
        inodes = [
            number
            for number, atime, made in _inodes(raw, start, layout)
            if atime >= begun and made < begun
        ]
        if not inodes:
            continue
        asked = "ncheck " + " ".join(map(str, inodes))
        out = subprocess.run(
            [tools["debugfs"], "-R", asked, device],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        named = blockwrites.parse_ncheck(out)
        # An inode with no path is a table slot no file has any more.
        paths = (blockwrites.RESERVED_INODES.get(i) or named.get(i) for i in inodes)
        found |= {path for path in paths if path}
    return found


#: Read when a network card goes away, and when a login prompt still waits then.
GONE = "/etc/kexec-link-gone"
GETTY = "/etc/kexec-link-getty"
#: Succeeds while a login prompt waits.
WAITS = "grep -qsx -e agetty -e .agetty-wrapped /proc/[0-9]*/comm"
#: Waits for the card's end as agetty does, which reads ``/etc/issue`` again.
#: That read shows only when the ordinary power-off had none by chance; these
#: two show each time.
LISTEN = (
    f"echo gone > {GONE}; echo getty > {GETTY}; "
    "ip -o monitor link | while read -r what _; do "
    '[ "$what" = Deleted ] || continue; '
    f"! {WAITS} || read -r _ < {GETTY}; "
    f"read -r _ < {GONE}; done"
)


def judge_link(name: str, run: set[str], entry: bool) -> list[str]:
    """What :data:`LISTEN` shows of the power-off ``name``, an entry's or an
    ordinary one's, which lets no card go."""
    if entry and GONE not in run:
        return [f"{name}: the listener saw no network card go"]
    if not entry and GONE in run:
        return [f"{name}: a network card went away"]
    if GETTY in run:
        return [f"{name}: a login prompt still waited when the network card went"]
    return []


def missing(name: str, runs: list[set[str]], controls: list[set[str]]) -> list[str]:
    """The failure of ``name`` for what an ordinary power-off stamps and it does
    not: every path each of ``controls`` stamped and none of ``runs`` did."""
    left = sorted(set.intersection(*controls).difference(*runs))
    if not left:
        return []
    more = f" and {len(left) - SHOWN} more" if len(left) > SHOWN else ""
    paths = ", ".join(left[:SHOWN])
    return [f"{name} leaves out {len(left)} access times: {paths}{more}"]


#: Written to the kernel log right before the power-off or the entry.
ORDER_FROM = "kexec-atimes: the end begins"
#: A line of the kernel log or of the journal on the console, with its time.
CONSOLE = re.compile(r"\[\s*\d+\.\d+\] (.*)")
#: logind's word that a power-off or a restart was asked for.
REQUEST = re.compile(r"systemd-logind\[\d+\]: .*requested from client")


def before_request(console: list[str]) -> list[str]:
    """What the decoy logged from :data:`ORDER_FROM` up to the request to end,
    without times and process numbers. An ordinary power-off logs nothing for
    its end there. The log must hold both ends of that stretch."""
    said: list[str] | None = None
    for line in console:
        text = re.sub(r"\x1b\[[0-9;]*m", "", line)
        if ORDER_FROM in text:
            said = []
        elif said is not None and (found := CONSOLE.search(text)):
            if REQUEST.search(found[1]):
                return said
            said.append(re.sub(r"\[\d+\]:", ":", found[1]).strip())
    raise ValueError("the console shows no request to end after the mark")


#: The files of the login records on a disk. ``utmp`` is in ``/run``.
WTMP = "/var/log/wtmp"
LOGINS = (WTMP, "/var/log/btmp", "/var/log/lastlog")
#: glibc's ``struct utmp`` on x86-64: its size, and the type, terminal, id,
#: user, signal and status in it.
UTMP = 384
RECORD = struct.Struct("<h2x4x32s4s32s256xhh")
BOOT_TIME, DEAD_PROCESS = 2, 8

Record = tuple[int, str, str, str, int, int]


def last_boot(data: bytes) -> list[Record]:
    """The records of ``wtmp`` from the last start on, without their times and
    process numbers. Prompts end side by side, so the ends that follow each
    other are sorted."""
    records: list[Record] = []
    for at in range(0, len(data) - UTMP + 1, UTMP):
        kind, line, name, user, signal, status = RECORD.unpack_from(data, at)
        if kind == BOOT_TIME:
            records = []
        text = [part.split(b"\0")[0].decode("latin-1") for part in (line, name, user)]
        records.append((kind, text[0], text[1], text[2], signal, status))
    ordered: list[Record] = []
    for dead, group in groupby(records, lambda record: record[0] == DEAD_PROCESS):
        run = list(group)
        ordered += sorted(run) if dead else run
    return ordered


def logins(raw: Path, tools: dict[str, str]) -> dict[str, Any]:
    """The login records on the raw disk ``raw``: ``wtmp``'s of the last start,
    and the others as they are."""
    found: dict[str, Any] = {}
    for start, _, _ in blockwrites.partitions(str(raw), tools):
        device = f"{raw}?offset={start}" if start else str(raw)
        if blockwrites._layout(device, tools)[0] is None:
            continue
        for path in LOGINS:
            out = subprocess.run(
                [tools["debugfs"], "-R", f"cat {path}", device],
                check=True,
                capture_output=True,
            ).stdout
            if out:
                found[path] = last_boot(out) if path == WTMP else out
    return found


def judge_logins(name: str, control: dict[str, Any], run: dict[str, Any]) -> list[str]:
    """The failures of ``name``'s login records against an ordinary
    power-off's."""
    ends = [record for record in control.get(WTMP, []) if record[0] == DEAD_PROCESS]
    if not ends:
        return ["an ordinary power-off recorded no end of a login prompt"]
    return [
        f"{name} leaves other records in {path}: {run.get(path)!r}, "
        f"not {control.get(path)!r}"
        for path in LOGINS
        if run.get(path) != control.get(path)
    ]


#: What an ordinary power-off must not read, or taking it off would hide the
#: entry's own read: the tool it calls after the question, and the units of a
#: stock kexec restart, which the entry must not have systemd load.
AFTER_YES = ("/bin/busctl", "/kexec.target", "/systemd-kexec.service")


def judge_off(control: set[str]) -> list[str]:
    """What is wrong with the paths an ordinary power-off stamped."""
    failures = []
    if PROBE not in control:
        failures.append(f"the drive's access times do not show the read of {PROBE}")
    hidden = sorted(path for path in control if path.endswith(AFTER_YES))
    if hidden:
        failures.append(f"an ordinary power-off reads {', '.join(hidden)}")
    return failures


def scan(
    machine: Any,
    detached: Callable[[Any, str, str], None],
    commands: dict[str, tuple[str, str]],
    volume: str,
    nixos: bool = True,
    timeout: int = 300,
) -> list[str]:
    """Run each of ``commands`` (an :func:`aged` command and the words it must
    print) and return the failures. ``detached`` starts a unit. The control is
    what each of :data:`TRIES` runs of nothing stamped, as for a command: a
    read another program made once hides nothing. The probe is read after each
    command too, so a listing that shows nothing fails there as well."""
    prepare(machine, detached, volume, nixos)

    def control_run() -> None:
        machine.succeed(aged("true"), f"read -r _ < {PROBE}")

    first = stamped(machine, "control 1", control_run)
    again = (
        stamped(machine, f"control {n + 1}", control_run, first)
        for n in range(1, TRIES)
    )
    control = first.intersection(*again)
    machine.log(f"{MARK}: atimes: the control stamped {sorted(control)}")
    failures = judge_control(control)
    longest = 0.0
    for name, (command, words) in commands.items():
        said: list[str] = []

        def run(command: str = command, said: list[str] = said) -> None:
            said.append(machine.execute(f"{command} 2>&1", timeout=timeout)[1])
            machine.succeed(f"read -r _ < {PROBE}")

        runs: list[set[str]] = []
        while len(runs) < TRIES and (not runs or set.intersection(*runs) - control):
            began = time.monotonic()
            runs.append(stamped(machine, f"{name} {len(runs) + 1}", run, control))
            longest = max(longest, time.monotonic() - began)
            if PROBE not in runs[-1]:
                failures.append(
                    f"{name} {len(runs)}: the scan does not show the read of {PROBE}"
                )
        machine.log(f"kexec atimes: {name} said: {said[0].strip()}")
        for out in said:
            if words not in out:
                failures.append(f"{name} did not say {words!r}: {out.strip()[-400:]}")
        failures += judge(name, runs, control)

    def idle_run() -> None:
        machine.succeed(quiet(AGE), timeout=600)
        machine.succeed(f"sleep {ceil(longest)}", timeout=ceil(longest) + 60)

    # Unjudged: what the decoy reads by itself in as long a time, with no
    # command and no scope.
    stamped(machine, f"idle for {ceil(longest)} s", idle_run, control)
    return failures
