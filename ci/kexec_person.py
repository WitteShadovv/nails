"""Runs on the decoy of a clone cell, as root: a person at a terminal, and what
a command changed.

``ci/kexec_guide.py`` copies this file into the decoy's RAM and starts it with
``python3 -I -S``. Its one argument is the verb, and its input is a JSON object:

- ``type`` runs ``call`` on a terminal of its own as ``user``, with no shell in
  between, and gives each prompt of ``answers`` its answer. It prints what the
  terminal showed and ends as the command did.
- ``compare`` looks at every file of the decoy's root and of the volume before
  and after three things: changes of its own (:func:`plant`), which must all
  show or the comparison is blind; ``control``, a command that does nothing;
  and ``call``. It prints a JSON object.

Before each of the three every access time is set back three days, because
``relatime`` stamps a read only on a time that is older than a day. The files
are read in a mount namespace of its own whose mounts keep no access times.

What it cannot see:

- anything outside the two file systems and the two disks: RAM, ``/run`` and a
  ``/tmp`` in RAM, the journal there and the firmware's variables
- a change that was undone before the second look, but for its change time
- blocks inside a file system that no file holds, its journal and its counters
- who made a change. The decoy must be at rest, which the control shows.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import mmap
import os
import pty
import pwd
import select
import signal
import stat
import struct
import subprocess
import sys
import time
import traceback
from collections.abc import Callable, Mapping
from typing import Any

#: What is compared of each file, in the order :func:`about` gives it.
FIELDS = (
    "mode",
    "owner",
    "links",
    "size",
    "inode",
    "device",
    "written",
    "changed",
    "read",
    "attributes",
    "content",
)
Seen = dict[str, list[Any]]
#: Where the namespace without access times shows the file systems.
VIEW = "/run/cell-view"
#: Where :func:`plant` keeps its files, below the root and below the volume.
PLANTED = "/var/lib/cell-planted"
DAYS = 3 * 24 * 3600
BLOCK = 4096
MS_NOATIME, MS_REMOUNT, MS_BIND = 0x400, 0x20, 0x1000
MS_REC, MS_PRIVATE = 0x4000, 0x40000


def terminal(
    call: list[str], user: str, answers: Mapping[str, str], limit: float = 900
) -> tuple[int, str]:
    """Run ``call`` on a new terminal and answer its prompts, each as often as
    it comes. Prints what it shows. The status and all it showed."""
    child, master = pty.fork()
    if child == 0:
        try:
            env = {"PATH": os.defpath, "TERM": "linux", "LANG": "C"}
            if user:
                who = pwd.getpwnam(user)
                os.initgroups(user, who.pw_gid)
                os.setgid(who.pw_gid)
                os.setuid(who.pw_uid)
                env |= {
                    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin",
                    "HOME": who.pw_dir,
                    "USER": user,
                    "LOGNAME": user,
                    "SHELL": who.pw_shell,
                }
                os.chdir("/")
            os.execvpe(call[0], call, env)
        except BaseException:
            traceback.print_exc()
        finally:
            os._exit(127)
    said, new = "", ""
    end = time.monotonic() + limit
    while True:
        ready, _, _ = select.select([master], [], [], max(0, end - time.monotonic()))
        if not ready:
            os.kill(child, signal.SIGKILL)
            said += f"\nstopped after {limit} s\n"
            break
        try:
            got = os.read(master, 4096).decode(errors="replace")
        except OSError:
            break
        if not got:
            break
        sys.stdout.write(got)
        sys.stdout.flush()
        said += got
        new += got
        for prompt, answer in answers.items():
            if prompt in new:
                new = ""
                # sudo and cryptsetup drop what is typed before the echo is off.
                time.sleep(1)
                os.write(master, answer.encode() + b"\n")
                break
    os.close(master)
    status = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
    return status, said


def content(path: str) -> str:
    """The checksum of the file ``path``, read without a new access time."""
    fd = os.open(path, os.O_RDONLY | os.O_NOATIME | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def about(path: str, info: os.stat_result) -> list[Any]:
    """The :data:`FIELDS` of the file, link or directory ``path``."""
    held = ""
    if stat.S_ISREG(info.st_mode):
        held = content(path)
    elif stat.S_ISLNK(info.st_mode):
        held = os.readlink(path)
    names = sorted(os.listxattr(path, follow_symlinks=False))
    return [
        oct(info.st_mode),
        f"{info.st_uid}:{info.st_gid}",
        info.st_nlink,
        info.st_size,
        info.st_ino,
        info.st_rdev,
        info.st_mtime_ns,
        info.st_ctime_ns,
        info.st_atime_ns,
        [[x, os.getxattr(path, x, follow_symlinks=False).hex()] for x in names],
        held,
    ]


def each(top: str, act: Callable[[str, os.stat_result], None]) -> None:
    """Call ``act`` for ``top`` and all below it on the same file system. A file
    that goes meanwhile is left out."""
    device = os.lstat(top).st_dev
    left = [top]
    while left:
        path = left.pop()
        try:
            info = os.lstat(path)
            if info.st_dev != device:
                continue
            if stat.S_ISDIR(info.st_mode):
                left += [entry.path for entry in os.scandir(path)]
            act(path, info)
        except FileNotFoundError:
            continue


def look(top: str) -> Seen:
    """Every file below ``top`` with its :data:`FIELDS`, by its path from
    there."""
    seen: Seen = {}

    def note(path: str, info: os.stat_result) -> None:
        seen[path.removeprefix(top) or "/"] = about(path, info)

    each(top, note)
    return seen


def age(top: str) -> None:
    """Set every access time below ``top`` back. One the kernel does not let
    root change (an immutable file's) stays."""
    then = time.time_ns() - DAYS * 10**9

    def back(path: str, info: os.stat_result) -> None:
        try:
            os.utime(path, ns=(then, info.st_mtime_ns), follow_symlinks=False)
        except PermissionError:
            pass

    each(top, back)


def differs(before: Seen, after: Seen) -> dict[str, list[str]]:
    """What changed of each path: its fields, or ``made`` or ``gone``."""
    found: dict[str, list[str]] = {}
    for path in sorted(before.keys() | after.keys()):
        if path not in after:
            found[path] = ["gone"]
        elif path not in before:
            found[path] = ["made"]
        elif before[path] != after[path]:
            pairs = zip(FIELDS, before[path], after[path], strict=True)
            found[path] = [name for name, old, new in pairs if old != new]
    return found


def mount(source: str, target: str, flags: int) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(source.encode(), target.encode(), None, flags, None):
        raise OSError(ctypes.get_errno(), f"mount {source} at {target}")


def viewed(tops: list[str], work: Callable[[list[str]], Any]) -> Any:
    """``work`` on the file systems ``tops``, in a process that sees each one
    whole, with nothing mounted on it, and changes no access time. Nothing of
    it stays mounted."""
    reader, writer = os.pipe()
    child = os.fork()
    if child == 0:
        status = 1
        try:
            os.close(reader)
            os.unshare(os.CLONE_NEWNS)
            mount("none", "/", MS_REC | MS_PRIVATE)
            places = []
            for place, top in enumerate(tops):
                at = f"{VIEW}/{place}"
                os.makedirs(at, exist_ok=True)
                mount(top, at, MS_BIND)
                mount("none", at, MS_REMOUNT | MS_BIND | MS_NOATIME)
                places.append(at)
            with os.fdopen(writer, "w") as out:
                json.dump(work(places), out)
            status = 0
        except BaseException:
            traceback.print_exc()
        finally:
            os._exit(status)
    os.close(writer)
    with os.fdopen(reader) as got:
        text = got.read()
    if os.waitpid(child, 0)[1]:
        raise RuntimeError("the look at the files failed")
    return json.loads(text)


def number(path: str) -> int:
    with open(path) as text:
        return int(text.read())


def on_disk(device: str) -> tuple[str, int, int]:
    """The disk under the block device ``<major>:<minor>``, and where on it the
    device starts and ends, in bytes."""
    at = os.path.realpath(f"/sys/dev/block/{device}")
    start, disk = 0, at
    if os.path.exists(f"{at}/partition"):
        start, disk = number(f"{at}/start") * 512, os.path.dirname(at)
    size = number(f"{at}/size") * 512
    return f"/dev/{os.path.basename(disk)}", start, start + size


def ext4_size(first: bytes) -> int:
    """The size in bytes of the ext4 whose first blocks are ``first``."""
    magic, incompat = (
        struct.unpack_from("<H", first, 1024 + 0x38)[0],
        struct.unpack_from("<I", first, 1024 + 0x60)[0],
    )
    if magic != 0xEF53:
        raise ValueError("no ext4")
    blocks, scale = (
        struct.unpack_from("<I", first, 1024 + 0x4)[0],
        struct.unpack_from("<I", first, 1024 + 0x18)[0],
    )
    if incompat & 0x80:
        blocks |= struct.unpack_from("<I", first, 1024 + 0x150)[0] << 32
    return int(blocks * (1024 << scale))


def around(top: str) -> tuple[str, list[list[int]]]:
    """The disk that holds the ext4 mounted at ``top``, and the two ranges of it
    before and after that file system. One crypt layer may lie between."""
    device = os.stat(top).st_dev
    own = f"{os.major(device)}:{os.minor(device)}"
    with open(f"/dev/block/{own}", "rb") as data:
        size = ext4_size(data.read(BLOCK))
    offset = 0
    if os.path.exists(f"/sys/dev/block/{own}/dm"):
        said = subprocess.run(
            ["dmsetup", "table", "-j", own.split(":")[0], "-m", own.split(":")[1]],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.split()
        if said[0] != "0" or said[2] != "crypt" or len(said) < 8:
            raise ValueError("not one crypt layer")
        own, offset = said[6], int(said[7]) * 512
    disk, start, _ = on_disk(own)
    begin = start + offset
    whole = number(f"/sys/class/block/{os.path.basename(disk)}/size") * 512
    return disk, [[0, begin], [begin + size, whole]]


def sectors(disk: str, ranges: list[list[int]]) -> list[str]:
    """The checksum of each of the ``ranges`` of ``disk``, read from the disk
    itself: the cache of a disk does not show what a mapping on it wrote."""
    found = []
    fd = os.open(disk, os.O_RDONLY | os.O_DIRECT)
    with mmap.mmap(-1, 1 << 20) as room, memoryview(room) as view:
        for start, end in ranges:
            digest = hashlib.sha256()
            while start < end:
                with view[: min(len(view), end - start)] as part:
                    got = os.preadv(fd, [part], start)
                    if got <= 0:
                        raise OSError(f"{disk} ends at {start}, before {end}")
                    digest.update(part[:got])
                start += got
            found.append(digest.hexdigest())
    os.close(fd)
    return found


def flip(disk: str, at: int) -> None:
    """Turn every bit of the block at ``at`` of ``disk`` over."""
    fd = os.open(disk, os.O_RDWR | os.O_DIRECT | os.O_SYNC)
    with mmap.mmap(-1, BLOCK) as room:
        if os.preadv(fd, [room], at) != BLOCK:
            raise OSError(f"a short read of {disk}")
        room[:] = bytes(byte ^ 0xFF for byte in room[:])
        if os.pwritev(fd, [room], at) != BLOCK:
            raise OSError(f"a short write to {disk}")
    os.close(fd)


def spare(disk: str, ranges: list[list[int]]) -> int:
    """A block of the first of ``ranges`` that nothing uses: the last one of a
    LUKS2 header's area, or the last one before the first partition."""
    base = f"/sys/class/block/{os.path.basename(disk)}"
    starts = [
        number(f"{base}/{name}/start") * 512
        for name in os.listdir(base)
        if os.path.exists(f"{base}/{name}/partition")
    ]
    at = min(starts, default=ranges[0][1]) - BLOCK
    # The first 64 KiB hold the partition table or the header's own fields.
    if at < 1 << 16:
        raise ValueError(f"{disk} has no spare block")
    return at


#: Each change :func:`plant` makes, and the field that must show it.
PLANTS = {
    "content": "content",
    "owner": "owner",
    "mode": "mode",
    "written": "written",
    "read": "read",
    "attributes": "attributes",
    "gone": "gone",
    "made": "made",
}


def prepare(folder: str) -> None:
    os.makedirs(folder)
    for name in PLANTS:
        if name != "made":
            with open(f"{folder}/{name}", "w") as file:
                file.write("before")


def plant(folder: str) -> None:
    """One change of each kind to the files :func:`prepare` made. The new
    content has the old one's length and time."""
    path = f"{folder}/content"
    was = os.stat(path)
    with open(path, "r+") as file:
        file.write("behind")
    os.utime(path, ns=(was.st_atime_ns, was.st_mtime_ns))
    os.chown(f"{folder}/owner", 1, 1)
    os.chmod(f"{folder}/mode", 0o600)
    was = os.stat(f"{folder}/written")
    os.utime(f"{folder}/written", ns=(was.st_atime_ns, was.st_mtime_ns + 1))
    with open(f"{folder}/read") as file:
        file.read()
    os.setxattr(f"{folder}/attributes", "user.cell", b"1")
    os.unlink(f"{folder}/gone")
    with open(f"{folder}/made", "w") as file:
        file.write("new")


#: Services that end by themselves when nobody asks them anything, and remove
#: their folder in /var/tmp then.
IDLE = ("systemd-timedated", "systemd-hostnamed", "systemd-localed")


def rest() -> None:
    """Wait until none of :data:`IDLE` runs."""
    for _ in range(180):
        done = subprocess.run(
            ["systemctl", "is-active", *IDLE], capture_output=True, text=True
        )
        if not {"active", "activating", "deactivating"} & set(done.stdout.split()):
            return
        time.sleep(1)
    raise RuntimeError("a service of the decoy does not come to rest")


def compare(ask: Mapping[str, Any]) -> dict[str, Any]:
    """The three windows of ``compare``, each with what changed on the decoy's
    root, on the volume and in the sectors around both."""
    tops = ["/", str(ask["volume"])]
    names = ("decoy", "volume")
    user, answers = str(ask["user"]), ask["answers"]
    # sudo writes that this account has seen its lecture.
    terminal(ask["control"], user, answers)
    places = [around(top) for top in tops]
    folders = [f"{top.rstrip('/')}{PLANTED}" for top in tops]
    rest()

    def aged(places: list[str]) -> list[Seen]:
        for place in places:
            age(place)
        os.sync()
        return [look(place) for place in places]

    def window(act: Callable[[], Any]) -> dict[str, Any]:
        before = viewed(tops, aged)
        around_before = [sectors(*place) for place in places]
        said = act()
        os.sync()
        after = viewed(tops, lambda at: [look(place) for place in at])
        around_after = [sectors(*place) for place in places]
        found: dict[str, Any] = {"files": {}, "sectors": {}, "said": said}
        for name, old, new, was, now in zip(
            names, before, after, around_before, around_after, strict=True
        ):
            if not old or not new:
                raise RuntimeError(f"no file of the {name} was seen")
            found["files"][name] = differs(old, new)
            found["sectors"][name] = was != now
            found[f"seen-{name}"] = len(new)
        return found

    def planted() -> None:
        for folder, (disk, ranges) in zip(folders, places, strict=True):
            plant(folder)
            flip(disk, spare(disk, ranges))

    for folder in folders:
        prepare(folder)
    out = {"planted": window(planted)}
    for folder, (disk, ranges) in zip(folders, places, strict=True):
        flip(disk, spare(disk, ranges))
        subprocess.run(["rm", "-r", folder], check=True)
    # systemd-udevd looks at a disk that was open for writing.
    subprocess.run(["udevadm", "settle"], check=True)
    time.sleep(5)
    out["control"] = window(lambda: terminal(ask["control"], user, answers))
    out["call"] = window(lambda: terminal(ask["call"], user, answers))
    return out


def main() -> int:
    ask = json.load(sys.stdin)
    if sys.argv[1] == "type":
        return terminal(ask["call"], ask["user"], ask["answers"])[0] & 0xFF
    found = compare(ask)
    with open(ask["to"], "w") as out:
        json.dump(found, out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
