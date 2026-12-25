"""The guest side of the window's trace test: age and list the decoy disk.

The window's trace test (window_trace.py) runs this with a python3 through
``noatime-run``, so that its own reads change no access time: every mount of
its namespace is noatime. It walks the decoy disk's filesystems: every mount
of a block device of the disk that holds ``/``, of a filesystem that keeps
access times to the nanosecond. The ESP (vfat keeps the date of an access
only) and the hidden volume (a loop or device-mapper device) are not among
them. A walk stays on its filesystem: it does not enter a directory that
another mount covers. It knows only the standard library and writes one JSON
object to the file it is given.

``age SECONDS OUT``
    Set the access time of every entry, files, directories and links alike,
    to SECONDS before now, and keep its modification time. The change time
    becomes now. Under ``relatime`` the next read of each entry then updates
    its access time, because the access time is older than a day and older
    than the change time: an aged tree shows every read once.
``list REF_NS OUT``
    Every entry whose access time or change time is later than REF_NS
    (nanoseconds since the epoch): a read (access time only) or a change
    (change time, with or without the access time).
"""

from __future__ import annotations

import fcntl
import json
import os
import stat
import struct
import sys
import time
from collections.abc import Iterator

#: Filesystems on a disk that keep access times: to the nanosecond, but ext2,
#: ext3 and an ext4 with small inodes to the second.
DISK_FSTYPES = frozenset({"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs"})
#: The kernel's calls for a file's attributes (linux/fs.h), and those that keep
#: anybody from setting its times: chattr's ``i`` and ``a``.
GETFLAGS, SETFLAGS = 0x80086601, 0x40086602
LOCKED = 0x10 | 0x20


def unescape(field: str) -> str:
    """A mountinfo field with the kernel's octal escapes undone."""
    out = []
    i = 0
    while i < len(field):
        if field[i] == "\\" and i + 4 <= len(field) and field[i + 1 : i + 4].isdigit():
            out.append(chr(int(field[i + 1 : i + 4], 8)))
            i += 4
        else:
            out.append(field[i])
            i += 1
    return "".join(out)


def parse_mountinfo(text: str) -> list[tuple[str, str, str]]:
    """(target, fstype, source) of each mount, in the table's order."""
    mounts = []
    for line in text.splitlines():
        head, sep, tail = line.partition(" - ")
        fields = head.split()
        rest = tail.split()
        if not sep or len(fields) < 5 or len(rest) < 2:
            continue
        mounts.append((unescape(fields[4]), rest[0], unescape(rest[1])))
    return mounts


def disk_of(device: str) -> str | None:
    """The whole disk a block device node is on (``vda`` for /dev/vda4)."""
    if not device.startswith("/dev/"):
        return None
    try:
        real = os.path.realpath(device)
    except OSError:
        return None
    name = os.path.basename(real)
    block = f"/sys/class/block/{name}"
    if not os.path.exists(block):
        return None
    if os.path.exists(os.path.join(block, "partition")):
        return os.path.basename(os.path.dirname(os.path.realpath(block)))
    return name


def decoy_mounts(mounts: list[tuple[str, str, str]]) -> list[str]:
    """The targets of the decoy disk's filesystems (see the module docs)."""
    root = [source for target, fstype, source in mounts if target == "/"]
    if not root:
        return []
    disk = disk_of(root[-1])
    if disk is None:
        return []
    targets: list[str] = []
    for target, fstype, source in mounts:
        if fstype in DISK_FSTYPES and disk_of(source) == disk and target not in targets:
            targets.append(target)
    return targets


def walk(top: str, covered: frozenset[str]) -> Iterator[tuple[str, os.stat_result]]:
    """Every entry below the mount ``top``, ``top`` included, by lstat,
    without entering a directory in ``covered`` (another mount's target)."""
    try:
        yield top, os.lstat(top)
    except OSError:
        return
    stack = [top]
    while stack:
        directory = stack.pop()
        try:
            entries = list(os.scandir(directory))
        except OSError:
            continue
        for entry in entries:
            path = entry.path
            if path in covered:
                continue
            try:
                st = os.lstat(path)
            except OSError:
                continue
            yield path, st
            if stat.S_ISDIR(st.st_mode):
                stack.append(path)


def kind(mode: int) -> str:
    """One letter for the entry's type."""
    if stat.S_ISREG(mode):
        return "f"
    if stat.S_ISDIR(mode):
        return "d"
    if stat.S_ISLNK(mode):
        return "l"
    return "o"


def all_targets() -> frozenset[str]:
    with open(
        "/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape"
    ) as handle:
        return frozenset(target for target, _, _ in parse_mountinfo(handle.read()))


def entries_of(tops: list[str]) -> Iterator[tuple[str, os.stat_result]]:
    targets = all_targets()
    for top in tops:
        yield from walk(top, targets - {top})


def set_times(path: str, mode: int, times: tuple[int, int]) -> None:
    """Set the access and modification time of ``path``. An immutable one, as
    NixOS makes ``/var/empty``, is unlocked for it and locked again: a read
    dates it like any other."""
    try:
        os.utime(path, ns=times, follow_symlinks=False)
        return
    except PermissionError:
        if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
            raise
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        kept = fcntl.ioctl(fd, GETFLAGS, bytes(8))
        (flags,) = struct.unpack_from("i", kept)
        if not flags & LOCKED:
            raise PermissionError(f"{path} takes no times and is not locked")
        fcntl.ioctl(fd, SETFLAGS, struct.pack("ii", flags & ~LOCKED, 0))
        try:
            os.utime(fd, ns=times)
        finally:
            fcntl.ioctl(fd, SETFLAGS, kept)
    finally:
        os.close(fd)


def age(seconds: int, tops: list[str]) -> dict[str, object]:
    """Age every entry (see the module docs). The whole walk comes first, so
    that a listing of a directory after its aging cannot update its access
    time again where the namespace keeps access times. An entry that could not
    be aged is named in ``failed``: a read of it may not show."""
    when = time.time_ns() - seconds * 1_000_000_000
    count = 0
    failed: list[str] = []
    for path, st in list(entries_of(tops)):
        try:
            set_times(path, st.st_mode, (when, st.st_mtime_ns))
            count += 1
        except FileNotFoundError:
            # Deleted since the walk: no phase can read it.
            continue
        except OSError:
            failed.append(path)
    return {"aged": count, "failed": failed, "to": when, "mounts": tops}


def tops_here() -> list[str]:
    with open(
        "/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape"
    ) as handle:
        tops = decoy_mounts(parse_mountinfo(handle.read()))
    if not tops:
        raise SystemExit("no decoy disk filesystem found")
    return tops


def listing(ref: int, tops: list[str]) -> dict[str, object]:
    found = []
    walked = 0
    for path, info in entries_of(tops):
        walked += 1
        read = info.st_atime_ns > ref
        changed = info.st_ctime_ns > ref
        if read or changed:
            found.append(
                {
                    "path": path,
                    "kind": kind(info.st_mode),
                    "read": read,
                    "read_at": round((info.st_atime_ns - ref) / 1e9, 1),
                    "changed": changed,
                    "modified": info.st_mtime_ns > ref,
                }
            )
    return {"mounts": tops, "walked": walked, "entries": found}


def main(argv: list[str]) -> int:
    if len(argv) != 3 or argv[0] not in ("age", "list"):
        print(__doc__, file=sys.stderr)
        return 2
    command, value, out = argv
    tops = tops_here()
    if command == "age":
        result = age(int(value), tops)
    else:
        result = listing(int(value), tops)
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(result, fh)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
