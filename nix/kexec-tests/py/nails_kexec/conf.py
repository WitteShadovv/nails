"""The golden ``/nails.conf`` of a fence-lane cell, written on the host.

The cell boots the hidden kernel into nails-init (a stray-dm cell through a
program that runs it, a no-init cell not at all) with this file as
the initrd's last archive, so the harness writes what the entry will write
for the same inputs: one key and its values per line, in a fixed order,
numbers in decimal with no leading zero, hex in lower case, and last the
``end`` line with the byte length of every line above it. It is a model of
its own, kept apart from nails-fence's writer: the entry's output must equal
these files for the same inputs, which checks the two against each other. Its
``rtc`` line is the hardware clock's reading the cell's QEMU starts its
clock at (``-rtc base=``), so nails-init finds the image fresh, or a reading
moved from it for a stop that must find it stale.

Run as a script at build time (``python3 -I conf.py SPEC OUT``) it writes the
file of a JSON spec; it imports nothing but the standard library.
"""

from __future__ import annotations

import calendar
import json
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

#: The bytes of the range's start that nails-init compares.
MATCH = 4096
#: How a spec writes the hardware clock's reading: a date and time read as
#: UTC, as QEMU's ``-rtc base=`` takes it.
RTC_FORMAT = "%Y-%m-%dT%H:%M:%S"
#: The denied character names a configuration can say this kernel has no
#: provider of.
DENIED_NAMES = (
    "sg",
    "bsg",
    "nvme",
    "nvme-generic",
    "tpm",
    "mtd",
    "vfio",
    "uio",
    "rpmb",
    "firewire",
    "dax",
)
#: The optional words of dm-crypt a crypt layer may carry, each at most once
#: and in this order, the kernel's (nails-fence's ``conf::OPTIONS``, which a
#: test of nails-fence compares with this one). The kernel matches them in
#: any case, splits at any white space and reads a backslash as an escape,
#: so a layer's parameters are printable ASCII words split by single spaces,
#: with no backslash: the cipher, the key, the IV offset and the offset, then
#: none or the count of the words of this list that follow, in lower case.
OPTIONS = (
    "same_cpu_crypt",
    "high_priority",
    "submit_from_crypt_cpus",
    "no_read_workqueue",
    "no_write_workqueue",
    "sector_size:1024",
    "sector_size:2048",
    "sector_size:4096",
    "iv_large_sectors",
)


#: The optional words of a table line the entry keeps, in the kernel's
#: order, and those it drops (nails-enter's ``stack.rs``): any other word
#: refuses.
KEPT = ("sector_size:1024", "sector_size:2048", "sector_size:4096", "iv_large_sectors")
DROPPED = (
    "sector_size:512",
    "allow_discards",
    "same_cpu_crypt",
    "high_priority",
    "submit_from_crypt_cpus",
    "no_read_workqueue",
    "no_write_workqueue",
)


@dataclass(frozen=True)
class Crypt:
    #: The layer's first sector and length, as its table line says them.
    start: int
    sectors: int
    #: The dm-crypt parameters, key included, with no device.
    params: str


@dataclass(frozen=True)
class Conf:
    session: bytes
    #: The whole disk's size, the partition (0 for a disk with none), and the
    #: range's first sector and length on the whole disk.
    capacity: int
    partition: int
    start: int
    sectors: int
    #: The range's first :data:`MATCH` bytes.
    first: bytes
    #: The crypt layers, bottom first.
    crypt: tuple[Crypt, ...]
    init: str
    #: The power-off hook in the hidden system's systemd-shutdown directory,
    #: which nails-init checks is itself.
    hook: str
    #: The hardware clock's reading when the configuration was formed: the
    #: seconds from 1970 of its date and time read as UTC (nails-fence's
    #: ``rtc::seconds``).
    rtc: int
    #: The modules of that clock's driver, which nails-init loads first.
    rtc_modules: tuple[str, ...] = ()
    modules: tuple[str, ...] = ()
    providers: tuple[str, ...] = ()
    noproviders: tuple[str, ...] = ()
    #: The PCI functions nails-init keeps from every driver, each as
    #: ``<address> <vendor>:<device>``.
    nobind: tuple[str, ...] = ()


def _path(text: str) -> str:
    if not text.startswith("/") or " " in text or "\n" in text:
        raise ValueError(f"not an absolute path without spaces: {text!r}")
    return text


def crypt_params_taken(params: str) -> bool:
    """Whether nails-init takes ``params`` as a crypt layer's parameters
    (:data:`OPTIONS`): ``allow_discards`` and the integrity words, in any
    spelling the kernel would read as them, are refused."""
    words = params.split(" ")
    plain = all(c == " " or ("!" <= c <= "~" and c != "\\") for c in params)
    if not plain or "" in words or len(words) < 4:
        return False
    rest = words[4:]
    kept = [option for option in OPTIONS if option in rest]
    return not rest or " ".join(rest) == f"{len(kept)} {' '.join(kept)}"


def write(conf: Conf) -> bytes:
    """The configuration's bytes. Refuses what nails-init would refuse."""
    if len(conf.session) != 16:
        raise ValueError("the session is 16 bytes")
    if len(conf.first) != MATCH:
        raise ValueError(f"the range's first bytes are {MATCH}")
    if not conf.crypt:
        raise ValueError("no crypt layer")
    for layer in conf.crypt:
        if not crypt_params_taken(layer.params):
            raise ValueError("a crypt layer nails-init would refuse")
    for name in conf.noproviders:
        if name not in DENIED_NAMES:
            raise ValueError(f"no denied name {name!r}")
    if conf.rtc < 0:
        raise ValueError("the clock's reading is a count of seconds from 1970")
    lines = [
        "nails.conf 2",
        f"session {conf.session.hex()}",
        f"rtc {conf.rtc}",
        f"disk {conf.capacity} {conf.partition} {conf.start} {conf.sectors}",
        f"match {conf.first.hex()}",
    ]
    lines += [f"crypt {c.start} {c.sectors} {c.params}" for c in conf.crypt]
    lines += ["fs ext4", f"init {_path(conf.init)}", f"hook {_path(conf.hook)}"]
    lines += [f"rtcmodule {_path(m)}" for m in conf.rtc_modules]
    lines += [f"module {_path(m)}" for m in conf.modules]
    lines += [f"provider {_path(p)}" for p in conf.providers]
    lines += [f"noprovider {n}" for n in conf.noproviders]
    lines += [f"nobind {n}" for n in conf.nobind]
    body = "".join(f"{line}\n" for line in lines).encode()
    return body + f"end {len(body)}\n".encode()


def crypt_from_table(line: str) -> Crypt:
    """The crypt layer of a ``dmsetup table --showkeys`` line of a crypt
    target: its start, its length and its parameters with the device left
    out (the fifth parameter: cipher, key, IV offset, device, offset)."""
    words = line.split()
    if len(words) < 8 or words[2] != "crypt":
        raise ValueError("not a crypt table line")
    start, sectors = int(words[0]), int(words[1])
    params = words[3:6] + words[7:]
    return Crypt(start, sectors, " ".join(params))


def _entry_crypt(line: str, offset: int | None) -> tuple[Crypt, int]:
    """The crypt layer the entry makes of a ``dmsetup table --showkeys``
    line, with its offset replaced by ``offset`` when given, and the table's
    own offset: the kept optional words with their count, the dropped ones
    gone (nails-enter's ``stack.rs``)."""
    words = line.split()
    if len(words) < 8 or words[2] != "crypt":
        raise ValueError("not a crypt table line")
    start, sectors = int(words[0]), int(words[1])
    cipher, key, iv, own = words[3], words[4], words[5], int(words[7])
    options = words[9:] if len(words) > 8 else []
    if len(words) > 8 and int(words[8]) != len(options):
        raise ValueError("the optional words do not match their count")
    if any(word not in KEPT + DROPPED for word in options):
        raise ValueError("a crypt layer uses a word the entry does not map")
    kept = [word for word in KEPT if word in options]
    params = f"{cipher} {key} {iv} {own if offset is None else offset}"
    if kept:
        params += f" {len(kept)} {' '.join(kept)}"
    return Crypt(start, sectors, params), own


def place(
    disk: list[int], tables: list[str]
) -> tuple[tuple[int, int, int, int], tuple[Crypt, ...]]:
    """The ``disk`` line and the crypt layers the entry writes for a volume
    whose bottom layer lies on ``disk`` ([capacity, partition, start,
    sectors]: the partition, or the whole disk with partition 0) with the
    table lines ``tables``, bottom first: the hidden range starts at the
    bottom layer's offset into the partition and is that layer's length, so
    the bottom layer's offset becomes 0, and an upper layer keeps its own
    (nails-enter's ``stack.rs``)."""
    capacity, partition, start, sectors = disk
    if not tables:
        raise ValueError("no crypt layer")
    bottom, offset = _entry_crypt(tables[0], 0)
    first = start + offset
    if first + bottom.sectors > start + sectors:
        raise ValueError("the bottom layer ends past its partition")
    upper = tuple(_entry_crypt(line, None)[0] for line in tables[1:])
    return (capacity, partition, first, bottom.sectors), (bottom,) + upper


def _hex_bytes(text: str, length: int) -> bytes:
    if not re.fullmatch(r"[0-9a-f]*", text):
        raise ValueError("not lower-case hex")
    data = bytes.fromhex(text)
    if len(data) != length:
        raise ValueError(f"{len(data)} bytes, not {length}")
    return data


def _strings(value: Any) -> tuple[str, ...]:
    return tuple(str(item) for item in list(value or []))


def rtc_seconds(text: str) -> int:
    """The seconds from 1970 of the date and time ``text``
    (:data:`RTC_FORMAT`), read as UTC."""
    return calendar.timegm(time.strptime(text, RTC_FORMAT))


def from_spec(spec: dict[str, Any]) -> Conf:
    """The configuration the entry writes for a JSON spec: ``session`` in
    hex, ``disk`` as [capacity, partition, start, sectors] of the partition
    (or whole disk) the volume's bottom layer lies on, placed as the entry
    places it (:func:`place`), the range's first bytes as
    ``first`` (hex) or ``first_file`` (a file of that hex), the crypt layers
    as ``crypt`` (dmsetup table lines) or ``crypt_file`` (a file of them),
    ``init``, ``hook``, the clock's reading as ``rtc`` (:data:`RTC_FORMAT`)
    moved by ``rtc_offset`` seconds, and ``rtc_modules``, ``modules``,
    ``providers`` and ``noproviders`` or an ``order_file`` that holds the four
    (initrd_modules.py). With ``flip_first`` the first byte of the range's
    bytes is inverted, for a cell whose configuration must not match its
    disk."""
    disk = [int(v) for v in spec["disk"]]
    if len(disk) != 4:
        raise ValueError("disk is [capacity, partition, start, sectors]")
    if "first_file" in spec:
        first_hex = Path(spec["first_file"]).read_text(encoding="utf-8").strip()
    else:
        first_hex = str(spec["first"])
    first = _hex_bytes(first_hex, MATCH)
    if spec.get("flip_first"):
        first = bytes([first[0] ^ 0xFF]) + first[1:]
    if "crypt_file" in spec:
        tables = Path(spec["crypt_file"]).read_text(encoding="utf-8").splitlines()
    else:
        tables = list(spec["crypt"])
    if "order_file" in spec:
        order = json.loads(Path(spec["order_file"]).read_text(encoding="utf-8"))
        lists = ("rtc_modules", "modules", "providers", "noproviders")
        spec = {**spec, **{key: order[key] for key in lists}}
    (capacity, partition, start, sectors), crypt = place(
        disk, [str(t) for t in tables if str(t).strip()]
    )
    return Conf(
        session=_hex_bytes(str(spec["session"]), 16),
        capacity=capacity,
        partition=partition,
        start=start,
        sectors=sectors,
        first=first,
        crypt=crypt,
        init=str(spec["init"]),
        hook=str(spec["hook"]),
        rtc=rtc_seconds(str(spec["rtc"])) + int(spec.get("rtc_offset", 0)),
        rtc_modules=_strings(spec.get("rtc_modules")),
        modules=_strings(spec.get("modules")),
        providers=_strings(spec.get("providers")),
        noproviders=_strings(spec.get("noproviders")),
        nobind=_strings(spec.get("nobind")),
    )


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: conf.py SPEC.json OUT", file=sys.stderr)
        return 2
    spec = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    Path(argv[2]).write_bytes(write(from_spec(spec)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
