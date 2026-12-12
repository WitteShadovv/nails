"""The kexec lane's distribution cells: a cloud image of a family other than
NixOS as the decoy, its system copied onto a second disk with
``nails-kexec init --clone``, entered with ``activate``.

A cell boots the image under QEMU with KVM and UEFI (split pflash, the
variable store its own file), provisions it over ssh (cloud-init: a key for
root, an operator account with a password, ``cryptsetup``), makes a LUKS2
volume over the whole second disk, puts both programs on it and runs:

1. ``init --clone`` with the hidden password on its standard input;
2. a probe unit in the clone only (enabled in the clone's ``/etc``), which
   prints ``PROBE`` lines on the serial port once the hidden system is up
   and then powers off;
3. ``activate`` in a scope of its own, answered ``yes``.

The cell passes when the hidden system reaches ``running`` with no failed
unit, its root on the device-mapper device of the second disk, the decoy's
password failing and the hidden one working for the operator's account,
``/opt`` empty (no ``--with``), ``init --clone`` writing no more of the decoy
disk than an idle window as long and the session none from the hidden
kernel's first line to the probe's end (a QEMU dirty bitmap on the decoy
drive),, the power-off hook executable at
``/usr/lib/systemd/system-shutdown/nails-power-off`` (where Debian's
systemd-shutdown runs it), and QEMU ends by the hidden system's
power-off.

Usage: ``python3 -m ci.kexec_distro run <cell> --bin <dir> --work <dir>``,
where ``<dir>`` holds ``nails-kexec`` and ``nails-init``.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

#: Each cell's image and its kernel package (a kernel with the NVMe driver
#: as a module: the cloud flavours build it in, which ``activate`` refuses).
DISTROS = {
    "kexec-clone-d13": {
        "image": "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2",
        "packages": "cryptsetup perl",
    },
}

OVMF = Path("/usr/share/OVMF")
DECOY_PASSWORD = "decoy-pw-1"
HIDDEN_PASSWORD = "hidden-pw-2"
MNT = "/mnt/data"

PROBE = r"""#!/bin/sh
# The cell's probe, in the clone only.
out() { printf '\nPROBE %s\n' "$*" > /dev/ttyS0; }
[ -e /etc/cell-marker ] || exit 0
out begin
state=$(timeout 600 systemctl is-system-running --wait)
out state=$state
out failed=$(systemctl --failed --no-legend --plain | wc -l)
systemctl --failed --no-legend --plain |
  while read -r unit _; do out failed-unit=$unit; done
dev=$(mountpoint -d /)
out root=$dev
if [ -e "/sys/dev/block/$dev/dm" ]; then out root-dm=yes; else out root-dm=no; fi
out opt=$(ls -A /opt 2>/dev/null | wc -l)
hook=/usr/lib/systemd/system-shutdown/nails-power-off
if [ -f $hook ] && [ -x $hook ]; then out hook=yes; else out hook=no; fi
check() {
  perl -e '@f = split /:/, `getent shadow op`;
    print crypt($ARGV[0], $f[1]) eq $f[1] ? "yes" : "no"' "$1"
}
out decoy-password=$(check DECOY)
out hidden-password=$(check HIDDEN)
out end
sync
systemctl poweroff
""".replace("DECOY", DECOY_PASSWORD).replace("HIDDEN", HIDDEN_PASSWORD)

UNIT = """[Unit]
Description=kexec cell probe
After=multi-user.target

[Service]
Type=simple
ExecStart=/usr/local/sbin/cell-probe

[Install]
WantedBy=multi-user.target
"""


def log(*parts: object) -> None:
    print(time.strftime("%H:%M:%S"), *parts, flush=True)


def run(args: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, check=True, text=True, **kw)  # type: ignore[call-overload]


class VM:
    """One QEMU machine: the decoy disk, the second disk, its serial lines."""

    def __init__(self, work: Path, image: Path) -> None:
        self.work = work
        self.key = work / "id"
        self.disk0 = work / "decoy.qcow2"
        self.disk1 = work / "data.qcow2"
        self.vars = work / "OVMF_VARS.fd"
        self.seed = work / "seed.iso"
        self.port = 22200
        self.lines: list[str] = []
        self.proc: subprocess.Popen[bytes] | None = None
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)])
        run(
            [
                "qemu-img",
                "create",
                "-q",
                "-f",
                "qcow2",
                "-F",
                "qcow2",
                "-b",
                str(image),
                str(self.disk0),
                "16G",
            ]
        )
        run(["qemu-img", "create", "-q", "-f", "qcow2", str(self.disk1), "12G"])
        shutil.copy(OVMF / "OVMF_VARS_4M.fd", self.vars)
        self.vars.chmod(0o644)
        seed = work / "seed"
        seed.mkdir()
        pub = (work / "id.pub").read_text().strip()
        (seed / "meta-data").write_text(
            "instance-id: kexec-cell\nlocal-hostname: decoy\n"
        )
        (seed / "user-data").write_text(
            "#cloud-config\ndisable_root: false\nssh_pwauth: false\n"
            f"ssh_authorized_keys:\n  - {pub}\n"
            "package_update: false\npackage_upgrade: false\n"
        )
        run(
            [
                "genisoimage",
                "-quiet",
                "-output",
                str(self.seed),
                "-volid",
                "cidata",
                "-joliet",
                "-rock",
                str(seed / "user-data"),
                str(seed / "meta-data"),
            ]
        )

    def start(self) -> None:
        serial = self.work / "serial.sock"
        args = [
            "qemu-system-x86_64",
            "-machine",
            "q35,accel=kvm",
            "-cpu",
            "host",
            "-m",
            "3072",
            "-smp",
            "2",
            "-drive",
            f"if=pflash,format=raw,unit=0,readonly=on,file={OVMF / 'OVMF_CODE_4M.fd'}",
            "-drive",
            f"if=pflash,format=raw,unit=1,file={self.vars}",
            "-chardev",
            f"socket,id=s0,path={serial},server=on,wait=on",
            "-serial",
            "chardev:s0",
            "-display",
            "none",
            "-qmp",
            f"unix:{self.work / 'qmp.sock'},server=on,wait=off",
            "-netdev",
            f"user,id=n0,hostfwd=tcp:127.0.0.1:{self.port}-:22",
            "-device",
            "virtio-net-pci,netdev=n0",
            "-drive",
            f"file={self.seed},if=none,id=cd,media=cdrom,readonly=on",
            "-device",
            "ide-cd,drive=cd,bus=ide.2",
            "-drive",
            f"file={self.disk0},if=none,id=d0,format=qcow2,discard=unmap",
            "-device",
            "virtio-blk-pci,drive=d0,serial=DECOY0,bootindex=0",
            "-drive",
            f"file={self.disk1},if=none,id=d1,format=qcow2",
            "-device",
            "virtio-blk-pci,drive=d1,serial=DATA1",
        ]
        self.proc = subprocess.Popen(
            args, stdout=open(self.work / "qemu.log", "wb"), stderr=subprocess.STDOUT
        )
        sock = socket.socket(socket.AF_UNIX)
        for _ in range(200):
            try:
                sock.connect(str(serial))
                break
            except OSError:
                time.sleep(0.05)
        threading.Thread(target=self._read, args=(sock,), daemon=True).start()

    def _read(self, sock: socket.socket) -> None:
        partial = ""
        with open(self.work / "serial.log", "w", encoding="utf-8") as out:
            while chunk := sock.recv(4096):
                partial += chunk.decode("utf-8", "replace")
                *done, partial = partial.split("\n")
                for line in done:
                    line = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", line).rstrip("\r")
                    self.lines.append(line)
                    out.write(line + "\n")
                out.flush()

    def ssh(
        self, command: str, timeout: int = 600, stdin: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        args = [
            "ssh",
            "-q",
            "-i",
            str(self.key),
            "-p",
            str(self.port),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "ConnectTimeout=5",
            "root@127.0.0.1",
            command,
        ]
        return subprocess.run(
            args, text=True, capture_output=True, timeout=timeout, input=stdin
        )

    def put(self, data: bytes, remote: str) -> None:
        args = [
            "ssh",
            "-q",
            "-i",
            str(self.key),
            "-p",
            str(self.port),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "root@127.0.0.1",
            f"cat > {remote} && chmod 755 {remote}",
        ]
        done = subprocess.run(args, input=data, capture_output=True, timeout=300)
        if done.returncode != 0:
            raise CellFailed(
                f"cannot copy {remote}: {done.stderr.decode(errors='replace')}"
            )

    def must(self, command: str, timeout: int = 900, stdin: str | None = None) -> str:
        done = self.ssh(command, timeout, stdin)
        log("$", command.splitlines()[0][:120], f"-> {done.returncode}")
        if done.stdout.strip():
            print(done.stdout, flush=True)
        if done.stderr.strip():
            print(done.stderr, file=sys.stderr, flush=True)
        if done.returncode != 0:
            raise CellFailed(
                f"`{command.splitlines()[0][:80]}` ended with {done.returncode}"
            )
        return done.stdout

    def wait_ssh(self, seconds: int) -> None:
        end = time.time() + seconds
        while time.time() < end:
            try:
                if self.ssh("true", timeout=20).returncode == 0:
                    return
            except subprocess.TimeoutExpired:
                pass
            time.sleep(3)
        raise CellFailed("no ssh")

    def wait_exit(self, seconds: int) -> int | None:
        assert self.proc
        try:
            return self.proc.wait(seconds)
        except subprocess.TimeoutExpired:
            return None


class Qmp:
    """QEMU's monitor protocol on a Unix socket: one command at a time."""

    def __init__(self, path: Path) -> None:
        self.sock = socket.socket(socket.AF_UNIX)
        for _ in range(200):
            try:
                self.sock.connect(str(path))
                break
            except OSError:
                time.sleep(0.05)
        self.file = self.sock.makefile("rw", encoding="utf-8")
        self.file.readline()  # the greeting
        self.call("qmp_capabilities")

    def call(self, command: str, **arguments: object) -> object:
        message: dict[str, object] = {"execute": command}
        if arguments:
            message["arguments"] = arguments
        self.file.write(json.dumps(message) + "\n")
        self.file.flush()
        while line := self.file.readline():
            reply = json.loads(line)
            if "return" in reply:
                return reply["return"]
            if "error" in reply:
                raise CellFailed(f"QMP {command}: {reply['error']}")
        raise CellFailed(f"QMP {command}: no reply")


#: The decoy drive's dirty bitmap: what the guest wrote to the decoy disk
#: since its last clear, in 64 KiB clusters.
BITMAP = "decoy-writes"


def dirty(qmp: Qmp) -> int:
    """The bytes the decoy disk's bitmap marks as written."""
    devices = qmp.call("query-block")
    for device in devices if isinstance(devices, list) else []:
        if not isinstance(device, dict) or device.get("device") != "d0":
            continue
        for bitmap in device.get("inserted", {}).get("dirty-bitmaps", []):
            if bitmap.get("name") == BITMAP:
                return int(bitmap["count"])
    raise CellFailed("no dirty bitmap on the decoy drive")


def clear(qmp: Qmp) -> None:
    qmp.call("block-dirty-bitmap-clear", node="d0", name=BITMAP)


def setup_verdict(setup: int, idle: int) -> list[str]:
    """The setup window: ``init --clone`` may write no more of the decoy
    disk than the decoy writes idle in a window as long."""
    if setup > idle:
        return [f"init --clone wrote {setup} bytes of the decoy disk, idle {idle}"]
    return []


def session_verdict(written: int | None) -> list[str]:
    """The session window: the decoy disk untouched from the hidden kernel's
    first line to the probe's end."""
    if written is None:
        return ["the session window was not measured"]
    if written:
        return [f"the session wrote {written} bytes of the decoy disk"]
    return []


class CellFailed(Exception):
    """The cell failed, and why."""


def probe_results(lines: list[str]) -> dict[str, list[str]]:
    """The ``PROBE key=value`` lines from the last ``PROBE begin`` on, by key."""
    begin = max(
        (i for i, line in enumerate(lines) if line.rstrip().endswith("PROBE begin")),
        default=None,
    )
    found: dict[str, list[str]] = {}
    if begin is None:
        return found
    for line in lines[begin:]:
        match = re.search(r"PROBE ([a-z-]+)(?:=(.*))?$", line)
        if match:
            found.setdefault(match.group(1), []).append((match.group(2) or "").strip())
    return found


def verdict(found: dict[str, list[str]]) -> list[str]:
    """What the probe's results fail on: empty when the cell passes."""
    want = {
        "state": "running",
        "failed": "0",
        "opt": "0",
        "hook": "yes",
        "decoy-password": "no",
        "hidden-password": "yes",
        "root-dm": "yes",
    }
    wrong = [
        f"{key}={found.get(key)} (want {value})"
        for key, value in want.items()
        if found.get(key) != [value]
    ]
    if "end" not in found:
        wrong.append("no PROBE end")
    wrong += [f"failed unit {unit}" for unit in found.get("failed-unit", [])]
    return wrong


def cell(name: str, bins: Path, work: Path) -> None:
    spec = DISTROS[name]
    work.mkdir(parents=True, exist_ok=True)
    image = work / "base.qcow2"
    run(["curl", "-fsSL", "--retry", "3", "-o", str(image), spec["image"]])
    log(
        "image",
        spec["image"],
        run(["sha256sum", str(image)], capture_output=True).stdout.split()[0],
    )
    vm = VM(work, image)
    vm.start()
    qmp = Qmp(work / "qmp.sock")
    qmp.call("block-dirty-bitmap-add", node="d0", name=BITMAP, granularity=65536)
    vm.wait_ssh(900)
    vm.must("cloud-init status --wait || true", 1200)
    vm.must(
        "export DEBIAN_FRONTEND=noninteractive; apt-get -q update && "
        f"apt-get -q install -y {spec['packages']}",
        1800,
    )
    # A decoy as NAILS asks for one: a journal in RAM only, no syslog daemon
    # (docs/decoy-requirements.md), set before the volume is made.
    vm.must(
        "set -e; mkdir -p /etc/systemd/journald.conf.d; "
        "printf '[Journal]\\nStorage=volatile\\n' "
        "> /etc/systemd/journald.conf.d/50-volatile.conf; "
        "systemctl restart systemd-journald; rm -rf /var/log/journal; "
        "! systemctl is-active --quiet rsyslog syslog-ng"
    )
    vm.must(
        f"useradd -m -s /bin/bash op && echo 'op:{DECOY_PASSWORD}' | chpasswd && "
        "mkdir -p /opt/vendor && touch /opt/vendor/agent"
    )
    vm.must(
        "set -e; D=$(lsblk -dnpo NAME,SERIAL | awk '$2==\"DATA1\"{print $1}'); "
        "head -c 64 /dev/urandom > /root/key; "
        "cryptsetup -q luksFormat --type luks2 --key-file /root/key $D; "
        "cryptsetup open --key-file /root/key $D data; "
        "cryptsetup refresh --disable-keyring --key-file /root/key data; "
        f"mkfs.ext4 -q /dev/mapper/data; mkdir -p {MNT}; "
        f"mount /dev/mapper/data {MNT}"
    )
    for program in ("nails-kexec", "nails-init"):
        vm.put((bins / program).read_bytes(), f"{MNT}/{program}")
    # The setup window: what init --clone writes to the decoy disk, against
    # what the decoy writes idle in a window as long.
    vm.must("sync")
    clear(qmp)
    began = time.time()
    vm.must(
        f"cd / && {MNT}/nails-kexec init --clone",
        1800,
        stdin=f"{HIDDEN_PASSWORD}\n{HIDDEN_PASSWORD}\n",
    )
    vm.must("sync")
    took, setup = time.time() - began, dirty(qmp)
    clear(qmp)
    time.sleep(max(took, 10.0))
    vm.must("sync")
    idle = dirty(qmp)
    log("setup window", f"{took:.0f}s: init --clone {setup} bytes, idle {idle} bytes")
    vm.must(
        f"set -e; install -m 755 /dev/stdin {MNT}/usr/local/sbin/cell-probe",
        stdin=PROBE,
    )
    vm.must(
        f"set -e; cat > {MNT}/etc/systemd/system/cell-probe.service; "
        "ln -s ../cell-probe.service "
        f"{MNT}/etc/systemd/system/multi-user.target.wants/cell-probe.service; "
        f"touch {MNT}/etc/cell-marker; sync",
        stdin=UNIT,
    )
    started = len(vm.lines)
    vm.ssh(
        "nohup sh -c 'echo yes | systemd-run --scope --quiet "
        f"{MNT}/usr/local/sbin/nails-kexec activate; echo activate-ended=$?' "
        "> /root/activate.log 2>&1 < /dev/null &",
        timeout=60,
    )
    # The session window: from the hidden kernel's first line to the
    # probe's end, nothing may reach the decoy disk.
    session: int | None = None
    cleared = False
    end = time.time() + 1800
    while vm.wait_exit(10) is None:
        lines = vm.lines[started:]
        if not cleared and any("Linux version" in line for line in lines):
            clear(qmp)
            cleared = True
        if (
            cleared
            and session is None
            and any(line.rstrip().endswith("PROBE end") for line in lines)
        ):
            session = dirty(qmp)
        if time.time() > end:
            raise CellFailed("QEMU did not end within 30 minutes")
        try:
            done = vm.ssh("cat /root/activate.log", timeout=20)
        except subprocess.TimeoutExpired:
            continue
        if "activate-ended=" in done.stdout:
            (work / "activate.log").write_text(done.stdout)
            raise CellFailed(
                f"activate ended and the decoy stayed up: {done.stdout.strip()}"
            )
    found = probe_results(vm.lines[started:])
    (work / "probe.json").write_text(json.dumps(found, indent=1))
    log("probe", json.dumps(found))
    wrong = verdict(found) + setup_verdict(setup, idle) + session_verdict(session)
    if wrong:
        raise CellFailed("; ".join(wrong))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python3 -m ci.kexec_distro")
    sub = parser.add_subparsers(dest="verb", required=True)
    runner = sub.add_parser("run")
    runner.add_argument("cell", choices=sorted(DISTROS))
    runner.add_argument("--bin", type=Path, required=True)
    runner.add_argument("--work", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        cell(args.cell, args.bin, args.work)
    except (CellFailed, subprocess.CalledProcessError, subprocess.TimeoutExpired) as e:
        log("FAIL", args.cell, e)
        return 1
    finally:
        # Only the logs are kept: the disks and the firmware store are large.
        for pattern in ("*.qcow2", "*.fd", "*.iso", "id", "id.pub"):
            for path in args.work.glob(pattern):
                path.unlink()
    log("PASS", args.cell)
    return 0


if __name__ == "__main__":
    sys.exit(main())
