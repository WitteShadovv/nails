"""Boot a built desktop image once and check that its desktop session starts.

build.sh runs this after the install. The disk boots the way the kexec cells
boot a decoy: UEFI (OVMF with no saved boot entries), the q35 machine, the
disk on its SATA controller, the standard VGA card, and every write thrown
away (``snapshot=on``). Then it logs the test user in on the serial console
and waits until:

- logind has a graphical session (Type ``wayland`` or ``x11``) of the test
  user, started by the display manager's automatic login;
- the desktop's shell (``gnome-shell``, ``plasmashell``) runs as that user.

It records the session, the system state and its failed units (recorded, not
judged: the tests judge them per family) in ``session.json``, takes a
screenshot of the display (``screen.png``) over QMP and stops the VM.

    python3 verify.py --disk D --firmware OVMF.fd --image I.json --logs L --work W
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

#: How long the boot may take to reach the serial login prompt, and how long
#: the desktop session may take after the login, in seconds.
BOOT_TIMEOUT = 600
SESSION_TIMEOUT = 420

#: What the guest runs, as the test user, once logged in on the serial line.
#: It prints ``NAILS-CHECK key=value`` lines and an end marker.
CHECK = r"""
user=$(id -un)
deadline=$(( $(date +%s) + SESSION_TIMEOUT ))
while :; do
  graphical=
  for s in $(loginctl list-sessions --no-legend | awk '{print $1}'); do
    props=$(loginctl show-session "$s" -p Name -p Type -p Class -p Service \
      -p State -p Active)
    get() { printf '%s\n' "$props" | sed -n "s/^$1=//p"; }
    type=$(get Type)
    if [ "$(get Name)" = "$user" ] && [ "$(get Class)" = user ] \
      && { [ "$type" = wayland ] || [ "$type" = x11 ]; }; then
      graphical="$s $type $(get Service) $(get State) $(get Active)"
      break
    fi
  done
  # NixOS runs the shell as .gnome-shell-wrapped.
  shell=$(pgrep -u "$user" -f '(^|/)\.?PROCESS(-wrapped)?( |$)' | head -n 1)
  if [ -n "$graphical" ] && [ -n "$shell" ]; then break; fi
  [ "$(date +%s)" -lt "$deadline" ] || break
  sleep 5
done
state=$(timeout 120 systemctl is-system-running --wait 2>/dev/null)
failed=$(systemctl --failed --no-legend --plain | awk '{print $1}' | paste -sd, -)
set -- $graphical
out() { printf 'NAILS-CHECK %s=%s\n' "$1" "$2"; }
out session "$1"; out type "$2"; out service "$3"; out state "$4"; out active "$5"
out shellPid "$shell"; out system "$state"; out failed "$failed"
out kernel "$(uname -r)"
printf 'NAILS-CHECK-END\n'
"""


#: Terminal escapes (colours, titles, the OSC 3008 context marks of newer
#: systemd) that would split a prompt like "$ " on the line.
ESCAPES = re.compile(
    rb"\x1b(?:\[[0-9;?]*[A-Za-z]|\][^\x07\x1b]*(?:\x07|\x1b\\)|P[^\x1b]*\x1b\\)"
)


class Serial:
    """The guest's serial line over a Unix socket, with everything it says
    kept in a log file."""

    def __init__(self, path: Path, log: Path) -> None:
        self.sock = _connect(path)
        self.sock.settimeout(1)
        self.log = log.open("ab")
        self.buffer = b""
        #: What came before the needle the last wait found.
        self.consumed = b""

    def read(self) -> None:
        try:
            data = self.sock.recv(65536)
        except TimeoutError:
            return
        if data:
            self.log.write(data)
            self.log.flush()
            self.buffer += data

    def wait(self, needle: bytes, timeout: float) -> bool:
        """Wait for ``needle`` in what came since the last wait."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.buffer = ESCAPES.sub(b"", self.buffer)
            index = self.buffer.find(needle)
            if index >= 0:
                self.consumed = self.buffer[:index]
                self.buffer = self.buffer[index + len(needle) :]
                return True
            self.read()
        return False

    def send(self, text: str) -> None:
        for chunk in (text[i : i + 64] for i in range(0, len(text), 64)):
            self.sock.sendall(chunk.encode())
            time.sleep(0.05)


class Qmp:
    def __init__(self, path: Path) -> None:
        self.sock = _connect(path)
        self.file = self.sock.makefile("rwb")
        self._line()
        self.command("qmp_capabilities")

    def _line(self) -> dict:
        while True:
            message = json.loads(self.file.readline())
            if "event" not in message:
                return message

    def command(self, name: str, **arguments: object) -> dict:
        self.file.write(
            json.dumps({"execute": name, "arguments": arguments}).encode() + b"\n"
        )
        self.file.flush()
        return self._line()


def _connect(path: Path) -> socket.socket:
    for _ in range(100):
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.connect(str(path))
            return sock
        except (FileNotFoundError, ConnectionRefusedError):
            time.sleep(0.1)
    raise SystemExit(f"verify: QEMU did not open {path}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--disk", type=Path, required=True)
    parser.add_argument("--firmware", type=Path, required=True)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--logs", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    args = parser.parse_args()

    image = json.loads(args.image.read_text())
    user = image["user"]
    process = image["session"]["process"]
    serial_sock = args.work / "serial.sock"
    qmp_sock = args.work / "qmp.sock"
    qemu = subprocess.Popen(
        [
            "qemu-system-x86_64",
            "-machine", "q35,accel=kvm",
            "-cpu", "max",
            "-m", str(image.get("memory", 4096)),
            "-smp", "4",
            "-bios", str(args.firmware),
            "-drive", f"file={args.disk},format=qcow2,if=ide,snapshot=on",
            "-device", "virtio-rng-pci",
            "-netdev", "user,id=net0",
            "-device", "virtio-net-pci,netdev=net0",
            "-vga", "std",
            "-display", "none",
            "-monitor", "none",
            "-serial", f"unix:{serial_sock},server=on,wait=off",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
            "-no-reboot",
        ],
        stdout=(args.logs / "verify-qemu.log").open("wb"),
        stderr=subprocess.STDOUT,
    )  # fmt: skip
    try:
        serial = Serial(serial_sock, args.logs / "verify-serial.log")
        qmp = Qmp(qmp_sock)
        result = check(serial, user, process)
        shot = args.work / "screen.png"
        reply = qmp.command("screendump", filename=str(shot), format="png")
        if "error" not in reply and shot.exists():
            (args.logs / "screen.png").write_bytes(shot.read_bytes())
    finally:
        qemu.kill()
        qemu.wait()
    if result is None:
        print("verify: no check result on the serial line", file=sys.stderr)
        return 1
    (args.logs / "session.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    if not result["session"]:
        print(f"verify: {user['name']} has no graphical session", file=sys.stderr)
        return 1
    if not result["shellPid"]:
        print(f"verify: {process} does not run as {user['name']}", file=sys.stderr)
        return 1
    return 0


def check(serial: Serial, user: dict, process: str) -> dict | None:
    if not serial.wait(b"login: ", BOOT_TIMEOUT):
        print("verify: no login prompt on the serial line", file=sys.stderr)
        return None
    # The prompt can come before the getty is ready, and the first line can
    # be lost to the console's own output: try the login a few times.
    for _ in range(5):
        serial.send(user["name"] + "\n")
        if serial.wait(b"assword: ", 30):
            serial.send(user["password"] + "\n")
            if serial.wait(b"$ ", 60):
                break
        serial.send("\n")
        serial.wait(b"login: ", 30)
    else:
        print("verify: the serial login failed", file=sys.stderr)
        return None
    script = CHECK.replace("SESSION_TIMEOUT", str(SESSION_TIMEOUT)).replace(
        "PROCESS", process
    )
    encoded = base64.b64encode(script.encode()).decode()
    serial.send(f"stty -echo; echo {encoded} | base64 -d | bash\n")
    if not serial.wait(b"NAILS-CHECK-END", SESSION_TIMEOUT + 300):
        return None
    raw: dict[str, str] = {}
    for line in serial.consumed.decode(errors="replace").splitlines():
        # Anything the terminal printed before the mark on the same line
        # (an escape the pattern missed) is no part of it.
        mark = line.find("NAILS-CHECK ")
        if mark >= 0 and "=" in line[mark:]:
            key, _, value = line[mark + len("NAILS-CHECK ") :].partition("=")
            raw[key] = value.strip()
    if "kernel" not in raw:
        return None
    return {
        "session": raw.get("session", ""),
        "type": raw.get("type", ""),
        "service": raw.get("service", ""),
        "state": raw.get("state", ""),
        "active": raw.get("active") == "yes",
        "shellPid": raw.get("shellPid", ""),
        "systemState": raw.get("system", ""),
        "failedUnits": [u for u in raw.get("failed", "").split(",") if u],
        "kernel": raw["kernel"],
    }


if __name__ == "__main__":
    sys.exit(main())
