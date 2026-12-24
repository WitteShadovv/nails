# SPDX-FileCopyrightText: 2025-2026 WitteShadovv
# SPDX-License-Identifier: GPL-3.0-or-later
"""Enter the hidden system from the window, on a decoy's desktop.

A person opens the volume, starts the window from a terminal of the desktop
and clicks Enter by Restart, Enter… and the answer. The driver does the same:
it reads the buttons off the screen and clicks them with the pointer. While the
window is open it holds nothing of the volume. The first answer meets a program
that keeps the volume busy, so the close fails after the question: the window
must still be there and say that the volume is open. The second one arrives.
In the hidden system a stick can then be unmounted while the window is open.
With a desktop in the hidden system the window then opens there, shows its
status with no error, and ends the session: by End Session or by Emergency. The
computer must
power off as the page says, with nothing written to the decoy's disk since the
arrival.

The volume is the entry harness's (nix/kexec-tests/disks.nix), with a hidden
system that carries the test driver's backdoor.
"""

from __future__ import annotations

import csv
import io
import json
import re
import subprocess
import tempfile
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

#: The test volume's passphrase (nix/kexec-tests/disks.nix).
PASSPHRASE = "kexec-harness-test"
#: Where the decoy mounts the volume, and the engine `init` installs there.
MNT = "/mnt/volume"
ENGINE = f"{MNT}/usr/local/sbin/nails"
#: The hidden system's host name (nix/kexec-tests/hidden-system.nix).
HIDDEN_HOST = "hidden"
#: How often the text of the screen is read larger than it shows.
SCALE = 3
#: The root-owned program that keeps the volume busy for the late refusal.
HOLDER = "window-restart-holder"

#: What a page says when something failed.
ERRORS = r"(?i)could not|\berror\b|\bfailed\b|\brefused\b"
#: Where the window's entry waits while hold.c stands in for it.
KEPT_ENTRY = "/session.kept"
#: The name of the record of writes on each drive.
WRITES = "window-restart"
#: How long each end may take: End Session up to its own forced power-off after
#: a minute, Emergency three seconds by its page, and the screen's reading.
END_SECONDS = {"end": 120, "emergency": 30}

#: One word read off the screen: its text and its box in screen pixels.
Word = tuple[str, int, int, int, int]
#: The words of one line.
Line = list[Word]


def lines_of(tsv: str, scale: int = SCALE) -> list[Line]:
    """The words tesseract's TSV lists, by line, in screen pixels."""
    lines: dict[tuple[str, ...], Line] = {}
    for row in csv.DictReader(io.StringIO(tsv), delimiter="\t", quoting=csv.QUOTE_NONE):
        text = (row.get("text") or "").strip()
        if not text:
            continue
        key = tuple(row[k] for k in ("page_num", "block_num", "par_num", "line_num"))
        box = [int(row[k]) // scale for k in ("left", "top", "width", "height")]
        lines.setdefault(key, []).append((text, box[0], box[1], box[2], box[3]))
    return list(lines.values())


def _plain(word: str) -> str:
    return re.sub(r"[^a-z0-9]", "", word.lower())


def place(
    lines: Sequence[Line], label: str, beside: str = ""
) -> tuple[int, int] | None:
    """The middle of the lowest line that reads ``label`` and nothing else, or
    else of the lowest run of words that does; with ``beside`` only where that
    word stands at the same height. A button stands below the text that names
    it, and a sentence may name a button above it. A question's heading, which
    ends in "?", is no button."""
    wanted = [_plain(word) for word in label.split()]
    heights = [
        word[2] + word[4] // 2
        for line in lines
        for word in line
        if beside and _plain(word[0]) == _plain(beside)
    ]
    found: list[tuple[bool, int, int]] = []
    for line in lines:
        words = [_plain(word[0]) for word in line]
        for at in range(len(words) - len(wanted) + 1):
            if words[at : at + len(wanted)] == wanted:
                first, last = line[at], line[at + len(wanted) - 1]
                x, y = (first[1] + last[1] + last[3]) // 2, first[2] + first[4] // 2
                if not beside or any(abs(y - height) <= 8 for height in heights):
                    alone = len(words) == len(wanted) and last[0][-1] != "?"
                    found.append((alone, y, x))
    if not found:
        return None
    _, y, x = max(found)
    return x, y


def holds(device: str, maps: str, mountinfo: str) -> list[str]:
    """The lines of a process's ``maps`` and ``mountinfo`` that are of the file
    system on ``device`` (``major:minor`` in decimal)."""
    major, minor = (int(part) for part in device.split(":"))
    mapped = f"{major:02x}:{minor:02x}"
    return [
        line
        for line in maps.splitlines()
        if len(line.split()) > 3 and line.split()[3] == mapped
    ] + [
        line
        for line in mountinfo.splitlines()
        if len(line.split()) > 2 and line.split()[2] == device
    ]


def read(shot: Path) -> list[Line]:
    """The lines of the picture ``shot``. tesseract sets one threshold between
    black and white for a whole picture, which the desktop behind the window
    then decides. So it gets only what is thinner than a letter's stroke and
    darker than what is around it, and in a second picture what is brighter:
    each surface is white there, whatever its colour."""
    found: list[Line] = []
    with tempfile.TemporaryDirectory() as tmp:
        large = str(Path(tmp) / "large.png")
        for thin in ("BottomHat", "TopHat"):
            subprocess.run(
                ["magick", str(shot), "-colorspace", "Gray"]
                + ["-morphology", thin, "Square:4", "-level", "0,35%", "-negate"]
                + ["-filter", "Lanczos", "-resize", f"{SCALE * 100}%", large],
                check=True,
            )
            try:
                done = subprocess.run(
                    ["tesseract", large, "-", "--psm", "11", "tsv"],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=90,
                )
            except subprocess.TimeoutExpired:
                continue
            found += lines_of(done.stdout)
    return found


class Restart:
    """One decoy with a desktop, and the way into the hidden system from it.
    ``trace`` is window_trace.py's, logged in: it knows the operator."""

    def __init__(
        self, trace: Any, bundle: str, hold: str, volume: str, shot: str
    ) -> None:
        self.trace = trace
        self.machine = trace.machine
        self.bundle = bundle
        self.hold = hold
        self.volume = volume
        self.shot = shot
        self.report: dict[str, Any] = {}
        self.window = 0
        self.helper = 0
        self.device = ""

    # The screen and the pointer

    def screen(self) -> list[Line]:
        """What the screen reads."""
        with tempfile.TemporaryDirectory() as tmp:
            shot = Path(tmp) / "shot.ppm"
            self.machine.send_monitor_command(f"screendump {shot}")
            deadline = time.monotonic() + 10
            while not shot.exists() or shot.stat().st_size == 0:
                assert time.monotonic() < deadline, "no picture of the screen"
                time.sleep(0.2)
            time.sleep(0.5)
            return read(shot)

    def size(self) -> tuple[int, int]:
        with tempfile.TemporaryDirectory() as tmp:
            shot = Path(tmp) / "shot.ppm"
            self.machine.send_monitor_command(f"screendump {shot}")
            time.sleep(1)
            with shot.open("rb") as file:
                head = file.read(64).split()
            return int(head[1]), int(head[2])

    def _input(self, events: list[dict[str, Any]]) -> None:
        self.machine.qmp_client.send("input-send-event", {"events": events})

    def move(self, x: int, y: int) -> None:
        """The tablet's pointer to the pixel ``x``, ``y``."""
        width, height = self.size()
        self._input(
            [
                {"type": "abs", "data": {"axis": axis, "value": at * 32767 // span}}
                for axis, at, span in (("x", x, width), ("y", y, height))
            ]
        )
        time.sleep(0.5)

    def button(self, name: str) -> None:
        for down in (True, False):
            self._input([{"type": "btn", "data": {"button": name, "down": down}}])
            time.sleep(0.1)

    def wait_for(
        self, label: str, beside: str = "", seconds: int = 120, fail: str = ""
    ) -> tuple[int, int]:
        """Wait until the screen reads ``label`` and return where. ``fail``, a
        pattern, ends the wait at once when the screen reads it."""
        deadline = time.monotonic() + seconds
        while True:
            lines = self.screen()
            at = place(lines, label, beside)
            if at is not None:
                return at
            text = "\n".join(" ".join(word[0] for word in line) for line in lines)
            failed = bool(fail) and re.search(fail, text) is not None
            if failed or time.monotonic() > deadline:
                self.machine.screenshot(f"{self.shot}-lost")
                self.state()
                raise AssertionError(
                    f"the screen never read {label!r}; it reads:\n{text}"
                )
            # A page longer than the window: the pointer is over it.
            self.button("wheel-down")
            time.sleep(1)

    def click(self, label: str, beside: str = "", **wait: Any) -> None:
        x, y = self.wait_for(label, beside, **wait)
        self.move(x, y)
        self.machine.log(f"click {label!r} at {x}, {y}")
        self.button("left")

    # The volume

    def open_volume(self) -> None:
        """Unlock and mount the volume, and put the window beside the engine
        that lies there."""
        m = self.machine
        m.succeed(
            f"printf %s {PASSPHRASE} | cryptsetup open --disable-keyring "
            f"--key-file - {self.volume} volume",
            f"mkdir -p {MNT} && mount /dev/mapper/volume {MNT}",
            f"mkdir -p {MNT}/etc/nails && "
            f"printf 'accept-visible-header\\n' > {MNT}/etc/nails/kexec.conf",
            f"cp -R {self.bundle} {MNT}/gui && chown -R root:root {MNT}/gui && "
            f"chmod 0711 {MNT}/gui/bin/session {MNT}/gui/libexec/session",
            f"install -m 0711 {self.hold} {MNT}/gui/hold",
            "sync",
        )
        self.device = m.succeed(f"findmnt -no MAJ:MIN {MNT}").strip()

    def check(self) -> None:
        """The readiness report, which refuses nothing. In a scope, as a
        terminal's is: `unit` refuses this shell's service."""
        _, said = self.machine.execute(
            f"systemd-run --scope --quiet {ENGINE} check 2>&1", timeout=300
        )
        print(f"nails check:\n{said}")
        self.report["check"] = said.splitlines()
        assert "ready " in said, "the readiness report says nothing"
        assert not re.search(r"(?m)^refused\b", said), "the decoy is refused"

    def state(self) -> None:
        """What a failure needs to be explained."""
        _, said = self.machine.execute(
            f"findmnt {MNT}; dmsetup ls; ps -eo pid,user,comm,cgroup | grep -iE "
            "'session|copy|nails' ; journalctl -b --no-pager -n 40"
        )
        print(said)

    def mounts(self) -> list[str]:
        """The mounts of the decoy, and systemd's units of them."""
        said = self.machine.succeed(
            "cat /proc/1/mountinfo; "
            "systemctl list-units --all --type=mount --plain --no-legend"
        )
        # A FUSE portal or a user's runtime directory comes when it will.
        return sorted(
            " ".join(line.split())
            for line in said.splitlines()
            if "/run/user" not in line
        )

    # The window

    def open_window(self) -> None:
        """Start the window as a terminal of the desktop does: in a scope of
        the operator's own, under sudo."""
        m = self.machine
        before = self.mounts()
        hook = "" if self.trace.admitted else "NAILS_TEST_ADMIT_WINDOW=1 "
        line = (
            "systemd-run --user --scope --quiet --collect "
            f"sudo {hook}{ENGINE} --json gui"
        )
        out = m.succeed(self.trace.operator(line))
        opened = json.loads(out.strip().splitlines()[-1])
        assert opened["ok"] is True, opened
        self.window = opened["data"]["window_pid"]
        self.helper = opened["data"]["helper_pid"]
        self.wait_for("hidden session")
        m.screenshot(self.shot)
        after = self.mounts()
        assert before == after, (
            f"the window's mounts show on the decoy: {sorted(set(after) ^ set(before))}"
        )
        self.holds_nothing()

    def holds_nothing(self) -> None:
        """Neither the window nor the helper maps a file of the volume, has
        one open or sees a mount of it, and neither may dump core."""
        m = self.machine
        for who, pid in (("window", self.window), ("helper", self.helper)):
            maps = m.succeed(f"cat /proc/{pid}/maps")
            # The helper sees the decoy's own mounts, which hold the volume
            # only as long as the decoy does.
            mountinfo = (
                m.succeed(f"cat /proc/{pid}/mountinfo") if who == "window" else ""
            )
            held = holds(self.device, maps, mountinfo)
            assert not held, f"the {who} holds the volume: {held}"
            assert len(maps.splitlines()) > 5, f"the {who}'s maps did not read"
            opened = m.succeed(
                f"for fd in /proc/{pid}/fd/* /proc/{pid}/cwd /proc/{pid}/root; "
                "do stat -L -c '%Hd:%Ld %n' $fd; done"
            )
            of_volume = [
                line for line in opened.splitlines() if line.split()[0] == self.device
            ]
            assert not of_volume, f"the {who} has files of the volume open: {of_volume}"
            limits = m.succeed(f"cat /proc/{pid}/limits")
            assert re.search(r"Max core file size\s+0\s+0\s", limits), limits
        # The probe is live: this shell's own open file of the volume shows.
        control = m.succeed(f"stat -L -c '%Hd:%Ld' /proc/self/fd/0 < {ENGINE}").strip()
        assert control == self.device, f"{control} is not the volume's {self.device}"
        self.report["holds"] = "nothing of the volume"

    def answer(self) -> None:
        """Enter by Restart, up to the question."""
        self.click("Enter", beside="Check", seconds=180)
        self.wait_for("Shut Down and Enter", seconds=300, fail=r"(?i)\brefused\b")
        self.machine.screenshot(f"{self.shot}-question")

    def refused_late(self) -> None:
        """A program opens a file of the volume while the question stands, so
        the close fails after the answer: the window stays and says that the
        volume is still open, and it is."""
        m = self.machine
        self.click("Enter by Restart")
        self.answer()
        m.succeed(
            f"systemd-run --quiet --unit={HOLDER} "
            f"sh -c 'exec sleep infinity < {ENGINE}'"
        )
        self.click("Shut Down and Enter")
        self.wait_for("still open at", seconds=180)
        m.screenshot(f"{self.shot}-late-refusal")
        m.succeed(f"kill -0 {self.window} && kill -0 {self.helper}")
        m.succeed(f"mountpoint -q {MNT} && test -f {ENGINE}")
        assert m.succeed("cat /sys/kernel/kexec_loaded").strip() == "0"
        self.report["late_refusal"] = "told, with the volume open"
        m.succeed(f"systemctl stop {HOLDER}")

    def arrive(self) -> None:
        """The second answer closes the volume and starts the hidden system."""
        m = self.machine
        self.answer()
        self.click("Shut Down and Enter")
        m.connected = False
        m.connect()
        host = m.succeed("cat /proc/sys/kernel/hostname").strip()
        assert host == HIDDEN_HOST, f"arrived on {host!r}"
        m.wait_for_unit("multi-user.target")
        root = m.succeed("findmnt -no SOURCE /").strip()
        assert root.startswith("/dev/mapper/"), f"the root is {root}"
        print(m.succeed(f"uname -r; {ENGINE.removeprefix(MNT)} status"))
        self.report["arrived"] = {"host": host, "root": root}

    def unplug(self) -> None:
        """In the hidden system: a stick mounted before the window starts can
        be unmounted while the window is open, and its device is free then.
        No desktop runs there, so hold.c stands in for the window's program.
        A private copy of the mounts, the control, keeps the device busy."""
        m = self.machine
        stick, at = "/run/stick.img", "/run/stick"
        m.succeed(
            f"mv /gui/bin/session {KEPT_ENTRY} && mv /gui/hold /gui/bin/session",
            f"truncate -s 32M {stick} && mkfs.ext4 -q {stick} && mkdir {at}",
        )
        m.wait_for_unit("user@1000.service")
        for who in ("control", "window"):
            device = m.succeed(f"losetup -f --show {stick}").strip()
            m.succeed(f"mount {device} {at}")
            pids: list[int] = []
            if who == "control":
                m.succeed(
                    "systemd-run --quiet --unit=stick-copy "
                    "unshare --mount sleep infinity"
                )
                m.wait_until_succeeds("pgrep -x sleep", timeout=30)
            else:
                out = m.succeed(f"SUDO_UID=1000 {ENGINE.removeprefix(MNT)} --json gui")
                opened = json.loads(out.strip().splitlines()[-1])
                assert opened["ok"] is True, opened
                pids = [opened["data"][k] for k in ("window_pid", "helper_pid")]
            m.succeed(f"umount {at}")
            busy, said = m.execute(f"wipefs --all {device} 2>&1")
            print(f"{who}: the stick's device: {said.strip()}")
            if who == "control":
                assert busy, "a copy of the mounts did not keep the device busy"
                m.succeed("systemctl stop stick-copy")
            else:
                assert not busy, f"the window keeps the stick mounted: {said}"
                m.succeed("kill -0 " + " ".join(str(pid) for pid in pids))
                m.succeed(f"kill {pids[0]}")
            m.succeed(f"losetup -d {device}")
        m.succeed(f"mv {KEPT_ENTRY} /gui/bin/session")
        self.report["unplug"] = "free while the window is open"

    def session(self, hidden: Any, end: str) -> None:
        """In the hidden system: its window, as ``hidden`` (a window_trace.py
        Trace of that desktop's operator) opens it, and its ``end``."""
        m = self.machine
        hidden.login()
        out = m.succeed(hidden.operator(f"sudo {hidden.engine} --json gui"))
        opened = json.loads(out.strip().splitlines()[-1])
        assert opened["ok"] is True, opened
        self.wait_for("End Session", seconds=180, fail=ERRORS)
        # The status has been read, or its error stands there.
        deadline = time.monotonic() + 60
        while "Reading the session" in (text := self.text()):
            assert time.monotonic() < deadline, f"the status never came:\n{text}"
            time.sleep(1)
        m.screenshot(f"{self.shot}-session")
        print(f"FINDING: the session's page reads:\n{text}")
        assert not re.search(ERRORS, text), f"the session's page fails:\n{text}"
        since = len(m.get_console_log())
        if end == "end":
            self.click("End Session")
            self.click("Power Off", fail=ERRORS)
            self.wait_for("Power Off Now")
            m.screenshot(f"{self.shot}-end-question")
            self.click("Power Off")
        else:
            self.click("Emergency")
            self.wait_for("Power Off at Once", fail=ERRORS)
            m.screenshot(f"{self.shot}-emergency")
            self.click("Power Off at Once")
        reason = self._wait_for_power_off(END_SECONDS[end])
        console = m.get_console_log()[since:]
        orderly = "Shutting down" in console or "systemd-shutdown" in console
        written = self._written()
        self.report["session"] = {
            "end": end,
            "reason": reason,
            "orderly": orderly,
            "written": written,
        }
        print(f"FINDING: the session's end: {self.report['session']}")
        print(console[-4000:])
        assert reason == "guest-shutdown", f"the computer ended by {reason!r}"
        assert written["volume"] > 0, "the record of writes saw none to the volume"
        assert written["decoy"] == 0, f"the session wrote to the decoy: {written}"
        assert orderly == (end == "end"), f"not the end the page names:\n{console}"

    def text(self) -> str:
        """What the screen reads."""
        return "\n".join(" ".join(word[0] for word in line) for line in self.screen())

    def _qmp(self, command: str, **arguments: Any) -> Any:
        return self.machine.qmp_client.send(command, arguments).get("return")

    def _drives(self) -> dict[str, dict[str, Any]]:
        """The writable drives: the volume's, by its file, and the decoy's."""
        found: dict[str, dict[str, Any]] = {}
        for block in self._qmp("query-block"):
            inserted = block.get("inserted")
            if not inserted or inserted["ro"]:
                continue
            node = inserted["node-name"]
            # `snapshot=on` puts a file of QEMU's own above the volume's image.
            image = json.dumps(inserted["image"])
            name = "volume" if "kexec-disk-whole" in image else "decoy"
            if name == "decoy" and "machine.qcow2" not in image:
                continue
            assert name not in found, f"two drives are the {name}'s: {image}"
            found[name] = {"node": node, "bitmaps": inserted.get("dirty-bitmaps", [])}
        assert set(found) == {"volume", "decoy"}, f"the drives are {found}"
        return found

    def _record_writes(self) -> None:
        for drive in self._drives().values():
            self._qmp("block-dirty-bitmap-add", node=drive["node"], name=WRITES)

    def _written(self) -> dict[str, int]:
        """The bytes written to each drive since :meth:`_record_writes`."""
        return {
            name: next(b["count"] for b in drive["bitmaps"] if b["name"] == WRITES)
            for name, drive in self._drives().items()
        }

    def _wait_for_power_off(self, seconds: int) -> str:
        """Wait until QEMU pauses at the power-off, and return its reason."""
        deadline = time.monotonic() + seconds
        while self._qmp("query-status")["status"] != "shutdown":
            assert time.monotonic() < deadline, f"no power-off in {seconds} s"
            time.sleep(0.2)
        events = self.machine.qmp_client.pending_events
        while not events.empty():
            event = events.get_nowait()
            if event.get("event") == "SHUTDOWN":
                return str(event["data"]["reason"])
        return "no SHUTDOWN event"

    def run(self, hidden: Any, end: str | None) -> None:
        self.open_volume()
        self.check()
        self.open_window()
        self.refused_late()
        self.arrive()
        if end is not None:
            self._record_writes()
        self.unplug()
        if end is not None:
            self.session(hidden, end)
        print(f"FINDING: {json.dumps(self.report)}")
