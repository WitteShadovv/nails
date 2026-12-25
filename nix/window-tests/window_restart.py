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
status with no error, and ends the session: by End Session, by Emergency, or by
Emergency while its helper is stopped, where the window powers off itself. The
computer must power off as the page says, with nothing written to the decoy's
disk since the arrival.

The volume is the entry harness's (nix/kexec-tests/disks.nix), with a hidden
system that carries the test driver's backdoor.
"""

from __future__ import annotations

import json
import re
import select
import socket
import tempfile
import time
from pathlib import Path
from typing import Any

import window_screen

#: The test volume's passphrase (nix/kexec-tests/disks.nix).
PASSPHRASE = "kexec-harness-test"
#: Where the decoy mounts the volume, as docs/kexec-install.md does, and the
#: engine `init` installs there.
MNT = "/run/data"
ENGINE = f"{MNT}/usr/local/sbin/nails"
#: Prints the name of the crypt device a system's root lies on, and nothing for
#: another root. Not the host name: the entry gives the volume's system the
#: decoy's, so that the network cannot tell them apart.
ROOT_NAME = 'cat "/sys/dev/block/$(stat -c %Hd:%Ld /)/dm/name" 2>/dev/null || true'
#: The one nails-init makes for the hidden system's root.
HIDDEN_ROOT = "nails-root"
#: The root-owned program that keeps the volume busy for the late refusal.
HOLDER = "window-restart-holder"
#: The one that keeps a copy of the mounts, and with it the stick.
COPIER = "window-restart-copier"
#: What a system's shell says once it answers (the test driver's backdoor).
GREETING = b"Spawning backdoor root shell"
#: How long a program that sets up a fault may take to run.
FAULT_SECONDS = 30

#: How many steps scroll through the longest page.
SCROLLS = 6
#: What a page says when something failed.
ERRORS = r"(?i)could not|\berror\b|\bfailed\b|\brefused\b"
#: What the page says when the entry refuses before its question.
REFUSED = r"(?i)\brefused\b"
#: A row of the engine that refuses: `check`'s begins with the word, and
#: `activate`'s ends with the refusal's id.
REFUSAL = re.compile(r"^refused\b|\([a-z][a-z-]*\)$")
#: What the kernel's crash store reads, and who may change it: a point release
#: can take the write bit off a switch that the entry turns.
CRASH_STORE = (
    "ls -l /sys/module/pstore/parameters /sys/module/efi_pstore/parameters; "
    "grep -H . /sys/module/pstore/parameters/* /sys/module/efi_pstore/parameters/*"
)
#: Where the window's entry waits while hold.c stands in for it.
KEPT_ENTRY = "/session.kept"
#: The name of the record of writes on each drive.
WRITES = "window-restart"
#: How long each end may take: End Session up to its own forced power-off after
#: a minute, Emergency three seconds by its page, and the screen's reading.
END_SECONDS = {"end": 120, "emergency": 30, "stopped": 120}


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
        self.scrolled = 0
        self.device = ""

    # The screen and the pointer

    def screen(self) -> list[window_screen.Line]:
        """What the screen reads."""
        return window_screen.screen(self.machine)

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

    def scroll(self) -> None:
        """Show another part of a page longer than the window: down to its end,
        then back up to its start, and again. The pointer goes over the page
        first, since the buttons at its foot do not scroll."""
        width, height = self.size()
        self.move(width // 2, height // 2)
        down = self.scrolled % (2 * SCROLLS) < SCROLLS
        self.scrolled += 1
        for _ in range(3):
            self.button("wheel-down" if down else "wheel-up")
        time.sleep(1)

    def wait_for(
        self, label: str, beside: str = "", seconds: int = 120, fail: str = ""
    ) -> tuple[int, int]:
        """Wait until the screen reads ``label`` and return where. ``fail``, a
        pattern, ends the wait at once when the screen reads it. So does
        another system that comes up."""
        deadline = time.monotonic() + seconds
        while True:
            self.still_the_same_system(label)
            lines = self.screen()
            at = window_screen.place(lines, label, beside)
            if at is not None:
                return at
            text = window_screen.text(lines)
            failed = bool(fail) and re.search(fail, text) is not None
            if failed or time.monotonic() > deadline:
                self.machine.screenshot(f"{self.shot}-lost")
                why = f"\n{self.refusals()}\n" if failed and fail == REFUSED else ""
                self.state()
                raise AssertionError(
                    f"the screen never read {label!r}; {why}it reads:\n{text}"
                )
            self.scroll()

    def still_the_same_system(self, label: str) -> None:
        """Fail when another system came up while the screen was to read
        ``label``. Its shell greets where the last one answered, and a command
        sent before that is read gets the greeting for an answer."""
        m = self.machine
        if not select.select([m.shell], [], [], 0)[0]:
            return
        if GREETING not in m.shell.recv(1024, socket.MSG_PEEK):
            return
        m.connected = False
        m.connect()
        root = m.succeed(ROOT_NAME).strip()
        came = (
            "the hidden system came up, no refusal"
            if root == HIDDEN_ROOT
            else f"a system with the root {root!r} came up"
        )
        m.screenshot(f"{self.shot}-lost")
        raise AssertionError(f"{came}: the screen was to read {label!r}")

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
            # Not install(1), as in window_trace.py.
            f"cp {self.hold} {MNT}/gui/hold && chmod 0711 {MNT}/gui/hold",
            "sync",
        )
        self.device = m.succeed(f"findmnt -no MAJ:MIN {MNT}").strip()

    def in_a_terminal(self, command: str, trace: Any = None) -> str:
        """``command`` of the engine as the operator runs it under sudo in a
        terminal of the desktop, which has a scope of its own. The desktop is
        the decoy's, or that of ``trace``."""
        line = f"systemd-run --user --scope --quiet --collect {command}"
        return str((trace or self.trace).operator(line))

    def refusals(self) -> str:
        """Every row that refuses the entry now, by its id and text. The page
        shows them further down than the window is high, so the engine is asked:
        as the window's helper runs it, in the operator's scope under sudo, and
        as root outside the desktop. What only the first names comes from the
        desktop's session."""
        found: list[str] = []
        for who, command in (
            (
                "activate",
                self.in_a_terminal(f"sudo {ENGINE} activate < /dev/null 2>&1"),
            ),
            ("check", self.in_a_terminal(f"sudo {ENGINE} check 2>&1")),
            (
                "check outside the desktop",
                f"systemd-run --scope --quiet {ENGINE} check 2>&1",
            ),
        ):
            _, said = self.machine.execute(command, timeout=300)
            print(f"{who}, with the window open:\n{said}")
            rows = [line for line in said.splitlines() if REFUSAL.search(line.strip())]
            found += [f"{who}: {row}" for row in rows or ["refuses nothing"]]
        return "\n".join(found)

    def check(self, when: str) -> None:
        """The readiness report, which refuses nothing. It is asked where the
        window's entry runs: in the operator's scope, under sudo."""
        _, said = self.machine.execute(
            self.in_a_terminal(f"sudo {ENGINE} check 2>&1"), timeout=300
        )
        print(f"nails check, {when}:\n{said}")
        self.report[f"check, {when}"] = said.splitlines()
        assert "ready " in said, "the readiness report says nothing"
        assert not re.search(r"(?m)^refused\b", said), f"the decoy is refused, {when}"

    def state(self) -> None:
        """What a failure needs to be explained, with the whole page."""
        for _ in range(SCROLLS):
            self.scroll()
            print(f"further on the page:\n{self.text()}")
        _, said = self.machine.execute(
            f"uname -r; findmnt {MNT}; dmsetup ls; {CRASH_STORE}; "
            "ps -eo pid,ppid,user,comm,cgroup; journalctl -b --no-pager -n 40"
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
        out = m.succeed(self.in_a_terminal(f"sudo {hook}{ENGINE} --json gui"))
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
        self.wait_for("Shut Down and Enter", seconds=300, fail=REFUSED)
        self.machine.screenshot(f"{self.shot}-question")

    def sleeper(self, unit: str, command: str) -> int:
        """Run ``command``, which becomes ``{sleep} infinity``, as the service
        ``unit`` and return its process id once it is that. A service finds
        no program by its name on NixOS, so ``{sh}``, ``{sleep}`` and
        ``{unshare}`` stand for the paths this shell finds."""
        m = self.machine
        paths = {
            name: m.succeed(f"command -v {name}").strip()
            for name in ("sh", "sleep", "unshare")
        }
        assert all(path.startswith("/") for path in paths.values()), paths
        m.succeed(f"systemd-run --quiet --unit={unit} {command.format(**paths)}")
        deadline = time.monotonic() + FAULT_SECONDS
        while True:
            said = m.succeed(f"systemctl show -p ActiveState,MainPID {unit}")
            now = dict(line.split("=", 1) for line in said.split())
            state, pid = now["ActiveState"], int(now["MainPID"])
            # Not by its name, which NixOS's sleep sets to the path it was
            # called by, and not by the line's end, which unshare has too.
            _, line = m.execute(f"tr '\\0' '\\n' < /proc/{pid}/cmdline")
            if state == "active" and line.splitlines() == [paths["sleep"], "infinity"]:
                return pid
            if state == "failed" or time.monotonic() > deadline:
                _, why = m.execute(f"systemctl status --no-pager {unit}")
                raise AssertionError(f"{unit} does not run ({state}):\n{why}")
            time.sleep(1)

    def refused_late(self) -> None:
        """A program opens a file of the volume while the question stands, so
        the entry refuses after the answer: the window stays and says that
        programs use the volume, and it is still mounted."""
        m = self.machine
        self.click("Enter by Restart")
        self.answer()
        # The entry runs now, and its own check counts every program that has
        # a file of the volume open.
        self.holds_nothing()
        pid = self.sleeper(HOLDER, f"{{sh}} -c 'exec {{sleep}} infinity < {ENGINE}'")
        held = m.succeed(f"stat -L -c '%Hd:%Ld' /proc/{pid}/fd/0").strip()
        assert held == self.device, f"{HOLDER} holds {held}, not {self.device}"
        self.click("Shut Down and Enter")
        self.wait_for("Programs named in", seconds=180)
        m.screenshot(f"{self.shot}-late-refusal")
        m.succeed(f"kill -0 {self.window} && kill -0 {self.helper}")
        m.succeed(f"mountpoint -q {MNT} && test -f {ENGINE}")
        assert m.succeed("cat /sys/kernel/kexec_loaded").strip() == "0"
        self.report["late_refusal"] = "told, with the volume open"
        m.succeed(f"systemctl stop {HOLDER}")

    def arrive(self) -> None:
        """The second answer closes the volume and starts the hidden system,
        which has the decoy's name on the network."""
        m = self.machine
        root = m.succeed(ROOT_NAME).strip()
        assert root != HIDDEN_ROOT, f"the decoy's root is {root!r} too"
        name = m.succeed("cat /proc/sys/kernel/hostname").strip()
        self.answer()
        self.click("Shut Down and Enter")
        m.connected = False
        m.connect()
        root = m.succeed(ROOT_NAME).strip()
        assert root == HIDDEN_ROOT, f"arrived on a system with the root {root!r}"
        host = m.succeed("cat /proc/sys/kernel/hostname").strip()
        assert host == name, f"the hidden system is {host!r}, the decoy {name!r}"
        m.wait_for_unit("multi-user.target")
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
                pid = self.sleeper(COPIER, "{unshare} --mount {sleep} infinity")
                own, system = (
                    m.succeed(f"readlink /proc/{of}/ns/mnt") for of in (pid, 1)
                )
                assert own != system, f"{COPIER} has no mounts of its own: {own}"
                m.succeed(f"grep -q ' {at} ' /proc/{pid}/mountinfo")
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
                m.succeed(f"systemctl stop {COPIER}")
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
        # From a terminal here too: polkit lets the programs of an active
        # session power off, which is all a window without its helper has.
        out = m.succeed(self.in_a_terminal(f"sudo {hidden.engine} --json gui", hidden))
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
            # The page keeps its own "Power Off…" below the question.
            self.click("Power Off", beside="Cancel")
        else:
            if end == "stopped":
                # A helper that does not answer: the window powers off itself.
                self.may_power_off(hidden, opened["data"]["window_pid"])
                m.succeed(f"kill -STOP {opened['data']['helper_pid']}")
            self.click("Emergency")
            self.wait_for("Power Off at Once", fail=ERRORS)
            m.screenshot(f"{self.shot}-emergency")
            self.click("Power Off at Once")
        try:
            reason = self._wait_for_power_off(END_SECONDS[end])
        except AssertionError:
            m.screenshot(f"{self.shot}-still-on")
            _, said = m.execute(
                "ps -eo pid,ppid,user,stat,comm,cgroup; loginctl --no-pager; "
                "systemd-inhibit --list --no-pager; journalctl -b --no-pager -n 60",
                timeout=60,
            )
            print(f"the hidden system is still on: {self.text()}\n{said}")
            raise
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
        assert orderly == (end != "emergency"), f"not the end expected:\n{console}"
        # The driver syncs a machine it takes for running once the test is done,
        # and would wait for the answer of one that is off.
        m.crash()

    def may_power_off(self, hidden: Any, window: int) -> None:
        """polkit lets the window's process power off without a password, and
        not one outside the desktop's session, so the question tells them
        apart."""
        asks = "pkcheck --action-id org.freedesktop.login1.power-off --process"
        inside, said = self.machine.execute(f"{asks} {window} 2>&1")
        outside, other = self.machine.execute(hidden.operator(f"{asks} $$ 2>&1"))
        print(f"FINDING: may the window power off: {inside} {said.strip()!r}")
        print(f"FINDING: may a shell outside the session: {outside} {other.strip()!r}")
        assert inside == 0, f"polkit refuses the window's power-off: {said}"
        assert outside != 0, "polkit lets every process power off"

    def text(self) -> str:
        """What the screen reads."""
        return window_screen.text(self.screen())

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
        self.check("before the window")
        self.open_window()
        self.check("with the window open")
        self.refused_late()
        self.arrive()
        if end is not None:
            self._record_writes()
        self.unplug()
        if end is not None:
            self.session(hidden, end)
        print(f"FINDING: {json.dumps(self.report)}")
