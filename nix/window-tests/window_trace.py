"""The window's trace test on a decoy desktop, for the NixOS cells and the
distribution cells alike (nixos.nix, distro.nix).

What `sudo <engine> gui` leaves on the decoy's disk, in its journal and on its
buses, on one desktop, against the least any NAILS command costs there: sudo
and the engine's start. :class:`Trace` drives the phases, each as long as the
others and each after the decoy disk was aged (window_trace_walk.py) and the
desktop settled:

``control``
    the operator runs ``sudo <engine> --version`` in the desktop session's
    environment, then an ordinary command that uses as much CPU time and memory
    as the window and lasts as long (load.c);
``window``
    the operator runs ``sudo <engine> gui`` there: the window opens on the
    desktop, shows the decoy's page (read off the screen), stays open and is
    closed. The page asks the engine for nothing until a link of it opens, so
    no other command has a part in the phase (:attr:`Trace.start_commands`);
``control2``
    as the first;
``unfocused``
    the window again, with the keys typed before it has the focus: reported,
    not judged.

Each phase records, from the reference taken after the settle on: every entry
of the decoy disk read (its access time moved, its change time not) or changed
(its change time moved), every journal entry, every message on the operator's
session bus and on the system bus, the session bus names acquired, and who
wrote what (fanotify). What the window phase has and neither control has is
the window's own trace; :meth:`Trace.verdict` lists it, and each item fails
the test unless :data:`EXPLAINED_CALLS` or :data:`KONSOLE_READS` explains it.

One desktop's test is dealt over cells that run side by side: the phases with
the logout, and on Plasma the window against a real Konsole, and the programs
that attack the window with its crashes. A desktop is admitted by runs of one
commit in which all of its cells passed.

Until ADMITTED_DESKTOPS names the desktop, the gate is asked first, with no
hook: the decoy's posture must be clean, and the desktop the one thing the
refusal names. The window phase then opens the window through the test build's
waiver of the gate (NAILS_TEST_ADMIT_WINDOW). The waiver skips the gate's
decision and nothing else: the gate's reads still run, the launcher still
judges the engine and the window's files and starts the helper from the judged
descriptor. Once the desktop is admitted (``admitted``), nothing opens the
window before the phases, and the window phase goes through the gate itself.

Every phase proves its probes live: the walk must report a read and a write
canary made from a plain process, on mounts that keep access times; fanotify
must report the write canary; the journal read must hold the entry of the sudo
the phase ran; both bus monitors must report a call the phase makes on each;
the aging must have reached every entry; the window must run in a mount
namespace of its own whose every disk mount is noatime, hold a session bus
name, and be seen saying Hello and asking for the accessibility bus.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import mmap
import os
import re
import shlex
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import window_screen

#: How far back the aging sets every access time: more than relatime's day.
AGE_SECONDS = 2 * 86400
#: How long each phase lasts from its reference on, so that the three compare.
PHASE_SECONDS = 150
#: How long the window stays open once its page shows, at least.
OPEN_SECONDS = 30
#: The bytes of a guest file read at once: base64 of it stays well below what
#: the console holds for a driver that reads late.
PIECE = 24 * 1024
#: How often the window's bus names are looked up while it is open.
BUS_POLL_SECONDS = 3
#: How often the window starts while a program tries to attach to it, and how
#: many seconds that program tries.
ATTACH_STARTS = 5
ATTACH_SECONDS = 60
#: How long GNOME Shell may take to finish its start and to leave the overview.
OVERVIEW_SECONDS = 120
#: What the journal calls GNOME Shell's word that its start is done
#: (GNOMESHELL_STARTED_MESSAGE_ID, js/ui/main.js).
SHELL_STARTED = "f3ea493c22934e26811cd62abe8e203a"  # pragma: allowlist secret
#: How long after the login the desktop may take to start its portal.
PORTAL_SECONDS = 180
#: The group the launcher runs the window in (WINDOW_GID, nails-cli).
WINDOW_GID = 65534
#: How often exit_race.c starts the window's program in each group.
RACE_STARTS = 1500
#: What the controls' ordinary command (load.c) uses: megabytes of memory and
#: milliseconds of CPU time, about what the window used in the first runs (58
#: to 223 MB, 0.4 to 1 s).
LOAD = (200, 1500)
#: How many times what the controls' command used the window may use before
#: systemd's line on it stands out.
STANDS_OUT = 2.0
#: How long the window's page may take to show on the screen.
PAGE_SECONDS = 240
#: How long a phase watches the desktop at least after the window closed.
REST_SECONDS = 20
#: Where the crash test's ordinary window runs, and how long the handlers of a
#: crash get.
CRASH_DIR = "/var/tmp/window-trace-crash"
CRASH_SECONDS = 20
#: A file as old as the first logout.
LOGOUT_MARK = "/run/window-trace-logout"
#: What the decoy's page says and nothing else on the screen does.
PAGE_TEXT = re.compile(r"(?i)hidden session")
#: How long the refreshed PackageKit may take to come to rest.
REFRESH_SECONDS = 600
#: How long KDE's file workers may take to end once told to.
WORKER_SECONDS = 60
#: How long one timer's work may take.
TIMER_SECONDS = 120
#: What Plasma reads on the decoy's disk to show a window with Konsole's name,
#: which ours has there (docs/gui.md): the entries of that name in the lists of
#: programs and of shortcuts. Explained as a read alone, on Plasma alone, by
#: these full paths, and only where a real Konsole has both read in the same
#: guest (:meth:`Trace.konsole_reads_too`).
KONSOLE_READS = frozenset(
    {
        "/usr/share/applications/org.kde.konsole.desktop",
        "/usr/share/kglobalaccel/org.kde.konsole.desktop",
    }
)
#: What the decoy's disk service says of a drive it can't check. It looks at
#: every drive at its start and, by a timer of its own, every ten minutes after
#: (udiskslinuxprovider.c), in whichever phase that falls. The line is passed
#: over only if the service said the same before the phases.
DISK_SERVICE = "udisks2.service"
DISK_CHECK = "Error performing housekeeping for drive "
#: What the kernel says, once a boot at most, when a timer's interrupt ran so
#: late that the next timer was due already. Its source names tracing, slow
#: timers and, in a virtual machine, a host that did not let it run
#: (hrtimer_interrupt, kernel/time/hrtimer.c). It says how long, and nothing of
#: any program.
LATE_TIMER = re.compile(r"hrtimer: interrupt took [0-9]+ ns")
#: The programs of the decoy a phase runs with access times on, beside su and
#: sudo.
OWN_PROGRAMS = ("setsid", "pgrep", "pkill")
#: How long the desktop settles outside the phases, after a session began or
#: the shader cache was aged.
SETTLE_SECONDS = 30
#: How long after a full minute what the desktop does at each one is done.
#: Plasma's reminders read the machine's id then, for example.
MINUTE_SECONDS = 5
#: Where GNOME Shell keeps which programs were in use, below the home. It saves
#: that so many seconds after the first window lost the focus since the last
#: time (SAVE_APPS_TIMEOUT_SECONDS in its src/shell-app-usage.c).
SHELL_USE = ".local/share/gnome-shell/application_state"
SHELL_USE_SECONDS = 300
#: How often the ordinary window opens and closes before the phases, at least
#: and at most. The desktop compiles what it draws an opening and a closing
#: window with at the first of each and keeps it in Mesa's cache on the disk.
#: A busy machine skips a closing window's effect now and then, which leaves
#: that to a later one, in whichever phase it falls.
WARM_ROUNDS = 6
WARM_LIMIT = 20
#: How many of them, at least, first stay open over a full minute, and as many
#: again with the focus. The clock in the desktop's bar draws itself anew then,
#: and with a window open GNOME compiles something more for it, at the first
#: such minute only, and once more for a window that has the focus.
MINUTE_ROUNDS = 2
#: What the wait after each takes, for the effect and the cache's writer.
WARM_SECONDS = 4
#: Where the desktop's shaders lie. On Debian all of them share a few files, so
#: a shader for NAILS' window alone has no path of its own.
SHADERS = "mesa_shader_cache"
#: How long the second Konsole before the phases stays open.
KONSOLE_SECONDS = 10
#: Plasma's setting for the windows open at a logout, "On login, launch apps
#: that were open": its place, and the one value with which a logout saves
#: them, Plasma's own default (plasma-workspace, startkde/plasma-shutdown).
LOGIN_MODE = "--file ksmserverrc --group General --key loginMode"
SAVES_WINDOWS = "restorePreviousLogout"

#: The session bus calls the window makes at every start, each with why it is
#: no trace on the decoy: the bus daemon's own bookkeeping, in
#: its memory, and the two reads the launcher's gate names.
EXPLAINED_CALLS = {
    ("org.freedesktop.DBus", "org.freedesktop.DBus", "Hello"): (
        "the window's connection to its session bus"
    ),
    ("org.freedesktop.DBus", "org.freedesktop.DBus", "AddMatch"): (
        "a subscription on the bus daemon, in its memory"
    ),
    ("org.freedesktop.DBus", "org.freedesktop.DBus", "RemoveMatch"): (
        "a subscription's end"
    ),
    ("org.freedesktop.DBus", "org.freedesktop.DBus", "GetNameOwner"): (
        "a lookup on the bus daemon"
    ),
    ("org.freedesktop.DBus", "org.freedesktop.DBus", "NameHasOwner"): (
        "a lookup on the bus daemon"
    ),
    ("org.a11y.Bus", "org.a11y.Bus", "GetAddress"): (
        "AccessKit asks for the accessibility bus"
    ),
    ("org.a11y.Bus", "org.freedesktop.DBus.Properties", "GetAll"): (
        "AccessKit reads org.a11y.Status"
    ),
    ("org.a11y.Bus", "org.freedesktop.DBus.Properties", "Get"): (
        "AccessKit reads org.a11y.Status"
    ),
    ("org.freedesktop.portal.Desktop", "org.freedesktop.portal.Settings", "ReadOne"): (
        "the toolkit reads the appearance"
    ),
    ("org.freedesktop.portal.Desktop", "org.freedesktop.portal.Settings", "Read"): (
        "the toolkit reads the appearance"
    ),
}

#: The decoy-disk files every phase reads and writes from a plain process,
#: which the walk must report: a walk that misses either saw nothing.
CANARY_DIR = "/var/lib/window-trace-canary"
CANARY_READ = f"{CANARY_DIR}/read"
CANARY_WRITE = f"{CANARY_DIR}/written"
CANARY_GROUP = f"{CANARY_DIR}/grouped"
#: The call every phase makes on each bus, which the monitors must report.
BUS_CANARY = "org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus GetId"
#: What the keyboard phase types into the window and copies: no file of the
#: decoy disk may hold it.
CLIP_CANARY = "nailstraceclip7f2e"
#: What the unfocused phase types before the window has the focus.
UNFOCUSED_CANARY = "nailstraceunfocused3b9d"
#: Filesystem types whose mounts the window's namespace must carry noatime.
DISK_FSTYPES = frozenset({"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "vfat"})

#: The variables of the desktop session's environment an operator's terminal
#: has, as the session manager's activation environment holds them.
SESSION_VARS = (
    "XDG_CURRENT_DESKTOP",
    "XDG_SESSION_TYPE",
    "XDG_SESSION_DESKTOP",
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "XAUTHORITY",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_RUNTIME_DIR",
    "LANG",
)

MESSAGE = re.compile(
    r"^(method call|method return|error|signal) time=\S+ sender=(\S+)"
    r" -> destination=(\S+)"
    r"(?: serial=\S+)?(?: reply_serial=\S+)?(?: path=([^;]*);)?(?: interface=([^;]*);)?"
    r"(?: member=(\S+))?"
)


def messages(text: str) -> list[dict[str, str | None]]:
    """The messages of a dbus-monitor log."""
    out = []
    for line in text.splitlines():
        m = MESSAGE.match(line)
        if m:
            out.append(
                {
                    "type": m.group(1),
                    "sender": m.group(2),
                    "destination": m.group(3),
                    "path": m.group(4),
                    "interface": m.group(5),
                    "member": m.group(6),
                }
            )
    return out


CALL = re.compile(
    r"^method call .*? sender=(\S+) -> destination=(\S+) serial=(\d+)"
    r".*? member=(\S+)"
)
ERROR = re.compile(
    r"^error .*? destination=(\S+) error_name=(\S+)(?: serial=\d+)? reply_serial=(\d+)"
)


def bus_errors(text: str, names: set[str]) -> list[list[str]]:
    """The calls of the connections ``names`` that a dbus-monitor log shows
    answered with an error: destination, member and the error's name."""
    calls: dict[tuple[str, str], tuple[str, str]] = {}
    found = []
    for line in text.splitlines():
        if (call := CALL.match(line)) and call[1] in names:
            calls[call[1], call[3]] = (call[2], call[4])
        elif (error := ERROR.match(line)) and (error[1], error[3]) in calls:
            found.append([*calls[error[1], error[3]], error[2]])
    return found


#: How much later in its phase the window phase may write a path the
#: controls write too.
TIME_SLACK = 20.0

FATRACE = re.compile(
    r"^(?P<at>\d+(?:\.\d+)?) \S.*?\(\d+\): (?P<what>\S+) +(?P<path>/.*)$"
)
#: A file without a name, as the kernel names it: by its inode, a new number
#: each time a program makes one.
NAMELESS = re.compile(r"/#\d+ \(deleted\)$")


def fatrace_events(phase: dict[str, Any]) -> dict[str, list[float]]:
    """The seconds into the phase at which fanotify saw each path written,
    created, deleted or moved (``fatrace -t -t``: seconds since the epoch).
    The files without a name in one folder count as one path. One that is
    deleted before fatrace asks for its name, as SQLite's journal may be,
    counts by the name it had. One of :meth:`Trace._only_closed` does
    not count."""
    ref = phase["ref"] / 1e9
    closed = set(phase.get("closed", []))
    events: dict[str, list[float]] = {}
    for line in phase["fatrace"].splitlines():
        m = FATRACE.match(line)
        if m:
            path = m["path"]
            if NAMELESS.search(path):
                path = NAMELESS.sub("/#N (deleted)", path)
            else:
                path = path.removesuffix(" (deleted)")
            if path not in closed:
                events.setdefault(path, []).append(float(m["at"]) - ref)
    return events


#: How much older than the phase a change time has to be: the kernel's clock
#: for it may be some milliseconds behind.
CHANGE_SLACK_NS = 10**8


def only_ended(said: str) -> list[str]:
    """The paths of which fanotify's events ``said`` tell nothing but the end
    of a file that was open for writing (``CW``). A write that shows before
    the end is a ``W`` alone. One event on a deleted file of the same name
    says nothing about the file that has the name now."""
    events = [
        m.group("what", "path") for m in map(FATRACE.match, said.splitlines()) if m
    ]
    more = {
        path.removesuffix(" (deleted)")
        for what, path in events
        if not set("CW") <= set(what) <= set("RCWO") or path.endswith(" (deleted)")
    }
    return sorted(
        {path for _, path in events if path.removesuffix(" (deleted)") not in more}
    )


#: systemd's line on what a login scope used, written when it ends: the window
#: runs in the scope of the shell that started it.
SCOPE_USED = re.compile(r"session-\S+\.scope: Consumed (.*)$")
#: An amount in it, as systemd writes time and sizes (1min 2.5s, 222.7M).
AMOUNT = re.compile(r"\d[\d.]*[A-Za-z]*(?: \d[\d.]*[A-Za-z]*)*")
UNITS = {
    **{"us": 1e-6, "ms": 1e-3, "s": 1.0, "min": 60.0, "h": 3600.0},
    **{"B": 1.0, "K": 2.0**10, "M": 2.0**20, "G": 2.0**30},
}


def amount(text: str) -> float:
    """``1min 2.5s`` in seconds, ``222.7M`` in bytes."""
    parts = re.findall(r"([\d.]+)([A-Za-z]+)", text)
    return sum(float(number) * UNITS[unit] for number, unit in parts)


def scope_use(journal: Iterable[dict[str, Any]]) -> dict[str, float]:
    """The most any login scope used by systemd's lines: ``cpu`` in seconds
    and ``memory`` in bytes, 0 where no line says."""
    most = {"cpu": 0.0, "memory": 0.0}
    for entry in journal:
        line = SCOPE_USED.search(str(entry.get("MESSAGE") or ""))
        if line is None:
            continue
        for kind, name in (("cpu", " CPU time"), ("memory", " memory peak")):
            found = re.search(f"({AMOUNT.pattern}){name}", line[1])
            if found:
                most[kind] = max(most[kind], amount(found[1]))
    return most


#: What the test driver's root shell says on the console once it runs.
BACKDOOR_MARKER = "connecting to host"
#: The start of a line the kernel writes to the console.
KERNEL_MESSAGE = re.compile(r"\[ *\d+\.\d+\] ")


def backdoor_announced(lines: Iterable[str]) -> bool:
    """Whether the driver's root shell announced itself in the console's
    ``lines``. The kernel writes its own lines between the pieces of one that
    a process sends there, so an announcement cut in two counts as well."""
    start = ""
    for line in lines:
        if start and KERNEL_MESSAGE.match(line):
            continue
        line = start + line
        if BACKDOOR_MARKER in line:
            return True
        cut = KERNEL_MESSAGE.search(line, 1)
        start = line[: cut.start()] if cut else ""
    return False


def scan(image: Path, tokens: Iterable[str]) -> set[str]:
    """The ``tokens`` found anywhere in the raw disk image ``image``."""
    with (
        image.open("rb") as file,
        mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data,
    ):
        return {token for token in tokens if data.find(token.encode()) != -1}


def is_disk_check(entry: dict[str, Any]) -> bool:
    """Whether the journal entry is the disk service's word on a drive it can't
    check."""
    said = str(entry.get("MESSAGE"))
    return entry.get("_SYSTEMD_UNIT") == DISK_SERVICE and said.startswith(DISK_CHECK)


def is_late_timer(entry: dict[str, Any]) -> bool:
    """Whether the journal entry is the kernel's own word on a late timer, and
    nothing beside it."""
    said = LATE_TIMER.fullmatch(str(entry.get("MESSAGE")))
    by = (entry.get("_TRANSPORT"), entry.get("SYSLOG_IDENTIFIER"))
    return by == ("kernel", "kernel") and said is not None


def journal_key(entry: dict[str, Any]) -> str:
    """A journal entry as it compares across phases: its identifier and its
    message with every number and every sudo command line taken out."""
    ident = entry.get("SYSLOG_IDENTIFIER") or entry.get("_COMM") or "?"
    message = entry.get("MESSAGE") or ""
    if isinstance(message, list):
        message = bytes(message).decode("utf-8", "replace")
    message = re.sub(r"COMMAND=.*$", "COMMAND=...", message)
    # The audit record of a command names its command line in hex, and a
    # unit that ends names how long it ran: both differ from phase to phase.
    message = re.sub(r"(proctitle|cmd)=[0-9A-Fa-f]+", r"\1=...", message)
    # A login scope's line keeps its words, so one that says more than the
    # controls' is a finding.
    scope = SCOPE_USED.search(message)
    used = f"Consumed {AMOUNT.sub('N', scope[1])}" if scope else "Consumed ..."
    message = re.sub(r"Consumed .*$", used, message)
    # sudo names the test hook that waives the gate, until the desktop is
    # admitted: the window's own sudo line is the control's otherwise.
    message = message.replace("ENV=NAILS_TEST_ADMIT_WINDOW=1 ; ", "")
    message = re.sub(r"0x[0-9a-fA-F]+|\d+", "N", message)
    return f"{ident}: {message}"


@dataclass
class Trace:
    """One desktop's trace test on ``machine``."""

    machine: Any
    #: The whole XDG_CURRENT_DESKTOP value of the desktop.
    desktop: str
    #: The os-release ID and the whole VERSION_ID the cell stands for, as
    #: cells.json and ADMITTED_DESKTOPS name them.
    distribution: str
    release: str
    #: A pgrep -f pattern of the process that shows the desktop runs.
    shell: str
    #: Whether ADMITTED_DESKTOPS names the desktop.
    admitted: bool
    #: noatime-run, and the walker's command line (python3 -I walker).
    quiet_bin: str
    walk: str
    #: The controls' ordinary command (load.c).
    load: str
    #: The engine, its configuration and the window's program, on the volume.
    engine: str
    config: str
    #: The name the screenshot of the window is kept under.
    shot: str
    #: The monitors, where the guest has them under another path.
    #: An ordinary window of the desktop, which every phase opens first: the
    #: terminal the operator types the command in, for the CLI's commands and
    #: the window alike. What the desktop does for any new window (a shader
    #: its compositor compiles, a task bar entry it draws) then lands in every
    #: phase, and the window phase's own trace is the window's.
    neutral: str = ""
    #: How a phase gives its window the keyboard focus, as a person's click
    #: does: "gnome" (GNOME Shell's Eval, which needs --unsafe-mode), "kde"
    #: (a KWin script), or "" (none: the keyboard step then types into
    #: whatever has the focus).
    focus: str = ""
    #: The engine commands the window's start has its helper run on the
    #: decoy, which the control phases then run through sudo too: none, as the
    #: decoy's page asks for nothing until a link of it opens.
    start_commands: tuple[str, ...] = ()
    #: pgrep -f patterns of what a default installation of the desktop runs in
    #: the background: an admission stands for such an installation, so the
    #: verdict fails where one of them did not run in the phases.
    background: list[str] = field(default_factory=list)
    #: A command that starts the clock of the desktop's periodic work again
    #: before each phase, so that none of it falls due within one.
    before_phase: str = ""
    #: The distribution's own crash handler, which the crashes must meet: a
    #: word of the kernel's core_pattern and of what the handler leaves.
    crash_handler: str = ""
    dbus_monitor: str = "dbus-monitor"
    #: What records who wrote what, up to the file it writes to.
    fatrace: str = "fatrace -t -t -f '+WD<>' -o"
    #: What records who opened what, up to the file it writes to.
    opens: str = "writes opens"
    #: Starts the machine again and puts the volume back, for a new login: on
    #: Fedora the session that a restarted display manager opens ends at once.
    #: ``None`` where restarting the display manager is enough.
    start_again: Callable[[], None] | None = None
    user: str = "testuser"
    work: str = "/run/window-trace"
    #: The report's file: a cell with two traces names one of them itself.
    kept: str = "window-trace.json"
    report: dict[str, Any] = field(default_factory=dict)
    session_env: dict[str, str] = field(default_factory=dict)
    as_user: str = ""
    phases: dict[str, dict[str, Any]] = field(default_factory=dict)
    mount_targets: list[str] = field(default_factory=list)

    def quiet(self, command: str) -> str:
        """``command``, run by sh with every mount noatime."""
        return f"{self.quiet_bin} /bin/sh -c {shlex.quote(command)}"

    def keep(self) -> None:
        """The report, in the test's output, and where a host driver of the
        distribution suite keeps what it wrote (NAILS_GATE_OUT)."""
        places = []
        out_dir = getattr(self.machine, "out_dir", None)
        if out_dir:
            places.append(os.path.join(str(out_dir), self.kept))
        gate_out = os.environ.get("NAILS_GATE_OUT")
        if gate_out:
            places.append(os.path.join(gate_out, self.kept))
        for place in places:
            with open(place, "w") as fh:
                json.dump(self.report, fh, indent=2, sort_keys=True)

    def read_guest(self, path: str) -> str:
        """A file of the guest, read in pieces small enough that the driver's
        console loses none, each
        checked against the file's size and SHA-256."""
        m = self.machine
        size, digest = m.succeed(
            self.quiet(f"stat -c %s {path} && sha256sum {path} | cut -d' ' -f1")
        ).split()
        data = b""
        for offset in range(0, int(size), PIECE):
            piece = m.succeed(
                self.quiet(
                    f"tail -c +{offset + 1} {path} | head -c {PIECE} | base64 -w0"
                )
            )
            data += base64.b64decode(piece.strip())
        assert len(data) == int(size), f"{path}: {len(data)} of {size} bytes arrived"
        assert hashlib.sha256(data).hexdigest() == digest, f"{path}: a piece was lost"
        return data.decode("utf-8", "replace")

    def guest_json(self, path: str) -> Any:
        return json.loads(self.read_guest(path))

    def now_ns(self) -> int:
        """The guest's time, a tenth of a second ago. A file's times come from
        the kernel's coarse clock, which is up to one tick (4 ms at 250 Hz)
        behind the clock ``date`` reads: a read right after the reference
        would carry a time before it.

        Without access times: Ubuntu's ``date`` lists every folder of time
        zones, which dated those folders just before a phase or just within."""
        return int(self.machine.succeed(self.quiet("date +%s%N && sleep 0.1")).strip())

    def operator(self, command: str) -> str:
        """``command`` as the operator types it in a terminal of the desktop."""
        assignments = " ".join(
            f"{k}={shlex.quote(v)}" for k, v in sorted(self.session_env.items())
        )
        # The shell starts with the desktop's environment, as a terminal's
        # does, and stays (no exec of its last command): the gate reads
        # XDG_CURRENT_DESKTOP from it where sudo drops it.
        shell = shlex.quote(f"{command}\nexit $?")
        inner = f"cd; exec env {assignments} sh -c {shell}"
        return f"su {self.user} -c {shlex.quote(inner)}"

    def login(self) -> None:
        """Wait for the desktop session and read its environment."""
        m = self.machine
        # An admission names one release: the guest must be that one.
        here = m.succeed(
            self.quiet('. /etc/os-release && echo "$ID" "$VERSION_ID"')
        ).split()
        self.report["os_release"] = here
        assert here == [self.distribution, self.release], (
            f"the cell stands for {self.distribution} {self.release}, not {here}"
        )
        try:
            m.wait_until_succeeds(
                f"pgrep -u {self.user} -f {shlex.quote(self.shell)}", timeout=900
            )
        except Exception:
            print(m.execute("loginctl; journalctl -b --no-pager -n 400")[1])
            raise
        uid = m.succeed(f"id -u {self.user}").strip()
        # The socket has the name the compositor took: a login screen of the
        # same account may hold wayland-0.
        # No `find`: it fails on the FUSE folders beside the socket.
        socket = (
            f"sh -c 'for at in /run/user/{uid}/wayland-*; do "
            "if test -S $at; then exit 0; fi; done; exit 1'"
        )
        try:
            m.wait_until_succeeds(socket, timeout=300)
        except Exception:
            print(m.execute(f"ls -la /run/user/{uid}; loginctl list-sessions")[1])
            raise
        m.wait_until_succeeds(f"test -S /run/user/{uid}/bus", timeout=300)
        self.as_user = (
            f"setpriv --reuid={uid} --regid=$(id -g {self.user}) --init-groups "
            f"env XDG_RUNTIME_DIR=/run/user/{uid} "
            f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"
        )
        m.wait_until_succeeds(
            self.quiet(
                f"{self.as_user} systemctl --user show-environment"
                " | grep -E '^XDG_CURRENT_DESKTOP='"
            ),
            timeout=300,
        )
        for line in m.succeed(
            self.quiet(f"{self.as_user} systemctl --user show-environment")
        ).splitlines():
            key, _, value = line.partition("=")
            if key in SESSION_VARS:
                self.session_env[key] = value
        print(f"the desktop session's environment: {self.session_env}")
        self.report["desktop"] = self.desktop
        self.report["session_env"] = self.session_env
        # The gate compares the whole value.
        assert self.session_env.get("XDG_CURRENT_DESKTOP") == self.desktop, (
            self.session_env
        )
        display = self.session_env.get("WAYLAND_DISPLAY")
        assert display, self.session_env
        m.succeed(f"test -S /run/user/{uid}/{display}")
        self._leave_overview()
        m.succeed(f"mkdir -p {self.work}")
        # The canary files, on the decoy disk (see CANARY_DIR).
        m.succeed(
            f"mkdir -p {CANARY_DIR} && echo canary > {CANARY_READ} && "
            f"echo canary > {CANARY_WRITE} && touch {CANARY_GROUP} && "
            f"chgrp {WINDOW_GID} {CANARY_GROUP}"
        )
        # What sudo keeps of the session's environment, which the gate reads.
        kept = m.succeed(self.operator("sudo env")).splitlines()
        self.report["sudo_keeps"] = sorted(
            line.split("=", 1)[0] for line in kept if "=" in line
        )
        print(f"sudo keeps: {self.report['sudo_keeps']}")

    def _leave_overview(self) -> None:
        """Leave the overview GNOME opens once the login is done. A window in
        it is drawn small, and the first click only leaves it. The shell is
        asked, since it loses a key that comes before it reads the keyboard.
        It must have started by its own word first: an overview that closes
        during the start's animation keeps the start from ever finishing, and
        until then an unseen pane before every window takes each click."""
        if self.focus != "gnome":
            return
        ask = f"{self.as_user} busctl --user"
        what = "org.gnome.Shell /org/gnome/Shell org.gnome.Shell OverviewActive"
        self.machine.wait_until_succeeds(
            self.quiet(
                f"journalctl -b -q -o cat MESSAGE_ID={SHELL_STARTED} | grep -q ."
            ),
            timeout=OVERVIEW_SECONDS,
        )
        self.machine.wait_until_succeeds(
            self.quiet(
                f"{ask} set-property {what} b false && sleep 1 && "
                f"{ask} get-property {what} | grep -q false"
            ),
            timeout=OVERVIEW_SECONDS,
        )

    def install(self, engine: str, window: str) -> None:
        """Put the engine, the window's folder and a configuration on the
        mounted hidden volume, as an operator who unpacked a release does."""
        root = os.path.dirname(self.engine)
        # Not install(1): with SELinux it labels by path, and below /run that
        # is var_run_t. A plain new file takes the label of its folder.
        self.machine.succeed(
            f"cp --remove-destination {engine} {self.engine} && "
            f"chmod 0755 {self.engine} && "
            f"cp -R {window} {root}/gui && chown -R root:root {root}/gui && "
            f"chmod 0711 {self._programs()} && "
            f"mkdir -p {os.path.dirname(self.config)} && "
            f"printf 'hidden_volume_root = \"%s\"\\n' {root} > {self.config}"
        )

    def _programs(self) -> str:
        """The window's two programs, which the archive installs 0711."""
        gui = f"{os.path.dirname(self.engine)}/gui"
        return f"{gui}/bin/session {gui}/libexec/session"

    def attach(self, program: str) -> None:
        """No program of the operator's account may attach to the window at any
        moment of its start: it could take the root helper's pipe. ``program``
        (attach.c) tries without a pause while the window starts, with Yama's
        restriction off. The control starts the window with its programs
        readable and the launcher's judgement waived, where the same tries must
        succeed. It runs after the phases, which none of this touches."""
        m = self.machine
        # The window asks the desktop's portal for its colours and does not
        # start it. One that comes up between the window's starts and the
        # control's would look like an answer to the window's group.
        send = self.dbus_monitor.removesuffix("monitor") + "send"
        m.wait_until_succeeds(
            f"{self.as_user} {send} --session --print-reply"
            " --dest=org.freedesktop.DBus /org/freedesktop/DBus"
            " org.freedesktop.DBus.GetNameOwner"
            " string:org.freedesktop.portal.Desktop",
            timeout=PORTAL_SECONDS,
        )
        m.succeed(
            "scope=/proc/sys/kernel/yama/ptrace_scope; "
            "if [ -e $scope ]; then echo 0 > $scope; fi"
        )
        programs = self._programs()
        refused = self._attach_while_starting(program, "")
        self.report["attach"] = {"window": refused}
        self.keep()
        assert refused["tried"] > 0, f"no try met the starting window: {refused}"
        assert refused["attached"] == 0, f"attached to the window: {refused}"
        # Either program made readable, as a copy out of a Nix store or a
        # careless chmod leaves it, is refused by its name, with the fix.
        for loosened in programs.split():
            m.succeed(f"chmod 0555 {loosened}")
            rc, out = m.execute(self._gui_command(""))
            assert (
                rc != 0 and "untrusted_file" in out and f"chmod go-r {loosened}" in out
            ), out
            m.succeed(f"chmod 0711 {loosened}")
        m.succeed(f"chmod 0755 {programs}")
        control = self._attach_while_starting(program, "NAILS_TEST_UNJUDGED_FILES=1 ")
        m.succeed(f"chmod 0711 {programs}")
        self.report["attach"]["control"] = control
        # The desktop answers the window in its own group as it answers one in
        # the operator's: the control's window runs in that one.
        errors = {
            name: sorted(set(map(tuple, counted.pop("errors", []))))
            for name, counted in (("window", refused), ("control", control))
        }
        self.report["bus_errors_by_group"] = errors
        print(f"FINDING: errors the session bus gave the window, by group: {errors}")
        self.keep()
        print(f"attaching to the window as it starts: {self.report['attach']}")
        assert control["attached"] > 0 and control["pipes"] > 0, (
            f"the control attached to no readable window: {control}"
        )
        assert set(errors["window"]) <= set(errors["control"]), (
            f"the desktop refuses the window for its group: {errors}"
        )

    def exit_race(self, program: str, open_kernel: bool = False) -> None:
        """No program of the operator's account may take the window's input,
        the root helper's pipe, while the window ends. ``program``
        (exit_race.c) starts the window's own program again and again and
        tries. In the operator's group, as the launcher ran the window before,
        it must win on ``open_kernel``, a kernel without the fix of
        CVE-2026-46333, or the test shows nothing; in the window's group it
        must never win. After :meth:`attach`, with Yama's restriction off."""
        m = self.machine
        uid = m.succeed(f"id -u {self.user}").strip()
        gid = m.succeed(f"id -g {self.user}").strip()
        window = self._programs().split()[0]
        won = {}
        for name, group in (("operator", gid), ("window", str(WINDOW_GID))):
            words = m.succeed(
                f"{program} {uid} {gid} {group} {RACE_STARTS} {window}", timeout=900
            ).split()
            won[name] = {
                key: int(count)
                for key, count in zip(words[::2], words[1::2], strict=True)
            }
        self.report["exit_race"] = won
        self.keep()
        print(f"FINDING: taking the window's input as it ends, by group: {won}")
        for name, counted in won.items():
            assert counted["refused"] > 0, f"no try met the program ({name}): {won}"
        assert won["window"]["taken"] == 0, f"the window's input was taken: {won}"
        assert not open_kernel or won["operator"]["taken"] > 0, (
            f"the race was never won in the operator's group: {won}"
        )

    def _gui_command(self, hook: str) -> str:
        """``sudo <engine> gui`` with ``hook``, and the gate's waiver until the
        desktop is admitted."""
        if not self.admitted:
            hook += "NAILS_TEST_ADMIT_WINDOW=1 "
        return self.operator(
            f"sudo {hook}{self.engine} --config {self.config} --json gui"
        )

    def _attach_while_starting(self, program: str, hook: str) -> dict[str, Any]:
        """Start and close the window ATTACH_STARTS times while ``program``
        tries to attach to it, and return what it counted, with the errors
        the session bus gave the window."""
        m = self.machine
        out = f"{self.work}/attach.txt"
        bus = f"{self.work}/attach-bus.txt"
        m.succeed(
            f"setsid {self.as_user} {self.dbus_monitor} --session"
            f" > {bus} 2> {bus}.err < /dev/null &"
        )
        m.wait_until_succeeds(f"test -s {bus}", timeout=60)
        names: dict[str, dict[str, set[str]]] = {
            kind: {"window": set(), "helper": set()} for kind in ("user", "system")
        }
        m.succeed(
            f"rm -f {out}; setsid {self.as_user} {program} {ATTACH_SECONDS}"
            f" > {out} 2>&1 < /dev/null &"
        )
        m.wait_until_succeeds(f"grep -q ready {out}", timeout=30)
        for _ in range(ATTACH_STARTS):
            answer = m.succeed(self._gui_command(hook))
            opened = json.loads(answer.strip().splitlines()[-1])["data"]
            window = opened["window_pid"]
            time.sleep(2)
            self._bus_names(names, window, opened["helper_pid"])
            m.succeed(f"kill {window}")
            m.wait_until_fails(f"kill -0 {window}", timeout=60)
        m.wait_until_succeeds(f"grep -q tried {out}", timeout=ATTACH_SECONDS + 60)
        words = m.succeed(f"grep tried {out}").split()
        self._stop_monitors()
        counted: dict[str, Any] = {
            key: int(count) for key, count in zip(words[::2], words[1::2], strict=True)
        }
        counted["errors"] = bus_errors(self.read_guest(bus), names["user"]["window"])
        return counted

    def gate(self) -> None:
        """The gate, with no hook, where the desktop is not admitted yet: a
        clean posture, and a refusal of the desktop alone. An admitted
        desktop's gate is the window phase's own: opened here as well, the
        window would do its first start before the first control."""
        if self.admitted:
            self.report["gate"] = "asked by the window phase, with no hook"
            return
        m = self.machine
        rc, out = m.execute(
            self.operator(f"sudo {self.engine} --config {self.config} --json gui")
        )
        print(out)
        answer = json.loads(out.strip().splitlines()[-1])
        self.report["gate"] = answer
        assert rc != 0 and answer["ok"] is False, answer
        assert answer["error"]["code"] == "desktop_unsupported", answer
        # The live session is the shell's own, so logind's name for it must
        # not contradict the desktop.
        self.report["logind"] = m.succeed(
            self.quiet(
                "grep -D skip -sHE '^(DESKTOP|TYPE)=' /run/systemd/sessions/* || true"
            )
        ).splitlines()
        print(f"FINDING: logind's names of the sessions: {self.report['logind']}")
        assert "at the seat is another one" not in answer["error"]["message"], answer
        # The refusal names the desktop, from sudo's environment or the
        # operator's shell. Judged with the verdict, so the phases still run
        # where it does not.
        self.report["gate_names_desktop"] = (
            f"({self.session_env['XDG_CURRENT_DESKTOP']} in a "
            in answer["error"]["message"]
        )
        m.wait_until_fails(f"pgrep -f '^{self.engine} .*helper'", timeout=60)

    def _start_monitors(self, label: str) -> dict[str, str]:
        files = {
            "session_bus": f"{self.work}/{label}-session-bus.txt",
            "system_bus": f"{self.work}/{label}-system-bus.txt",
            "fatrace": f"{self.work}/{label}-fatrace.txt",
            "opens": f"{self.work}/{label}-opens.txt",
        }
        m = self.machine
        m.succeed(
            self.quiet(
                f"setsid {self.as_user} {self.dbus_monitor} --session"
                f" > {files['session_bus']} 2> {files['session_bus']}.err < /dev/null &"
            )
        )
        m.succeed(
            self.quiet(
                f"setsid {self.dbus_monitor} --system > {files['system_bus']}"
                f" 2> {files['system_bus']}.err < /dev/null &"
            )
        )
        for name, watcher in (("fatrace", self.fatrace), ("opens", self.opens)):
            m.succeed(
                self.quiet(
                    f"setsid {watcher} {files[name]}"
                    f" < /dev/null > {files[name]}.err 2>&1 &"
                )
            )
        # It sees an open that dates nothing.
        m.wait_until_succeeds(
            self.quiet(
                f"cat {CANARY_READ} > /dev/null; grep -q {CANARY_READ} {files['opens']}"
            ),
            timeout=60,
        )
        m.wait_until_succeeds(
            f"test -s {files['session_bus']} && test -s {files['system_bus']}",
            timeout=60,
        )
        return files

    def _openers(self, label: str, ref: int, paths: list[str]) -> list[str]:
        """Who opened each of ``paths`` first in the phase ``label``, and how
        long after ``ref``: the walk shows only that it was read. A link is
        found by the file it leads to. A program that ended at once has no
        name left."""
        if not paths:
            return []
        m = self.machine
        names = " ".join(map(shlex.quote, paths))
        targets = m.succeed(self.quiet(f"readlink -f -- {names} || true")).splitlines()
        wanted = tuple(f" {path}" for path in {*paths, *targets})
        patterns = " ".join(f"-e {shlex.quote(path)}" for path in wanted)
        found = m.succeed(
            self.quiet(f"grep -F {patterns} {self.work}/{label}-opens.txt || true")
        )
        said = []
        for line in found.splitlines():
            at, _, rest = line.partition(" ")
            if line.endswith(wanted):
                said.append(f"{float(at) - ref / 1e9:.1f} s {rest}")
        return said

    def _stop_monitors(self) -> None:
        names = "'dbus-monitor|fatrace|writes'"
        self.machine.succeed(f"pkill -x {names} || true")
        self.machine.wait_until_fails(f"pgrep -x {names}", timeout=60)

    def _acquired(self) -> list[str]:
        return self.machine.succeed(
            self.quiet(
                f"{self.as_user} busctl --user list --acquired --no-legend"
                " | cut -d' ' -f1"
            )
        ).split()

    def _held(self) -> set[str]:
        """The process and path of each file of the home that is open for
        writing. One is dated only when its process closes it, which may be
        after the phase."""
        return set(
            self.machine.succeed(
                self.quiet(
                    f"find /proc/[0-9]*/fd -lname '/home/{self.user}/*' -perm -200"
                    " -printf '%h %l\\n' 2>/dev/null || true"
                )
            ).splitlines()
        )

    def _workers_end(self) -> None:
        """End KDE's file workers. Each closes the file index's lock as it
        ends, which dates it, and an idle one ends by itself minutes later,
        in whichever phase that falls."""
        self.machine.succeed("pkill kioworker || true")
        self.machine.wait_until_fails(
            self.quiet(
                "for at in $(pgrep kioworker); do "
                f"find /proc/$at/fd -lname '/home/{self.user}/*' -perm -200"
                " 2>/dev/null; done | grep -q ."
            ),
            timeout=WORKER_SECONDS,
        )

    def _open_neutral(self) -> str | None:
        """Open the ordinary window, and return its process id."""
        if not self.neutral:
            return None
        m = self.machine
        name = os.path.basename(self.neutral.split()[0])
        m.succeed(
            self.operator(f"setsid {self.neutral} < /dev/null > /dev/null 2>&1 &")
        )
        pid = m.wait_until_succeeds(f"pgrep -u {self.user} -x {name[:15]}", timeout=60)
        # The window shows before the command is typed
        time.sleep(5)
        return pid.split()[0]

    def _close_neutral(self, pid: str | None) -> None:
        if pid is None:
            return
        self.machine.succeed(f"kill {pid}")
        self.machine.wait_until_fails(f"kill -0 {pid}", timeout=60)

    def warm_shaders(self) -> None:
        """Open and close the ordinary window until the desktop's shader cache
        stays as it is, first over full minutes, without the focus and with it,
        then quickly. What NAILS' window alone makes the desktop compile still
        shows in its phase. The files are aged before, as they are in each
        phase: that touches the wallpaper's file too, and GNOME Shell loads the
        wallpaper again and draws it in another way."""
        if not self.neutral:
            return
        self.machine.succeed(
            self.quiet(f"{self.walk} age {AGE_SECONDS} {self.work}/warm-aged.json")
        )
        time.sleep(SETTLE_SECONDS)
        cache = self.quiet(
            f"find /home/{self.user}/.cache -path '*{SHADERS}*' -type f"
            " -printf '%p %s %T@\\n' 2>/dev/null | sort"
        )
        before = self.machine.succeed(cache)
        for kind, least in (
            ("windows over a full minute", MINUTE_ROUNDS),
            ("windows with the focus over a full minute", MINUTE_ROUNDS),
            ("windows", WARM_ROUNDS),
        ):
            changed_by = []
            for rounds in range(1, WARM_LIMIT + 1):
                pid = self._open_neutral()
                if pid is not None and "focus" in kind:
                    self._focus(int(pid))
                    self._keyboard(CLIP_CANARY)
                if "minute" in kind:
                    time.sleep(60 - self.now_ns() / 10**9 % 60 + WARM_SECONDS)
                self._close_neutral(pid)
                time.sleep(WARM_SECONDS)
                now = self.machine.succeed(cache)
                if now != before:
                    changed_by.append(rounds)
                elif rounds >= least:
                    self.report.setdefault("shader_rounds", {})[kind] = changed_by
                    print(
                        f"FINDING: the shader cache is settled after {rounds} {kind},"
                        f" changed by those with the numbers {changed_by}"
                    )
                    break
                before = now
            else:
                raise AssertionError(
                    f"the desktop writes its shader cache after {WARM_LIMIT} {kind}"
                )

    def _konsoles(self) -> set[str]:
        """The process ids of the operator's Konsoles."""
        command = f"pgrep -u {self.user} -f '[k]onsole' || true"
        return set(self.machine.succeed(self.quiet(command)).split())

    def second_konsole(self) -> list[str]:
        """Open a Konsole beside the one that is open, close it, and return
        what this changed below the operator's cache folder. On Plasma the
        window has Konsole's name, so the task bar groups it with an open
        Konsole, as it does a second one."""
        m = self.machine
        there = self._konsoles()
        since = self.now_ns()
        self._open_konsole()
        time.sleep(KONSOLE_SECONDS)
        new = " ".join(sorted(self._konsoles() - there))
        assert there and new, f"no second Konsole: {there}, {new!r}"
        m.succeed(f"kill {new}")
        m.wait_until_fails(f"kill -0 {new}", timeout=60)
        time.sleep(WARM_SECONDS)
        since_s = f"{since // 10**9}.{since % 10**9:09d}"
        changed = f"find /home/{self.user}/.cache -type f -newermt @{since_s}"
        return sorted(m.succeed(self.quiet(changed)).split())

    def phase(
        self, label: str, action: Callable[[str | None], dict[str, Any]]
    ) -> dict[str, Any]:
        """Age, settle, take the reference, record ``action`` and the time
        after it until the phase ends, and collect what moved."""
        m = self.machine
        self._workers_end()
        if self.before_phase:
            m.succeed(self.before_phase)
        m.succeed(
            self.quiet(f"{self.walk} age {AGE_SECONDS} {self.work}/{label}-aged.json")
        )
        # What the aging woke settles before the reference. A full minute is in
        # it: what reads a file at each one has read it by now in every phase.
        # So has gvfs's metadata daemon written. It does so 60 s after a program
        # told it of a change (WRITEOUT_TIMEOUT_SECS in its meta-daemon.c), to a
        # journal with a new random name each time. On Fedora's GNOME that was
        # 60 s after every aging, which fell into each phase, the controls' too.
        time.sleep(60 + MINUTE_SECONDS)
        # Only the first read after the aging dates a file. Which phase showed
        # the libraries of the test's own programs, which each one loads, hung
        # on whether another program had read them by now. Now they have been
        # read in all.
        m.succeed(self.operator("sudo true; sleep 0"))
        m.succeed(
            f"for own in {' '.join(OWN_PROGRAMS)}; do"
            ' "$own" --version > /dev/null 2>&1 || :; done'
        )
        cursor = m.succeed(
            self.quiet("journalctl -n 1 -o export | sed -n 's/^__CURSOR=//p'")
        ).strip()
        assert cursor, f"{label}: no journal cursor"
        before = self._acquired()
        held = self._held()
        files = self._start_monitors(label)
        ref = self.now_ns()
        start = time.monotonic()
        # The canaries, from a plain process with access times on.
        m.succeed(f"cat {CANARY_READ} > /dev/null && echo canary > {CANARY_WRITE}")
        # A call on each bus, which a quiet desktop may not make in a phase.
        for prefix, bus in (("", "system"), (self.as_user + " ", "user")):
            m.succeed(self.quiet(f"{prefix}busctl --{bus} call {BUS_CANARY}"))
        neutral = self._open_neutral()
        found = action(neutral)
        self._close_neutral(neutral)
        rest = PHASE_SECONDS - (time.monotonic() - start)
        assert rest >= REST_SECONDS, (
            f"{label}: only {rest:.0f} s of the phase left after the action"
        )
        # Every phase lasts as long, so the three compare
        time.sleep(rest)
        after = self._acquired()
        held = self._held() - held
        self._stop_monitors()
        # At once: a write from now on is none of the phase's.
        fatrace = self.read_guest(files["fatrace"])
        closed = self._only_closed(label, fatrace, ref)
        m.succeed(
            self.quiet(f"{self.walk} list {ref} {self.work}/{label}-listing.json")
        )
        m.succeed(
            self.quiet(
                f"journalctl --after-cursor={shlex.quote(cursor)} -o json"
                f" > {self.work}/{label}-journal.jsonl"
            )
        )
        aged = self.guest_json(f"{self.work}/{label}-aged.json")
        listing = self.guest_json(f"{self.work}/{label}-listing.json")
        journal = [
            json.loads(line)
            for line in self.read_guest(
                f"{self.work}/{label}-journal.jsonl"
            ).splitlines()
            if line.strip()
        ]
        result = {
            "ref": ref,
            "mounts": listing["mounts"],
            "walked": listing["walked"],
            "aged": aged["aged"],
            "not_aged": aged["failed"],
            "reads": sorted(
                e["path"] for e in listing["entries"] if e["read"] and not e["changed"]
            ),
            "changes": sorted(e["path"] for e in listing["entries"] if e["changed"]),
            "read_any": sorted(e["path"] for e in listing["entries"] if e["read"]),
            # Seconds into the phase, to tell what a read goes with
            "read_at": {
                e["path"]: e["read_at"] for e in listing["entries"] if e["read"]
            },
            "journal": journal,
            "session_bus": self.read_guest(files["session_bus"]),
            "system_bus": self.read_guest(files["system_bus"]),
            "fatrace": fatrace,
            "closed": closed,
            "names_started": sorted(set(after) - set(before)),
            "held": sorted({line.partition(" ")[2] for line in held}),
            "action": found,
        }
        assert result["walked"] > 300, (
            f"{label}: only {result['walked']} entries walked"
        )
        assert result["aged"] > 300, f"{label}: only {result['aged']} entries aged"
        self._assert_probes_live(label, result)
        return result

    def _only_closed(self, label: str, said: str, ref: int) -> list[str]:
        """The paths of fanotify's events ``said`` that nobody wrote to. The
        kernel reports the end of a file that was open for writing whether
        anything was written or not, and fatrace shows both as ``CW``. GNOME's
        indexer closes its database so, by a timer of its own. Only the change
        time tells: a write sets it to now, and no program can set it back. So
        a path counts as closed alone when it is still there and changed last
        before the phase.

        Not seen: a store through a mapping whose page was written to before
        the phase and not yet saved, for which the kernel sets no new time. A
        program that starts in the phase has no such page."""
        named = [CANARY_WRITE, *(p for p in only_ended(said) if p != CANARY_WRITE)]
        told = self.machine.succeed(
            self.quiet(f"stat -c '%.9Z %n' -- {shlex.join(named)} 2> /dev/null || :")
        )
        changed: dict[str, int] = {}
        for line in told.splitlines():
            at, _, path = line.partition(" ")
            whole, _, part = at.partition(".")
            assert len(part) == 9, f"{label}: stat gives no nanoseconds: {line!r}"
            changed[path] = int(whole + part)
        old = ref - CHANGE_SLACK_NS
        # Were the times or the clock not what this takes them for, the file
        # that was written would show it.
        assert changed.get(CANARY_WRITE, 0) >= old, (
            f"{label}: the write canary counts as closed alone: {told}"
        )
        return [path for path in named if changed.get(path, ref) < old]

    def _assert_probes_live(self, label: str, result: dict[str, Any]) -> None:
        """Every probe of the phase saw something, or the phase proves
        nothing: the walk the canaries, on mounts that keep access times,
        fanotify the write canary, the journal the phase's own sudo, and both
        bus monitors traffic."""
        m = self.machine
        assert CANARY_READ in result["read_any"], (
            f"{label}: the walk missed the read canary"
        )
        assert CANARY_WRITE in result["changes"], (
            f"{label}: the walk missed the write canary"
        )
        assert CANARY_WRITE in fatrace_events(result), (
            f"{label}: fanotify missed the write canary"
        )
        # sudo, or sudo-rs, by the name it logs under.
        assert any(
            str(entry.get("SYSLOG_IDENTIFIER") or entry.get("_COMM")).startswith("sudo")
            for entry in result["journal"]
        ), f"{label}: the journal read holds no entry of the phase's sudo"
        for mount in result["mounts"]:
            options = m.succeed(f"findmnt -no OPTIONS --target {shlex.quote(mount)}")
            assert "noatime" not in options.split(","), (
                f"{label}: {mount} keeps no access times: {options}"
            )
        for bus in ("session_bus", "system_bus"):
            assert any(m["member"] == "GetId" for m in messages(result[bus])), (
                f"{label}: the {bus.replace('_', ' ')} monitor missed the bus canary"
            )
        for kind in ("reads", "changes"):
            result[kind] = [
                path for path in result[kind] if not path.startswith(CANARY_DIR)
            ]

    def control_action(self, neutral: str | None) -> dict[str, Any]:
        """``sudo <engine> --version``, what any command of the engine costs,
        and the commands the window's start has its helper run
        (:attr:`start_commands`), as the operator types them. The ordinary
        window then gets the focus and the same keys the window
        phase types, and stays open as long, so what the focus, the keys and a
        full minute cost lands here too."""
        m = self.machine
        ran = {}
        for command in ("--version", *self.start_commands):
            ran[command] = m.execute(
                self.operator(f"sudo {self.engine} --config {self.config} {command}")
            )
            assert ran[command][0] == 0, f"{command}: {ran[command]}"
        if neutral is not None:
            self._focus(int(neutral))
            self._keyboard(CLIP_CANARY)
        # The ordinary command, as long as the window stays open.
        megabytes, milliseconds = LOAD
        m.succeed(
            self.operator(f"sudo {self.load} {megabytes} {milliseconds} {self._stay()}")
        )
        return {command: {"exit": rc, "out": out} for command, (rc, out) in ran.items()}

    def window_action(self, neutral: str | None) -> dict[str, Any]:
        """``sudo <engine> gui``: the window opens, shows the decoy's page,
        gets the focus and the keyboard, stays open and is closed."""
        return self._window(focused=True)

    def unfocused_action(self, neutral: str | None) -> dict[str, Any]:
        """The window opens, and the keys are typed before anything gives it
        the focus, as a person who types without clicking it does."""
        return self._window(focused=False)

    def _window(self, focused: bool) -> dict[str, Any]:
        m = self.machine
        out = m.succeed(self._gui_command(""))
        opened = json.loads(out.strip().splitlines()[-1])
        assert opened["ok"] is True, opened
        window_pid = opened["data"]["window_pid"]
        helper_pid = opened["data"]["helper_pid"]
        # The window and the helper's bus names, looked up from the start on
        # while the window draws its first page.
        bus_names: dict[str, dict[str, set[str]]] = {
            bus: {"window": set(), "helper": set()} for bus in ("user", "system")
        }
        for _ in range(10):
            self._bus_names(bus_names, window_pid, helper_pid)
            time.sleep(1)
        m.succeed(f"kill -0 {window_pid}")
        self._wait_for_page()
        m.screenshot(self.shot)
        m.succeed(f"kill -0 {window_pid} && kill -0 {helper_pid}")
        groups = m.succeed(
            self.quiet(f"grep -E '^(Gid|Groups):' /proc/{window_pid}/status")
        )
        assert [line.split()[1:] for line in groups.splitlines()] == [
            [str(WINDOW_GID)] * 4,
            [],
        ], f"the window's groups are {groups!r}"
        # What a process list and process accounting show of the helper.
        name = m.succeed(self.quiet(f"cat /proc/{helper_pid}/comm")).strip()
        assert name == "nails", f"the helper is called {name!r}"
        mounts = m.succeed(self.quiet(f"cat /proc/{window_pid}/mountinfo"))
        self._assert_noatime_namespace(window_pid, mounts)
        # The keyboard, as a person uses it: to a field, a value typed, all
        # of it selected and copied, and pasted back. Beside the decoy's
        # desktop the window has no clipboard, so no clipboard manager gets
        # the value: the walk and the image scan look for it.
        if focused:
            self._focus(window_pid)
            self._keyboard(CLIP_CANARY)
        else:
            self._keyboard(UNFOCUSED_CANARY)
        # Looked up again each few seconds while the window is
        # open: a connection it makes later is attributed too.
        for _ in range(math.ceil(self._stay() / BUS_POLL_SECONDS)):
            self._bus_names(bus_names, window_pid, helper_pid)
            time.sleep(BUS_POLL_SECONDS)
        self._bus_names(bus_names, window_pid, helper_pid)
        print(f"the window's bus names: {bus_names}")
        assert bus_names["user"]["window"], "the window has no session bus name"
        m.succeed(f"kill {window_pid}")
        m.wait_until_fails(f"kill -0 {window_pid}", timeout=60)
        m.wait_until_fails(f"kill -0 {helper_pid}", timeout=60)
        return {
            "opened": opened,
            "bus_names": {
                bus: {who: sorted(names) for who, names in found.items()}
                for bus, found in bus_names.items()
            },
            "window_mountinfo": mounts,
        }

    def _stay(self) -> int:
        """How many seconds a window stays open from now on: long enough, and
        over a full minute with what the desktop does then. Where that minute
        falls differs from phase to phase, so without this it met NAILS' window
        in one phase and no window at all in the others."""
        turn = 60 - self.now_ns() / 10**9 % 60
        return math.ceil(max(OPEN_SECONDS, turn + MINUTE_SECONDS))

    def _wait_for_page(self) -> None:
        """Wait until the decoy's page is read off the screen
        (window_screen.py: the driver's own reading loses it beside a dark
        window)."""
        deadline = time.monotonic() + PAGE_SECONDS
        while True:
            text = window_screen.text(window_screen.screen(self.machine))
            if PAGE_TEXT.search(text):
                return
            assert time.monotonic() < deadline, (
                f"the decoy's page did not show; the screen: {text!r}"
            )
            time.sleep(2)

    def _focus(self, pid: int) -> None:
        """Give the window of process ``pid`` the keyboard focus, as a click
        on it does, through the compositor."""
        m = self.machine
        if self.focus == "gnome":
            script = (
                "global.get_window_actors().map(a => a.meta_window)"
                f".filter(w => w.get_pid() == {pid})"
                ".forEach(w => w.activate(global.get_current_time()));"
                " const f = global.display.focus_window;"
                " f ? f.get_pid() : 0"
            )
            out = m.succeed(
                self.quiet(
                    f"{self.as_user} gdbus call --session -d org.gnome.Shell "
                    "-o /org/gnome/Shell -m org.gnome.Shell.Eval "
                    f"{shlex.quote(script)}"
                )
            )
            assert f"'{pid}'" in out, f"GNOME Shell did not focus {pid}: {out}"
        elif self.focus == "kde":
            path = f"{self.work}/focus-{pid}.js"
            m.succeed(
                f"cat > {path} <<'EOF'\n"
                "for (const w of workspace.windowList()) {\n"
                f"  if (w.pid == {pid}) {{ workspace.activeWindow = w; }}\n"
                "}\n"
                "EOF\n"
                f"chmod 0644 {path}"
            )
            dbus = (
                f"{self.as_user} dbus-send --session --print-reply --dest=org.kde.KWin"
            )
            out = m.succeed(
                self.quiet(
                    f"{dbus} /Scripting org.kde.kwin.Scripting.loadScript "
                    f"string:{path} string:focus{pid}"
                )
            )
            script_id = out.split()[-1]
            m.succeed(
                self.quiet(
                    f"{dbus} /Scripting/Script{script_id} org.kde.kwin.Script.run"
                )
            )
            m.succeed(
                self.quiet(
                    f"{dbus} /Scripting org.kde.kwin.Scripting.unloadScript"
                    f" string:focus{pid}"
                )
            )
        # The compositor moves the focus
        time.sleep(2)

    def _keyboard(self, value: str) -> None:
        """Tab to a field, type ``value``, select, copy, paste and cut it."""
        m = self.machine
        for _ in range(3):
            m.send_key("tab")
        m.send_chars(value)
        for key in ("ctrl-a", "ctrl-c", "end", "ctrl-v", "shift-home", "ctrl-x"):
            m.send_key(key)

    def _mount_of(self, path: str) -> str:
        """The mount point ``path`` lies on, by the targets the phases started with."""
        best = "/"
        for target in self.mount_targets:
            if (path == target or path.startswith(target.rstrip("/") + "/")) and len(
                target
            ) > len(best):
                best = target
        return best

    def _bus_names(
        self, found: dict[str, dict[str, set[str]]], window: int, helper: int
    ) -> None:
        """Add the unique names the window and the helper hold now."""
        for bus in ("user", "system"):
            prefix = self.as_user + " " if bus == "user" else ""
            rows = [
                row.split()
                for row in self.machine.succeed(
                    self.quiet(f"{prefix}busctl --{bus} list --unique --no-legend")
                ).splitlines()
            ]
            for who, pid in (("window", window), ("helper", helper)):
                found[bus][who] |= {
                    r[0] for r in rows if len(r) > 1 and r[1] == str(pid)
                }

    def _assert_noatime_namespace(self, window_pid: int, mountinfo: str) -> None:
        """The window runs in a mount namespace of its own, whose every disk
        mount is noatime."""
        m = self.machine
        own = m.succeed(self.quiet(f"readlink /proc/{window_pid}/ns/mnt")).strip()
        system = m.succeed(self.quiet("readlink /proc/1/ns/mnt")).strip()
        assert own != system, f"the window shares PID 1's mount namespace ({own})"
        for line in mountinfo.splitlines():
            head, _, tail = line.partition(" - ")
            fields, rest = head.split(), tail.split()
            if len(fields) < 6 or not rest or rest[0] not in DISK_FSTYPES:
                continue
            assert "noatime" in fields[5].split(","), (
                f"a disk mount of the window keeps access times: {line}"
            )

    def refresh_packages(self) -> None:
        """Refresh PackageKit's metadata now, end its daemon, which would end
        by itself ten minutes later, and wait until nothing has started it for
        a minute. The software centre refreshes once a day on its own, which
        would land in one phase and not the others. Its notifier asks for the
        updates after a refresh, which starts the daemon again: an idle one is
        ended each time."""
        m = self.machine
        m.succeed("pkcon refresh force --plain --noninteractive", timeout=900)
        ask = (
            "busctl call org.freedesktop.PackageKit /org/freedesktop/PackageKit "
            "org.freedesktop.PackageKit GetTransactionList"
        )
        quiet = 0
        deadline = time.monotonic() + REFRESH_SECONDS
        while quiet < 6:
            time.sleep(10)
            active, _ = m.execute("systemctl is-active --quiet packagekit.service")
            quiet = 0 if active == 0 else quiet + 1
            if active == 0 and m.execute(ask)[1].strip() == "ao 0":
                m.succeed("systemctl stop packagekit.service")
            assert time.monotonic() < deadline, "PackageKit does not come to rest"

    def run_timers(self) -> None:
        """Do now what each timer of the system and of the operator's session
        starts, then stop the timers: one that falls due would land in one
        phase and not the others. The distribution cells mask the system's
        before their last boot, so theirs find the session's alone."""
        m = self.machine
        ran = self.report["timers"] = {}
        for whose, prefix in (
            ("system", "systemctl"),
            ("session", f"{self.as_user} systemctl --user"),
        ):
            listed = f"{prefix} list-units --type=timer --plain --no-legend"
            timers = m.succeed(f"{listed} --state=active | cut -d' ' -f1").split()
            for timer in timers:
                m.succeed(f"{prefix} stop {shlex.quote(timer)}")
                unit = m.succeed(f"{prefix} show -P Unit {shlex.quote(timer)}").strip()
                assert unit, f"{timer} starts nothing"
                # A service may fail here: no network, no such hardware.
                m.execute(f"timeout {TIMER_SECONDS} {prefix} start {shlex.quote(unit)}")
            left = m.succeed(f"{listed} --state=active | cut -d' ' -f1").split()
            assert not left, f"timers still run: {left}"
            ran[whose] = timers
        print(f"FINDING: timers done before the phases: {ran}")
        self.keep()

    def _running(self, label: str) -> None:
        """Record what runs, and which of the background programs do not."""
        m = self.machine
        self.report.setdefault("processes", {})[label] = sorted(
            set(m.succeed(self.quiet("ps -eo user:32=,comm=")).splitlines())
        )
        absent = self.report.setdefault("background_absent", [])
        for pattern in self.background:
            status, _ = m.execute(self.quiet(f"pgrep -f {shlex.quote(pattern)}"))
            if status != 0:
                absent.append(f"{label}: {pattern}")

    def _settle_shell(self) -> None:
        """Wait until GNOME Shell has saved the use of what the warm-up closed.
        Else it depended on how long that took whether the next save, which a
        window of any kind sets off, fell into the controls or into the
        window's phase alone. When the time is over none is left to come."""
        if self.focus != "gnome":
            return
        mark = f"{self.work}/warmed"
        self.machine.succeed(
            self.quiet(
                f"touch {mark}; for _ in $(seq {SHELL_USE_SECONDS + MINUTE_SECONDS});"
                f" do test /home/{self.user}/{SHELL_USE} -nt {mark} && break;"
                " sleep 1; done"
            )
        )

    def _programs_in_use(self) -> set[str]:
        """The programs GNOME Shell saved a use of. The file is there once the
        warm-up is saved, so one that is missing fails here."""
        if self.focus != "gnome":
            return set()
        said = self.machine.succeed(self.quiet(f"cat /home/{self.user}/{SHELL_USE}"))
        return set(re.findall(r'<application id="([^"]*)"', said))

    def run_phases(
        self, labels: Iterable[str] = ("control", "window", "control2", "unfocused")
    ) -> None:
        """Run the phases ``labels``, ``control`` first, after one that does
        not count."""
        self.report["phases"] = {}
        # With the volume mounted: what is written on it is not the decoy's.
        self.mount_targets = self.machine.succeed("findmnt -rno TARGET").split()
        assert any(
            self.engine.startswith(target.rstrip("/") + "/")
            for target in self.mount_targets
            if target != "/"
        ), f"the engine's volume is not mounted: {self.mount_targets}"
        # The operator's terminal on Plasma is a Konsole, whose name the window
        # has there (docs/gui.md): one is open in every phase.
        if self.focus == "kde":
            self._open_konsole()
            time.sleep(SETTLE_SECONDS)
        actions = {
            "control": self.control_action,
            "window": self.window_action,
            "control2": self.control_action,
            "unfocused": self.unfocused_action,
        }
        self.report["disk_checks_before"] = self._disk_checks()
        self.warm_shaders()
        if self.focus == "kde":
            # Twice: what Plasma draws at the first one only, and every time.
            seconds = [self.second_konsole() for _ in range(2)]
            self.report["second_konsole"] = seconds
            print(f"FINDING: a second Konsole changes at first, then: {seconds}")
        self._settle_shell()
        in_use = self._programs_in_use()
        # A control in full that is compared with nothing. On Debian GNOME Shell
        # compiled one more shader at the full minute of the first phase that
        # had a window open then, whosever window it was, when the warm-up
        # began without the aging. In a control it could hide what NAILS'
        # window compiles.
        first = self.phase("rehearsal", self.control_action)
        self.report["rehearsal"] = self._told(first)
        compiled = [path for path in first["changes"] if SHADERS in path]
        self.report["rehearsal_shaders"] = compiled
        print(f"FINDING: shaders the rehearsal compiled: {compiled}")
        for label in labels:
            action = actions[label]
            self._running(label)
            if label == "control":
                grouped = self._group_entries()
            self.phases[label] = self.phase(label, action)
            self.report["phases"][label] = self._told(self.phases[label])
            self.keep()
        self.report["window_group_entries"] = sorted(self._group_entries() - grouped)
        # The save after the window's phase may come in a later phase or in none,
        # so its content counts and not its time. No phase opens another program.
        now = self._programs_in_use()
        self.report["programs_in_use"] = sorted(now)
        self.report["new_programs_in_use"] = sorted(now - in_use)
        print(f"FINDING: programs GNOME Shell saved a use of: {sorted(now)}")

    @staticmethod
    def _told(phase: dict[str, Any]) -> dict[str, Any]:
        """What the report keeps of a phase."""
        left_out = ("session_bus", "system_bus", "journal")
        return {k: v for k, v in phase.items() if k not in left_out}

    def _disk_checks(self) -> list[str]:
        """What the disk service said since the boot of a drive it can't check,
        as :func:`journal_key` gives it."""
        said = f"{self.work}/disk-service-journal.jsonl"
        self.machine.succeed(
            self.quiet(
                f"journalctl -b -q _SYSTEMD_UNIT={DISK_SERVICE} -o json > {said}"
            )
        )
        entries = map(json.loads, filter(str.strip, self.read_guest(said).splitlines()))
        return sorted({journal_key(e) for e in entries if is_disk_check(e)})

    def _konsole_action(self, neutral: str | None) -> dict[str, Any]:
        """A Konsole opens, stays open as long as the window does, and is
        closed. The window's phase has a sudo too."""
        self.machine.succeed(self.operator("sudo true"))
        self._open_konsole()
        time.sleep(self._stay())
        self._close_konsole()
        return {}

    def _open_konsole(self) -> None:
        self.machine.succeed(self.operator("setsid konsole >/dev/null 2>&1 &"))
        self.machine.wait_until_succeeds(
            f"pgrep -u {self.user} -f '[k]onsole'", timeout=60
        )

    def _close_konsole(self) -> None:
        self.machine.execute(f"pkill -u {self.user} -f '[k]onsole'")
        self.machine.wait_until_fails(
            f"pgrep -u {self.user} -f '[k]onsole'", timeout=60
        )

    def konsole_reads_too(self) -> list[str]:
        """Those of the reads that Konsole's name explains (KONSOLE_READS)
        that a real Konsole does not have made here: they are the window's
        own. After :meth:`analyse`."""
        reads = self.report.get("konsole_reads", [])
        if not reads:
            return []
        m = self.machine
        names = " ".join(map(shlex.quote, reads))
        self._close_konsole()
        # Older than relatime's day, as every phase starts.
        m.succeed(f"touch -a -d '{AGE_SECONDS} seconds ago' {names}")
        since = self.now_ns() // 10**9
        self._open_konsole()
        dated: list[str] = []
        for _ in range(OPEN_SECONDS):
            times = m.succeed(self.quiet(f"stat -c %X {names}")).split()
            dated = [p for p, at in zip(reads, times, strict=True) if int(at) >= since]
            if len(dated) == len(reads):
                break
            time.sleep(1)
        self._close_konsole()
        self.report["konsole_reads_too"] = dated
        self.keep()
        print(f"FINDING: read for Konsole's name: {reads}, for a real one: {dated}")
        return sorted(set(reads) - set(dated))

    def against_konsole(self) -> dict[str, list[Any]]:
        """On Plasma, where the window has Konsole's name: what the window
        reads and changes with no Konsole open, against a Konsole that opens
        (docs/gui.md states the difference). Returns what the window dates and
        no Konsole does, which must be nothing. Each starts with a new task
        bar and no icon cache, so that neither finds in memory what an earlier
        one read. The new task bar's clock reads three shaders from Mesa's
        cache as it turns a minute, and that moment can fall before a phase
        begins: so one Konsole opens before the window and one after it. After
        :meth:`run_phases` with both controls."""
        found: dict[str, dict[str, Any]] = {}
        self.report["against_konsole"] = found
        refs: dict[str, int] = {}
        background = [self.phases["control"], self.phases["control2"]]
        for label, action in (
            ("konsole_before", self._konsole_action),
            ("window_without_konsole", self.window_action),
            ("konsole", self._konsole_action),
        ):
            self._close_konsole()
            self.machine.succeed(
                self.quiet(
                    f"rm -f /home/{self.user}/.cache/icon-cache.kcache && "
                    f"{self.as_user} systemctl --user restart "
                    "plasma-plasmashell.service"
                )
            )
            time.sleep(SETTLE_SECONDS)
            phase = self.phase(label, action)
            refs[label] = phase["ref"]
            found[label] = {
                kind: sorted(
                    set(phase[kind]).difference(*(c[kind] for c in background))
                )
                for kind in ("reads", "changes")
            }
            found[label]["read_at"] = {
                path: phase["read_at"].get(path) for path in found[label]["reads"]
            }
            self.keep()
        ours = found["window_without_konsole"]
        konsoles = (found["konsole_before"], found["konsole"])
        theirs = {
            kind: sorted({path for one in konsoles for path in one[kind]})
            for kind in ("reads", "changes")
        }
        found["compared"] = {
            kind: {
                "both": sorted(set(ours[kind]) & set(theirs[kind])),
                "window only": sorted(set(ours[kind]) - set(theirs[kind])),
                "Konsole only": sorted(set(theirs[kind]) - set(ours[kind])),
            }
            for kind in ("reads", "changes")
        }
        self.keep()
        print(f"FINDING: against a Konsole: {json.dumps(found['compared'])}")
        alone = found["compared"]["reads"]["window only"]
        found["compared"]["openers"] = {
            label: self._openers(label, ref, alone) for label, ref in refs.items()
        }
        self.keep()
        for label in refs:
            print(f"FINDING: seconds into {label}: {found[label]['read_at']}")
            for line in found["compared"]["openers"][label]:
                print(f"FINDING: opener in {label}: {line}")
        assert all(one["reads"] for one in konsoles), (
            "a Konsole read nothing, so the comparison is empty"
        )
        return {
            "reads no Konsole has": found["compared"]["reads"]["window only"],
            "changes no Konsole has": found["compared"]["changes"]["window only"],
            "default background programs that did not run": self.report[
                "background_absent"
            ],
        }

    def _group_entries(self) -> set[str]:
        """The entries of the decoy's disks that carry the window's group,
        which nothing the window does may leave there."""
        listed = self.machine.succeed(
            self.quiet(
                "findmnt -rn -o TARGET -t ext4,btrfs,xfs,vfat"
                f" | grep -vxF {shlex.quote(self._mount_of(self.engine))}"
                f' | while read -r at; do find "$at" -xdev -gid {WINDOW_GID}; done'
                " 2>/dev/null || true"
            )
        )
        found = set(listed.splitlines())
        assert CANARY_GROUP in found, "the search missed its canary"
        return found

    def analyse(self) -> None:
        """What only the window phase has, by kind, into the report."""
        window = self.phases["window"]
        controls = (self.phases["control"], self.phases["control2"])
        for kind in ("reads", "changes", "held"):
            background: set[str] = set().union(*(set(c[kind]) for c in controls))
            only = sorted(set(window[kind]) - background)
            if kind == "reads" and self.focus == "kde":
                self.report["konsole_reads"] = sorted(KONSOLE_READS.intersection(only))
                only = sorted(set(only) - KONSOLE_READS)
            self.report[f"window_only_{kind}"] = only
            print(f"FINDING: the window phase's {kind} no control has: {only}")
            # Who read and who wrote each, as fanotify saw it.
            if kind == "reads":
                for line in self._openers("window", window["ref"], only):
                    print(f"FINDING: opener: {line}")
            for line in window["fatrace"].splitlines():
                if any(line.endswith(" " + path) for path in only):
                    print(f"FINDING: writer: {line}")
        # A path the controls change too still counts where the window phase
        # changes it more often than every control, or later in its phase
        # than any control does (fanotify, by path, count and time).
        decoy = set(window["mounts"])
        counts = {
            label: {
                path: times
                for path, times in fatrace_events(self.phases[label]).items()
                if self._mount_of(path) in decoy
            }
            for label in self.phases
        }
        more = []
        for path, times in counts["window"].items():
            if (
                path.startswith(CANARY_DIR)
                or path in self.report["window_only_changes"]
            ):
                continue
            others = [counts[c].get(path, []) for c in ("control", "control2")]
            if not any(others):
                more.append({"path": path, "window": len(times), "controls": [0, 0]})
            elif len(times) > max(len(o) for o in others) or (
                max(times) > max(max(o) for o in others if o) + TIME_SLACK
            ):
                more.append(
                    {
                        "path": path,
                        "window": [round(t, 1) for t in times],
                        "controls": [[round(t, 1) for t in o] for o in others],
                    }
                )
        self.report["window_more_writes"] = more
        ended = {label: phase.get("closed", []) for label, phase in self.phases.items()}
        self.report["closed_without_a_write"] = ended
        print(f"FINDING: files closed without a write, passed over: {ended}")
        # Reported and not judged: one that was read as well may show nowhere
        # else, if something had read it since the aging.
        elsewhere = {p for of, paths in ended.items() if of != "window" for p in paths}
        alone = sorted(set(ended.get("window", [])) - elsewhere)
        self.report["closed_with_the_window_alone"] = alone
        print(f"FINDING: of those, with the window alone: {alone}")
        # What typing into an unfocused start leaves, reported and not judged:
        # it is the desktop's (its search), and the reason the operator must
        # click the window first (docs/gui.md).
        if "unfocused" in self.phases:
            unfocused = self.phases["unfocused"]
            for kind in ("reads", "changes"):
                background = set().union(*(set(c[kind]) for c in controls))
                self.report[f"unfocused_only_{kind}"] = sorted(
                    set(unfocused[kind]) - background - set(window[kind])
                )
            print(
                "FINDING (not judged): typing before the window has the focus leaves: "
                f"{self.report['unfocused_only_changes']}"
            )
        print(f"FINDING: paths the window phase writes more or later: {more}")
        background_journal = {journal_key(e) for c in controls for e in c["journal"]}
        repeated = {
            journal_key(e)
            for e in window["journal"]
            if is_disk_check(e) and journal_key(e) in self.report["disk_checks_before"]
        }
        print(f"FINDING: the disk service's checks passed over: {sorted(repeated)}")
        late = {
            label: [e["MESSAGE"] for e in phase["journal"] if is_late_timer(e)]
            for label, phase in self.phases.items()
        }
        self.report["late_timers"] = late
        print(f"FINDING: the kernel's late timers, passed over: {late}")
        # The warm-up left nothing to compile. What a control compiles all the
        # same would hide a shader for NAILS' window alone in the same file.
        self.report["shaders_of_controls"] = [
            f"{label}: {path}"
            for label in ("control", "control2")
            for path in self.phases[label]["changes"]
            if SHADERS in path
        ]
        only_journal = [
            {
                "key": journal_key(e),
                "message": e.get("MESSAGE"),
                "pid": e.get("_PID"),
                "comm": e.get("_COMM"),
                "unit": e.get("_SYSTEMD_UNIT") or e.get("_SYSTEMD_USER_UNIT"),
            }
            for e in window["journal"]
            if journal_key(e) not in background_journal | repeated
            and not is_late_timer(e)
        ]
        # systemd's line on what the window's login scope used says no more
        # than the line on the controls' ordinary command, in its words (the
        # key above) and in its amounts.
        used = {
            label: scope_use(self.phases[label]["journal"])
            for label in ("control", "window", "control2")
        }
        self.report["scope_use"] = used
        print(f"FINDING: what the login scopes used by the journal: {used}")
        self.report["window_use_stands_out"] = [
            kind
            for kind, value in used["window"].items()
            if value > STANDS_OUT * max(used[c][kind] for c in ("control", "control2"))
        ]
        self.report["window_only_journal"] = only_journal
        print(
            "FINDING: the window phase's journal entries no control has: "
            f"{json.dumps(only_journal, indent=1)}"
        )
        names = window["action"]["bus_names"]
        window_sent = [
            m
            for m in messages(window["session_bus"])
            if m["sender"] in names["user"]["window"]
        ]
        members = {(m["destination"], m["member"]) for m in window_sent}
        self.report["window_bus_live"] = sorted(
            f"{d} {n}"
            for d, n in (("org.freedesktop.DBus", "Hello"), ("org.a11y.Bus", None))
            if not any(
                dest == d and (n is None or member == n) for dest, member in members
            )
        )
        sent = [
            m
            for m in messages(window["session_bus"])
            if m["sender"] in names["user"]["window"]
        ]
        calls = sorted(
            {
                (
                    m["type"] or "",
                    m["destination"] or "",
                    m["interface"] or "",
                    m["member"] or "",
                )
                for m in sent
            }
        )
        self.report["window_session_bus"] = [list(c) for c in calls]
        self.report["window_unexplained_calls"] = [
            list(c)
            for c in calls
            if (c[0] == "method call" and (c[1], c[2], c[3]) not in EXPLAINED_CALLS)
            or c[0] in ("signal", "error")
        ]
        print(f"FINDING: the window's session bus messages: {calls}")
        self.report["window_system_bus"] = [
            [m["type"], m["destination"], m["interface"], m["member"]]
            for m in messages(window["system_bus"])
            if m["sender"] in names["system"]["window"]
        ]
        # The helper needs no bus for the decoy's page: whatever it says on
        # either is its trace.
        self.report["helper_bus"] = [
            [bus, m["type"], m["destination"], m["interface"], m["member"]]
            for bus, log in (("user", "session_bus"), ("system", "system_bus"))
            for m in messages(window[log])
            if m["sender"] in names[bus]["helper"]
        ]
        self.report["not_aged"] = sorted(
            {path for phase in self.phases.values() for path in phase["not_aged"]}
        )
        started: set[str] = set().union(*(set(c["names_started"]) for c in controls))
        self.report["window_only_services_started"] = sorted(
            set(window["names_started"]) - started
        )
        print(
            "FINDING: session bus names the window phase acquired that no control did: "
            f"{self.report['window_only_services_started']}"
        )
        self.keep()

    def _crash_left(self, since: str, cursor: str) -> dict[str, list[str]]:
        """What a crash left since the file ``since``: core files and the crash
        handlers' reports, and the lines of them in the journal and in the log
        apport keeps, which has one for every crash it is called for."""
        m = self.machine
        log = "/var/log/apport.log"
        dirs = (
            "/var/lib/systemd/coredump /var/spool/abrt /var/crash /var/lib/apport"
            f" {log}"
        )
        files = m.succeed(
            self.quiet(
                f"find {dirs} {CRASH_DIR} -type f -newer {since} 2>/dev/null; "
                f"find / /home /root /var/tmp -xdev -type f -newer {since} "
                r"\( -name 'core' -o -name 'core.*' -o -ipath '*drkonqi*' "
                r"-o -ipath '*apport*' -o -ipath '*abrt*' \) 2>/dev/null || true"
            )
        )
        lines = m.succeed(
            self.quiet(
                f"journalctl --after-cursor={shlex.quote(cursor)} -o short-monotonic"
                " | grep -iE 'core.?dump|dumped core|terminated abnormally|segfault"
                "|drkonqi|abrt|apport' || true; "
                f"if test {log} -nt {since}; then cat {log}; fi"
            )
        )
        return {
            "files": sorted(set(files.splitlines())),
            "journal": lines.splitlines(),
        }

    def crash(self) -> list[Any]:
        """Crash the window, then its helper, then an ordinary window of the
        operator's, and return what the first two left. The ordinary one, the
        control, must leave something wherever a crash handler runs."""
        m = self.machine
        pattern = m.succeed("cat /proc/sys/kernel/core_pattern").strip()
        self.report["crash"] = {"core_pattern": pattern}
        assert self.crash_handler in pattern, (
            f"a crash goes to {pattern!r}, not to {self.crash_handler}"
        )
        m.succeed(f"install -d -o {self.user} {CRASH_DIR}")
        for who in ("window", "helper", "control"):
            cursor = m.succeed(
                self.quiet("journalctl -n 1 -o export | sed -n 's/^__CURSOR=//p'")
            ).strip()
            since = f"/run/window-trace-crash-{who}"
            m.succeed(f"touch {since}")
            others: list[int] = []
            if who == "control":
                program = os.path.basename(self.neutral.split()[0])
                # The braces: `a && b &` runs in a shell of its own that
                # would keep the driver's output open as long as the window.
                m.succeed(
                    self.operator(
                        f"cd {CRASH_DIR} && ulimit -c unlimited && "
                        f"{{ setsid {self.neutral} < /dev/null > /dev/null 2>&1 & }}"
                    ),
                    timeout=60,
                )
                pid = int(
                    m.wait_until_succeeds(
                        f"pgrep -u {self.user} -x {program[:15]}", timeout=60
                    ).split()[0]
                )
            else:
                out = m.succeed(self._gui_command(""))
                opened = json.loads(out.strip().splitlines()[-1])["data"]
                self._wait_for_page()
                pid = opened[f"{who}_pid"]
                others = [opened["window_pid"], opened["helper_pid"]]
            # Twice, as a bad access repeats: a Rust program's own handler
            # puts the default back at the first and returns.
            m.succeed(f"kill -SEGV {pid}")
            time.sleep(1)
            m.execute(f"kill -SEGV {pid}")
            m.wait_until_fails(f"kill -0 {pid}", timeout=120)
            # The handlers take the core and tell each other.
            time.sleep(CRASH_SECONDS)
            for other in others:
                m.execute(f"kill {other}")
                m.wait_until_fails(f"kill -0 {other}", timeout=60)
            self.report["crash"][who] = self._crash_left(since, cursor)
            # Kept at once: what runs next may hang.
            self.keep()
            print(
                f"FINDING: what a crash of the {who} left (core_pattern {pattern}): "
                f"{json.dumps(self.report['crash'][who])}"
            )
        crashed = self.report["crash"]
        assert crashed["control"]["files"] or crashed["control"]["journal"], (
            f"the control's crash left nothing, so the test shows nothing: {crashed}"
        )
        assert self.crash_handler in str(crashed["control"]), (
            f"{self.crash_handler} left nothing of the control's crash: {crashed}"
        )
        return [
            f"{who}: {line}"
            for who in ("window", "helper")
            for line in crashed[who]["files"] + crashed[who]["journal"]
        ]

    def end_session(self, konsole: bool = True) -> None:
        """Log out of the desktop as its menu does, with the window open: a
        clipboard manager that saves its history only when it quits (Klipper,
        in plasmashell or on its own; a GNOME Shell extension) has then saved
        it, and the desktop has saved what it keeps of the open windows. On
        KDE a Konsole is open beside it, which Plasma must have saved, or with
        ``konsole`` false none is."""
        m = self.machine
        if self.focus == "kde":
            self._close_konsole()
            if konsole:
                self._open_konsole()
        opened = json.loads(m.succeed(self._gui_command("")).strip().splitlines()[-1])
        self._wait_for_page()
        pid = opened["data"]["window_pid"]
        m.succeed(
            f"kill -0 {pid} && {{ test -e {LOGOUT_MARK} || touch {LOGOUT_MARK}; }}"
        )
        logout = (
            "gnome-session-quit --logout --no-prompt"
            if self.focus == "gnome"
            else "dbus-send --session --type=method_call --dest=org.kde.Shutdown"
            " /Shutdown org.kde.Shutdown.logout"
        )
        m.succeed(self.operator(logout))
        m.wait_until_fails(
            f"pgrep -u {self.user} -f {shlex.quote(self.shell)}", timeout=120
        )
        m.execute(f"loginctl terminate-user {self.user} || true")
        m.wait_until_fails(f"pgrep -u {self.user} -x klipper", timeout=120)
        m.wait_until_fails(f"kill -0 {pid}", timeout=60)

    def kept_at_logout(self) -> list[str]:
        """The lines the desktop wrote to the decoy's disk since the logout
        that name the window (see :meth:`end_session`). On KDE the saved
        windows must hold the Konsole, so that an empty answer means
        something. A distribution may ship Plasma with that saving off, as
        Fedora does: there the first logout must save nothing, and the next
        ones run with it turned on, as a person can in the settings. Last it
        logs in and out with the window open and no Konsole, and records what
        Plasma saved then."""
        kde = self.focus == "kde"
        mode = self._login_mode() if kde else ""
        self.end_session()
        saved = self._saved_windows("with a Konsole open")
        if kde and mode != SAVES_WINDOWS:
            assert not saved, f"Plasma saved windows with loginMode {mode}: {saved!r}"
            self._log_in_again()
            self.machine.succeed(
                self._as_plasma(f"kwriteconfig6 {LOGIN_MODE} {SAVES_WINDOWS}")
            )
            now = self._login_mode()
            assert now == SAVES_WINDOWS, f"the setting stayed {now!r}"
            self.end_session()
            saved = self._saved_windows("with a Konsole open and the saving turned on")
        if kde:
            assert "org.kde.konsole" in saved, f"Plasma saved no Konsole: {saved!r}"
            self._log_in_again()
            self.end_session(konsole=False)
            self._saved_windows("with no Konsole open")
        names = "|".join(
            [r"(app_?id|wm_?class|resource_?class)[^a-z]{1,6}session\b"]
            + [
                r"(^|[^-.a-z])session\.desktop",
                re.escape(self.engine),
                "gui/bin/session",
            ]
        )
        out = self.machine.succeed(
            self.quiet(
                f"find /home /root /var /etc -xdev -type f -newer {LOGOUT_MARK}"
                " -not -path '/var/log/journal/*' -print0 2>/dev/null"
                f" | xargs -0r grep -aHioE {shlex.quote(names)} || true"
            )
        )
        return sorted(set(out.splitlines()))

    def _log_in_again(self) -> None:
        """A new login by autologin, after which the volume is mounted."""
        m = self.machine
        if self.start_again is None:
            m.succeed("systemctl restart display-manager.service")
        else:
            # Below /run, so it ends with the start.
            marked = m.succeed(f"stat -c %.Y {LOGOUT_MARK}").strip()
            self.start_again()
            m.succeed(f"touch -d @{marked} {LOGOUT_MARK}")
        self.login()
        time.sleep(SETTLE_SECONDS)

    def _as_plasma(self, command: str) -> str:
        """``command`` of the operator's with their own settings and the
        folders of settings of the session, to which a distribution adds its
        own. The test's shell has root's home, where the operator may not
        write."""
        folders = "$(systemctl --user show-environment | grep ^XDG_CONFIG_DIRS=)"
        line = f"env HOME=/home/{self.user} {folders} {command}"
        return f"{self.as_user} sh -c {shlex.quote(line)}"

    def _login_mode(self) -> str:
        """What Plasma does with the open windows at a logout, as it reads it."""
        mode = self.machine.succeed(
            self._as_plasma(f"kreadconfig6 {LOGIN_MODE} --default {SAVES_WINDOWS}")
        ).strip()
        print(f"FINDING: Plasma's loginMode: {mode}")
        self.report.setdefault("login_modes", []).append(mode)
        return mode

    def _saved_windows(self, when: str) -> str:
        """The file in which Plasma keeps the windows of the last session."""
        saved = self.machine.succeed(
            self.quiet(
                f"cat /home/{self.user}/.local/state/plasmasessionrestorestaterc"
                " 2>/dev/null || true"
            )
        )
        print(f"FINDING: the windows Plasma saved {when}: {saved.split()}")
        self.report.setdefault("saved_windows", {})[when] = saved.split()
        self.keep()
        return saved

    def files_holding_the_clip_canary(self) -> list[str]:
        """The files of the decoy disk's home, state and configuration that
        hold what the keyboard phase copied, once the session ended (see
        :meth:`kept_at_logout`), read with every mount noatime."""
        out = self.machine.succeed(
            self.quiet(
                f"grep -rlsF {CLIP_CANARY} -- /home /root /var /etc 2>/dev/null"
                " | grep -v '^/var/log/journal' || true"
            )
        )
        return sorted(line for line in out.splitlines() if line.strip())

    def verdict(self, extra: dict[str, list[Any]] | None = None) -> None:
        """Fail on every unexplained item of the phases, ``extra`` included."""
        r = self.report
        problems: dict[str, list[Any]] = {
            "decoy disk reads": r["window_only_reads"],
            "decoy disk changes": r["window_only_changes"],
            "files of the home left open for writing": r["window_only_held"],
            "decoy disk writes more or later than every control": r[
                "window_more_writes"
            ],
            "window bus calls the monitor did not see": r["window_bus_live"],
            "journal entries": r["window_only_journal"],
            "shaders a control compiled, which may hide the window's": (
                r["shaders_of_controls"]
            ),
            "resource use that stands out in the journal": r["window_use_stands_out"],
            "entries of the window's group": r["window_group_entries"],
            "programs GNOME Shell saved a use of": r["new_programs_in_use"],
            "session bus calls": r["window_unexplained_calls"],
            "system bus messages from the window": r["window_system_bus"],
            "bus messages from the helper": r["helper_bus"],
            "services started": r["window_only_services_started"],
            "entries whose reads would not show": r["not_aged"],
            "default background programs that did not run": r["background_absent"],
            "gate without the desktop's name": (
                [] if r.get("gate_names_desktop", True) else [r["gate"]]
            ),
            **(extra or {}),
        }
        self.judge(problems)

    def judge(self, problems: dict[str, list[Any]]) -> None:
        """Fail on every item of ``problems``, by its kind."""
        self.report["verdict"] = {k: len(v) for k, v in problems.items()}
        self.keep()
        failed = {k: v for k, v in problems.items() if v}
        assert not failed, (
            f"the window leaves a trace on {self.desktop}: "
            f"{json.dumps(failed, indent=1)}"
        )
