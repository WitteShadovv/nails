"""The image expiry cell: an image that one kill of ``activate`` and its guard
together left loaded, booted later by an ordinary restart.

The cell (``expiry`` in ``cells.json``, :func:`flow.run_expiry`) boots the
decoy once per row, with no control run, no login and no cold boot. Each row
opens and mounts the volume, writes its settings file and a canary token into
it, starts the watch below (:func:`watch`) in a unit the shutdown does not
stop, cuts the window to ``decoy-down`` and runs ``activate`` in a scope of
its own, answered ``yes``. The watch:

1. waits for the guard (so the trial load does not count), reads its control
   group, the scope ``activate`` runs in, reads ``kexec_loaded`` in a tight
   loop until it reads 1, and writes 1 to that group's ``cgroup.kill``:
   ``activate`` and the guard die together, as a kill of their control group
   by systemd-oomd or ``systemctl kill`` takes them. It marks on the console
   what ``kexec_loaded`` and systemd's state read right after the kill, and,
   half a second later, how many processes the group still holds;
2. waits :data:`AFTER_KILL` seconds, past the guard's ten, so that a guard
   that lived would have powered the decoy off by then, and marks
   ``kexec_loaded`` again;
3. in the expired row only, stops timesyncd and sets the system clock and the
   hardware clock :data:`MOVE` seconds past the hardware clock's own reading,
   so that the kernel's 11-minute sync, if it runs, writes the moved time
   too, and marks the hardware clock before and after. nails-init cannot tell
   the move from that time passing, and its bound is :data:`BOUND`. The bound
   itself is never changed: the binary under test is the one that ships;
4. asks for an ordinary ``systemctl reboot``. systemctl asks logind to reboot
   by kexec, which logind does when a kernel is loaded, so the decoy's
   shutdown kexecs the image the entry left.

Before ``activate`` starts, each row lays a copy of ``/proc/cmdline`` with
``console=ttyS0`` appended over it (:data:`SERIAL_CONSOLE`). The decoy's
last console word is the test instrumentation's ``console=tty0``, a virtual
terminal with no display under ``-nodefaults``, and ``activate`` carries the
decoy's console words to the kernel it loads, so ``nails-init``'s stop line
would go where the host cannot read it. An output word appended makes the
serial port that kernel's console: ``activate`` reads it as it reads the
decoy's own, and ``nails-init`` takes it as it takes any output word.

The watch does every step after ``activate``'s start by itself: the entry
kills the operator's shells, perhaps the test driver's with them, and the
host reads the watch's marks on the console (:func:`read_marks`,
:func:`marks`). At the decoy's hold the window turns ``strict``. Then:

- **expired**: nails-init must stop with :data:`STALE` before the hidden
  system, and QEMU must end in ``guest-shutdown`` with no byte written on any
  drive in the strict phase, the hidden data area included;
- **within**, the control: the same restart without the move. The hidden
  system must arrive, take a liveness write and a canary and power off, with
  nothing written outside the hidden data area.

Each row is judged by ``verdict.judge`` with ``rebooted``: what the decoy
wrote from the cut to the hold, ``activate``'s run up to the kill and an
ordinary restart of the decoy, is not judged. A row also fails when a token,
which only the volumes' plaintext holds, is on any drive.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

#: The watch's marks on the console. Each mark's own line has digits after
#: the words, where the command line that writes it, which systemd may log,
#: has a variable.
KILLED = "kexec-flow: killed both"
ALIVE = "kexec-flow: alive"
CLOCK = "kexec-flow: clock"
KILLED_LINE = re.compile(re.escape(KILLED) + r" (\d+) (\S+) (\S+)")
ALIVE_LINE = re.compile(re.escape(ALIVE) + r" (\d+)")
CLOCK_LINE = re.compile(re.escape(CLOCK) + r" (\d+) (\d+)")
#: nails-init's console line of a stop.
STOP_LINE = re.compile(r"nails-init: stop (\S+)")
#: The commands that lay the decoy's command line with ``console=ttyS0``
#: appended over ``/proc/cmdline``, so the serial port is the console of the
#: kernel ``activate`` loads (the module's doc says why).
SERIAL_CONSOLE = (
    'printf "%s console=ttyS0\\n" "$(cat /proc/cmdline)" > /run/kexec-flow-cmdline',
    "mount --bind /run/kexec-flow-cmdline /proc/cmdline",
    "grep -q 'console=ttyS0$' /proc/cmdline",
)
#: How far the expired row moves the clocks, and nails-init's bound
#: (``nails-init/src/clock.rs``), which the move must pass.
MOVE = 1200
BOUND = 900
#: How long the watch waits after the kill: past the guard's ten seconds.
AFTER_KILL = 15
#: nails-init's stop for a stale image.
STALE = "23"
#: Seconds from the release at the hold to the hidden kernel's power-off.
POWER_OFF = 300


@dataclass(frozen=True)
class Marks:
    """What the watch marked on the console, ``None`` for a mark it did not
    write."""

    #: ``kexec_loaded``, systemd's state and the processes left in the scope,
    #: right after the kill.
    killed: tuple[str, str, str] | None
    #: ``kexec_loaded`` once the guard's ten seconds were over.
    alive: str | None
    #: The hardware clock's reading before and after the move.
    clock: tuple[int, int] | None


def read_marks(console: str) -> Marks:
    """The watch's last marks in ``console``."""

    def last(pattern: re.Pattern[str]) -> re.Match[str] | None:
        found = list(pattern.finditer(console))
        return found[-1] if found else None

    killed, alive, clock = last(KILLED_LINE), last(ALIVE_LINE), last(CLOCK_LINE)
    return Marks(
        (killed[1], killed[2], killed[3]) if killed else None,
        alive[1] if alive else None,
        (int(clock[1]), int(clock[2])) if clock else None,
    )


def marks(found: Marks, expired: bool) -> list[str]:
    """The failures of a row's marks: the kill must come after the load
    (``kexec_loaded`` 1) and before the reboot call (not ``stopping``), and
    leave no process of the scope; the image must still be loaded once the
    guard's ten seconds are over; in the expired row the hardware clock must
    have moved past the bound, and in the control not at all."""
    failures = []
    if found.killed is None:
        failures.append("the watch did not mark the kill")
    else:
        loaded, state, left = found.killed
        if loaded != "1" or state == "stopping":
            failures.append(
                "the kill came before the load or after the reboot call: "
                f"kexec_loaded {loaded}, systemd {state}"
            )
        if left not in ("0", "gone"):
            failures.append(f"the kill left {left} processes of activate's scope")
    if found.alive != "1":
        failures.append(
            f"once the guard's ten seconds were over kexec_loaded read {found.alive}"
        )
    if expired:
        moved = None if found.clock is None else found.clock[1] - found.clock[0]
        if moved is None or moved < MOVE:
            failures.append(f"the hardware clock did not move past the bound: {moved}")
    elif found.clock is not None:
        failures.append(f"the control moved the hardware clock: {found.clock}")
    return failures


def stop_of(console: str) -> str | None:
    """The number of nails-init's last stop line in ``console``, ``None``
    when it printed none."""
    found = STOP_LINE.findall(console)
    return str(found[-1]) if found else None


def watch(expired: bool) -> str:
    """The watch's script (the module's steps), for a unit the shutdown does
    not stop."""
    steps = [
        "until pid=$(pgrep -o -x -f 'copy guard'); do sleep 0.01; done",
        'read -r group < "/proc/$pid/cgroup"',
        'group="/sys/fs/cgroup${group#0::}"',
        'until read -r loaded < /sys/kernel/kexec_loaded && [ "$loaded" = 1 ]; '
        "do :; done",
        'echo 1 > "$group/cgroup.kill"',
        "read -r loaded < /sys/kernel/kexec_loaded",
        "state=$(systemctl is-system-running 2>/dev/null)",
        "sleep 0.5",
        'left=$(wc -l < "$group/cgroup.procs" 2>/dev/null) || left=gone',
        f'echo "{KILLED} $loaded ${{state:-none}} $left" > /dev/ttyS0',
        f"sleep {AFTER_KILL}",
        "read -r loaded < /sys/kernel/kexec_loaded",
        f'echo "{ALIVE} $loaded" > /dev/ttyS0',
    ]
    if expired:
        steps += [
            "systemctl stop systemd-timesyncd.service",
            "read -r before < /sys/class/rtc/rtc0/since_epoch",
            f'date -u -s "@$((before + {MOVE}))" > /dev/null',
            "hwclock --systohc --utc --noadjfile",
            "read -r after < /sys/class/rtc/rtc0/since_epoch",
            f'echo "{CLOCK} $before $after" > /dev/ttyS0',
        ]
    steps.append("systemctl reboot")
    return "; ".join(steps)
