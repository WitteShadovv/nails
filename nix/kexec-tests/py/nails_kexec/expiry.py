"""The image expiry cell: what a restart makes of an image that one kill of
``activate`` and its guard together left loaded.

After that kill the first of the entry's two units (nails-kexec's
``handover``) still runs. ``activate`` never told it of a power-off, so it
takes neither an ordinary restart nor an ordinary power-off for the entry's.
At both it powers off at once, since the image holds the keys. So an ordinary
restart boots the image only after three kills:
``activate``, its guard and that unit's program. The image's own bound in
nails-init is for that case, and the rows that test it make all three.

The cell (``expiry`` in ``cells.json``, :func:`flow.run_expiry`) boots the
decoy once per :class:`Row`, with no login and no cold boot. Each row opens
and mounts the volume, writes its settings file and a canary token into it,
starts the watch below (:func:`watch`) in a unit the shutdown does not stop,
cuts the window to ``decoy-down`` and runs ``activate`` in a scope of its
own, answered ``yes``. The watch:

1. waits for the guard (so the trial load does not count), reads its control
   group, the scope ``activate`` runs in, finds the unit's program, reads
   ``kexec_loaded`` in a tight loop until it reads 1, and writes 1 to that
   group's ``cgroup.kill``: ``activate`` and the guard die together, as a kill
   of their control group by systemd-oomd or ``systemctl kill`` takes them. In
   the expired and the within row it then kills the unit's program too. It
   marks on the console what ``kexec_loaded`` and systemd's state read right
   after the kill, and, half a second later, how many processes the group
   still holds and how many programs of the unit still run;
2. waits :data:`AFTER_KILL` seconds, past the guard's thirty, so that a guard
   that lived would have powered the decoy off by then, and marks
   ``kexec_loaded`` again;
3. in the expired row only, stops timesyncd and sets the system clock and the
   hardware clock :data:`MOVE` seconds past the hardware clock's own reading,
   so that the kernel's 11-minute sync, if it runs, writes the moved time
   too, and marks the hardware clock before and after. nails-init cannot tell
   the move from that time passing, and its bound is :data:`BOUND`. The bound
   itself is never changed: the binary under test is the one that ships;
4. asks for an ordinary ``systemctl reboot``, and in the powered-off row for an
   ordinary ``systemctl poweroff``. At the reboot systemctl asks logind to reboot
   by kexec, which logind does when a kernel is loaded, so with nothing in the
   way the decoy's shutdown kexecs the image the entry left.

The watch does every step after ``activate``'s start by itself: the entry
kills the operator's shells, perhaps the test driver's with them, and the
host reads the watch's marks on the console (:func:`read_marks`,
:func:`marks`). Then:

- **restarted** and **powered-off**: the unit must power the decoy off within
  :data:`UNIT_OFF` seconds of the call. The console must never show the
  decoy's hold, which comes right before a kexec, so neither the image nor the
  hidden system starts. Both rows are judged by ``verdict.judge_power_off``,
  and what the decoy wrote from the cut on must be a part of what an ordinary
  power-off of the same decoy wrote in a boot of its own
  (:func:`flow._ordinary_off`);
- **expired**: at the decoy's hold the window turns ``strict``. nails-init must
  stop with :data:`STALE` before the hidden system, and QEMU must end in
  ``guest-shutdown`` with no byte written on any drive in the strict phase, the
  hidden data area included. ``activate`` carries no serial console, so
  nails-init's stop line goes to the hidden kernel's screen, which has no
  display here: the host reads it from the guest's memory once QEMU pauses at
  the power-off (:mod:`screen`);
- **within**, the control: the same restart without the move. The hidden
  system must arrive, take a liveness write and a canary and power off, with
  nothing written outside the hidden data area.

The last two are judged by ``verdict.judge`` with ``rebooted``: what the decoy
wrote from the cut to the hold, ``activate``'s run up to the kill and an
ordinary restart of the decoy, is not judged. A row also fails when a token,
which only the volumes' plaintext holds, is on any drive.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum

#: The watch's marks on the console. Each mark's own line has digits after
#: the words, where the command line that writes it, which systemd may log,
#: has a variable.
KILLED = "kexec-flow: killed both"
ALIVE = "kexec-flow: alive"
CLOCK = "kexec-flow: clock"
KILLED_LINE = re.compile(re.escape(KILLED) + r" (\d+) (\S+) (\S+) (\d+)")
ALIVE_LINE = re.compile(re.escape(ALIVE) + r" (\d+)")
CLOCK_LINE = re.compile(re.escape(CLOCK) + r" (\d+) (\d+)")
#: nails-init's line of a stop, up to its number.
STOP = "nails-init: stop "
#: How far the expired row moves the clocks, and nails-init's bound
#: (``nails-init/src/clock.rs``), which the move must pass.
MOVE = 1200
BOUND = 900
#: How long the watch waits after the kill: past the guard's thirty seconds
#: (``ARM_WITHIN`` in ``nails-enter/src/guard.rs``).
AFTER_KILL = 35
#: The command line of the first unit's program, for ``pgrep -x -f``.
UNIT = "copy let-go .*"
#: Seconds from the second mark to the unit's power-off: the decoy's services
#: stop first, and the unit's own stop may take twenty.
UNIT_OFF = 60
#: nails-init's stop for a stale image.
STALE = "23"
#: Seconds from the release at the hold to the hidden kernel's power-off.
POWER_OFF = 300


class Row(Enum):
    """The cell's rows, in order."""

    #: The unit lives: the restart ends in its power-off.
    RESTARTED = "restarted"
    #: The unit lives: so does a power-off that is not the entry's.
    POWERED_OFF = "powered-off"
    #: The unit's program killed too, and the hardware clock past the bound.
    EXPIRED = "expired"
    #: The unit's program killed too, and the clock left alone.
    WITHIN = "within"

    @property
    def boots(self) -> bool:
        """Whether the restart boots the image."""
        return self in (Row.EXPIRED, Row.WITHIN)


@dataclass(frozen=True)
class Marks:
    """What the watch marked on the console, ``None`` for a mark it did not
    write."""

    #: ``kexec_loaded``, systemd's state, the processes left in the scope and
    #: the unit's programs that still run, right after the kill.
    killed: tuple[str, str, str, str] | None
    #: ``kexec_loaded`` once the guard's thirty seconds were over.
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
        (killed[1], killed[2], killed[3], killed[4]) if killed else None,
        alive[1] if alive else None,
        (int(clock[1]), int(clock[2])) if clock else None,
    )


def marks(found: Marks, row: Row) -> list[str]:
    """The failures of ``row``'s marks: the kill must come after the load
    (``kexec_loaded`` 1) and before the reboot call (not ``stopping``), and
    leave no process of the scope; the unit's program must live on in the
    rows that boot no image and be gone in the others; the image must still be loaded
    once the guard's thirty seconds are over; in the expired row the hardware
    clock must have moved past the bound, and in the others not at all."""
    failures = []
    if found.killed is None:
        failures.append("the watch did not mark the kill")
    else:
        loaded, state, left, units = found.killed
        if loaded != "1" or state == "stopping":
            failures.append(
                "the kill came before the load or after the reboot call: "
                f"kexec_loaded {loaded}, systemd {state}"
            )
        if left not in ("0", "gone"):
            failures.append(f"the kill left {left} processes of activate's scope")
        if units != ("0" if row.boots else "1"):
            failures.append(f"{units} programs of the first unit ran after the kill")
    if found.alive != "1":
        failures.append(
            f"once the guard's thirty seconds were over kexec_loaded read {found.alive}"
        )
    if row is Row.EXPIRED:
        moved = None if found.clock is None else found.clock[1] - found.clock[0]
        if moved is None or moved < MOVE:
            failures.append(f"the hardware clock did not move past the bound: {moved}")
    elif found.clock is not None:
        failures.append(f"the {row.value} row moved the hardware clock: {found.clock}")
    return failures


def watch(row: Row) -> str:
    """The watch's script for ``row`` (the module's steps), for a unit the
    shutdown does not stop."""
    steps = [
        "until pid=$(pgrep -o -x -f 'copy guard'); do sleep 0.01; done",
        'read -r group < "/proc/$pid/cgroup"',
        'group="/sys/fs/cgroup${group#0::}"',
        f"until unit=$(pgrep -o -x -f '{UNIT}'); do :; done",
        'until read -r loaded < /sys/kernel/kexec_loaded && [ "$loaded" = 1 ]; '
        "do :; done",
        'echo 1 > "$group/cgroup.kill"',
        *(['kill -KILL "$unit"'] if row.boots else []),
        "read -r loaded < /sys/kernel/kexec_loaded",
        "state=$(systemctl is-system-running 2>/dev/null)",
        "sleep 0.5",
        'left=$(wc -l < "$group/cgroup.procs" 2>/dev/null) || left=gone',
        f"units=$(pgrep -c -x -f '{UNIT}')",
        f'echo "{KILLED} $loaded ${{state:-none}} $left $units" > /dev/ttyS0',
        f"sleep {AFTER_KILL}",
        "read -r loaded < /sys/kernel/kexec_loaded",
        f'echo "{ALIVE} $loaded" > /dev/ttyS0',
    ]
    if row is Row.EXPIRED:
        steps += [
            "systemctl stop systemd-timesyncd.service",
            "read -r before < /sys/class/rtc/rtc0/since_epoch",
            f'date -u -s "@$((before + {MOVE}))" > /dev/null',
            "hwclock --systohc --utc --noadjfile",
            "read -r after < /sys/class/rtc/rtc0/since_epoch",
            f'echo "{CLOCK} $before $after" > /dev/ttyS0',
        ]
    steps.append(f"systemctl {'poweroff' if row is Row.POWERED_OFF else 'reboot'}")
    return "; ".join(steps)
