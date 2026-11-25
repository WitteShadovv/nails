"""Follow a whole-root session across its switches, for the NixOS test driver.

``nails activate`` ends by enqueueing ``soft-reboot.target``: PID 1 stops every
userspace process (the driver's backdoor shell included), switches root and
starts a fresh userspace, which starts the backdoor again. The driver's
``wait_for_console_text`` reads one queued console line per second and a
soft-reboot prints a few hundred, so these helpers poll the driver's full
console log instead (appended directly by its reader thread), fail at once if
the new userspace lands in emergency mode or PID 1 freezes, if the trigger
failed without enqueueing the switch or if QEMU exits, and reconnect when the
new backdoor announces itself. This is the mechanism the soft-reboot spike
(now ``soft-reboot-mechanics``) proved.

A hidden session never goes back to the decoy: ``nails deactivate``, ``nails
emergency``, the watcher's automatic emergency and the window's Emergency
power the machine off, and so does the transition step when an entry fails.
:func:`follow_power_off` follows such an ending until the kernel said it
powered off, and fails as soon as a new userspace comes up instead;
:func:`boot_decoy` then starts the machine again and waits for the decoy's
cold boot. A switch or a power-off that never ends is reported with what PID 1
waits on and the SysRq dumps (:mod:`nails_e2e.stall`).
"""

from __future__ import annotations

import re
import shlex
import signal
import time
from collections.abc import Callable
from typing import Any, Protocol, TypedDict

from . import blockwrites, stall

#: Console lines that mean the new userspace will never start the backdoor.
STUCK_MARKERS = (
    "Reached target Emergency Mode",
    "Started Emergency Shell",
    "Reached target Rescue Mode",
    "Freezing execution",
    "Switch root target contains no usable init",
)

#: The new backdoor's announcement on the console.
BACKDOOR_MARKER = "connecting to host"

#: Where the kernel's own message starts on a console line: its timestamp.
_KERNEL_MESSAGE = re.compile(r"\[ *\d+\.\d+\] ")

#: Written to the serial console when the trigger returns, with its exit
#: status and, when that is not 0, the service manager's state.
TRIGGER_EXIT_MARKER = "nails-trigger-exit="

#: The states ``systemctl is-system-running`` reports.
SYSTEM_STATES = frozenset(
    {
        "initializing",
        "starting",
        "running",
        "degraded",
        "maintenance",
        "stopping",
        "offline",
        "unknown",
    }
)

#: The report after the marker: the status, then a space and the state.
_REPORT = re.compile(r"(\d+)(?: ([a-z]+))?")

#: The serial console, the one console the test driver records (the backdoor
#: writes its stderr there). The VM tests boot x86_64 guests only, whose first
#: serial port this is. /dev/console is no substitute: it is the last
#: ``console=`` on the kernel command line, which the NixOS test VMs set to
#: tty0, a screen nothing reads.
SERIAL_CONSOLE = "/dev/ttyS0"

#: Where the hidden root's upper lives with the suite's hidden volume.
DEFAULT_UPPER = "/mnt/data/root/upper"


class Machine(Protocol):
    """The slice of the driver's machine object these helpers use."""

    connected: bool
    full_console_log: list[str]
    process: Any
    qmp_client: Any

    def succeed(self, *commands: str, timeout: int | None = None) -> str: ...

    def execute(
        self,
        command: str,
        check_return: bool = True,
        check_output: bool = True,
        timeout: int | None = 900,
    ) -> tuple[int, str]: ...

    def connect(self) -> None: ...

    def log(self, msg: str) -> None: ...

    def wait_for_unit(
        self, unit: str, user: str | None = None, timeout: int = 900
    ) -> Any: ...

    def wait_for_shutdown(self) -> None: ...

    def start(self) -> None: ...

    def get_console_log(self) -> str: ...


class Timings(TypedDict):
    """In-guest timings of one soft-reboot, from PID 1's own timestamps."""

    label: str
    shutdown_phase: float | None
    startup_phase: float | None
    grey_out: float | None
    trigger_to_backdoor: float
    trigger_to_settled: float


class PowerOffTimings(TypedDict):
    """Host-side timing of one ending that powered the machine off: the guest
    has no clock left to read once it is off."""

    label: str
    trigger_to_off: float


class _ReconnectTimeout(Exception):
    pass


def _alarm(_signum: int, _frame: object) -> None:
    raise _ReconnectTimeout()


def guest_uptime(machine: Machine) -> float:
    """The guest's uptime in seconds."""
    return float(machine.succeed("cut -d' ' -f1 /proc/uptime").strip())


def stuck_lines(lines: list[str]) -> list[str]:
    """The console lines that show a userspace that will never come up."""
    return [line for line in lines if any(marker in line for marker in STUCK_MARKERS)]


def uncut_lines(lines: list[str]) -> list[str]:
    """The console lines with every line a kernel message cut put together again.

    The kernel writes its own lines to the serial port between the pieces of a
    line that a process sends there: the line's start, then the kernel's line,
    then the rest of the line on the next one, after any further kernel lines.
    Each kernel line stays a line of its own, so no text is lost, and a line
    whose rest has not arrived yet ends the list as it is.
    """
    uncut: list[str] = []
    start = ""
    for line in lines:
        if start and _KERNEL_MESSAGE.match(line):
            uncut.append(line)
            continue
        line = start + line
        cut = _KERNEL_MESSAGE.search(line, 1)
        if cut is None:
            start = ""
            uncut.append(line)
        else:
            start = line[: cut.start()]
            uncut.append(line[cut.start() :])
    if start:
        uncut.append(start)
    return uncut


def backdoor_announced(lines: list[str]) -> bool:
    """Whether the new backdoor announced itself in ``lines``, also where a
    kernel message cut its announcement in two (:func:`uncut_lines`)."""
    return any(BACKDOOR_MARKER in line for line in uncut_lines(lines))


def trigger_failure(lines: list[str]) -> str | None:
    """Why the trigger will never switch, from the report it left on the console.

    A trigger that exits non-zero while the system is not stopping (an
    activation refused or rolled back) never soft-reboots. A non-zero exit
    with the switch already enqueued is no failure: an activation with
    warnings exits 9, an emergency that left mounts behind 7, and the
    switch's own stop may end a trigger before it returns.

    Only a whole report counts. The kernel writes its own lines to the serial
    port between the pieces of a line that a process sends there, so a report
    can arrive cut in two, its status or its state broken off by a kernel
    line: such a line, like the report's own command line, decides nothing.
    """
    for line in lines:
        _, marker, report = line.partition(TRIGGER_EXIT_MARKER)
        if not marker:
            continue
        report = report.rstrip()
        whole = _REPORT.match(report)
        if whole is None:
            continue
        status, state = whole.group(1), whole.group(2)
        if state is None and whole.end() != len(report):
            continue  # cut off after the status
        if state is not None and state not in SYSTEM_STATES:
            continue  # the state cut short
        if status != "0" and state != "stopping":
            seen = state or "in an unknown state"
            return f"exit status {status} while the system was {seen}"
    return None


def parse_pid1_timestamps(text: str) -> dict[str, float]:
    """``systemctl show`` output of monotonic timestamps, in seconds."""
    values: dict[str, float] = {}
    for line in text.splitlines():
        key, _, value = line.partition("=")
        if value.strip().isdigit():
            values[key] = int(value.strip()) / 1e6
    return values


def _start_trigger(machine: Machine, trigger: str) -> None:
    """Run ``trigger`` in the background, with its output discarded and its
    exit status on the serial console.

    The status goes there with the system's state when it is not 0: a
    trigger that fails while nothing is stopping never switches, and a wait
    that reads it (:func:`trigger_failure`) stops at once instead of running
    out its deadline. The driver runs every command under `set -euo
    pipefail`. The trigger keeps it; the subshell around it turns errexit
    off, or a failed trigger would end it before it reports.
    """
    machine.execute(
        f"(set +e; (set -e; {trigger}) </dev/null >/dev/null 2>&1; status=$?; "
        'state=; [ "$status" = 0 ] || '
        "state=$(systemctl is-system-running 2>/dev/null); "
        f'echo "{TRIGGER_EXIT_MARKER}$status $state" > {SERIAL_CONSOLE}) &',
        check_return=False,
        check_output=False,
    )


def follow_soft_reboot(
    machine: Machine,
    trigger: str,
    label: str,
    deadline_s: float = 600.0,
    start: Callable[[], None] | None = None,
) -> Timings:
    """Run ``trigger`` (a shell command that enqueues a soft-reboot) and follow
    the switch until the new userspace's backdoor is connected and settled.

    The trigger runs in the background with its output discarded: the backdoor
    that runs it dies with the old userspace. Callers that need the command's
    output redirect it themselves to a place that survives (the hidden volume)
    or copy it to :data:`SERIAL_CONSOLE`. When the trigger returns, its exit
    status lands on the serial console, and a failure while nothing is
    stopping fails the wait at once (:func:`trigger_failure`), as does a
    machine that powers off or reboots instead, which ends QEMU. The new
    backdoor's announcement counts where a kernel line cut it in two as well
    (:func:`backdoor_announced`). ``start``, when
    given, starts the soft-reboot instead (for example typed keystrokes on a
    tty) and ``trigger`` is only logged; a typed command reports its own
    failure the same way.
    """
    trigger_uptime = guest_uptime(machine)
    # The block-write oracle's window opens before the trigger, and the mark
    # unit's hold line in the new userspace cuts it (nails_e2e.blockwrites).
    # A plain soft-reboot of the decoy is the oracle's control for the switch
    # phase.
    opened_here = blockwrites.before_switch(
        machine, label, control=blockwrites.is_control(trigger)
    )
    cut_at: int | None = None
    marker_at: float | None = None
    console_index = len(machine.full_console_log)
    if start is None:
        _start_trigger(machine, trigger)
    else:
        machine.log(f"{label}: starting: {trigger}")
        start()
    machine.connected = False
    deadline = time.monotonic() + deadline_s
    while True:
        lines = machine.full_console_log[console_index:]
        if cut_at is None and blockwrites.watching(machine):
            hold, _ = blockwrites.hold_and_release(lines)
            if hold is not None:
                cut_at = blockwrites.at_hold(
                    machine, opened_here, since=console_index + hold
                )
        if blockwrites.paused_at_shutdown(machine):
            blockwrites.finish_power_off(machine)
        stuck = stuck_lines(lines)
        if stuck:
            causes = [
                line
                for line in lines
                if any(
                    k in line
                    for k in (
                        "Timed out",
                        "timed out",
                        "Dependency failed",
                        "Failed to",
                    )
                )
            ]
            machine.log(f"{label}: causes on the console:\n" + "\n".join(causes[-60:]))
            machine.log(f"{label}: last console lines:\n" + "\n".join(lines[-150:]))
            raise AssertionError(f"{label}: the new userspace is stuck: {stuck[0]}")
        failed = trigger_failure(lines)
        if failed is not None:
            machine.log(f"{label}: last console lines:\n" + "\n".join(lines[-150:]))
            raise AssertionError(
                f"{label}: the trigger failed ({failed}) and never soft-rebooted"
            )
        if backdoor_announced(lines):
            # The mark unit's hold line can come after it (nails_e2e.blockwrites).
            marker_at = time.monotonic() if marker_at is None else marker_at
            if not blockwrites.hold_pending(machine, cut_at, marker_at):
                break
        # A power-off, a full reboot or a kernel panic instead of the switch
        # ends QEMU (the suite starts every machine with the driver's
        # -no-reboot): no backdoor will come, and the stall report needs a
        # running machine.
        exited = machine.process.poll() if machine.process is not None else None
        if exited is not None:
            machine.log(f"{label}: last console lines:\n" + "\n".join(lines[-150:]))
            machine.wait_for_shutdown()
            raise AssertionError(
                f"{label}: QEMU exited (status {exited}) before the new userspace "
                "came up"
            )
        if time.monotonic() > deadline:
            machine.log(f"{label}: last console lines:\n" + "\n".join(lines[-150:]))
            why = stall.report(machine, label)
            raise AssertionError(
                f"{label}: no backdoor {deadline_s:.0f} s after the soft-reboot ({why})"
            )
        time.sleep(
            0.1 if blockwrites.watching(machine) else 0.5
        )  # sync-lint: allow sleep -- polls the console log under the deadline above
    previous = signal.signal(signal.SIGALRM, _alarm)
    signal.alarm(120)
    try:
        machine.connect()
    except _ReconnectTimeout:
        raise AssertionError(
            f"{label}: the backdoor announced itself but never connected"
        ) from None
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
    backdoor = guest_uptime(machine)
    machine.wait_for_unit("multi-user.target")
    machine.execute("timeout 300 systemctl is-system-running --wait || true")
    settled = guest_uptime(machine)
    values = parse_pid1_timestamps(
        machine.succeed(
            "systemctl show -p ShutdownStartTimestampMonotonic "
            "-p UserspaceTimestampMonotonic -p FinishTimestampMonotonic"
        )
    )
    shutdown = values.get("ShutdownStartTimestampMonotonic", 0.0)
    userspace = values.get("UserspaceTimestampMonotonic", 0.0)
    finish = values.get("FinishTimestampMonotonic", 0.0)
    timings: Timings = {
        "label": label,
        "shutdown_phase": userspace - shutdown if shutdown and userspace else None,
        "startup_phase": finish - userspace if finish and userspace else None,
        "grey_out": finish - shutdown if finish and shutdown else None,
        "trigger_to_backdoor": backdoor - trigger_uptime,
        "trigger_to_settled": settled - trigger_uptime,
    }
    machine.log(f"TIMING: {timings}")
    if blockwrites.watching(machine):
        _, release = blockwrites.hold_and_release(
            machine.full_console_log[console_index:]
        )
        blockwrites.after_switch(
            machine,
            label,
            opened_here,
            cut_at,
            None if release is None else console_index + release,
            hidden=root_fstype(machine) == "overlay",
            since=console_index,
        )
    return timings


def root_fstype(machine: Machine) -> str:
    """The filesystem type of ``/``."""
    return machine.succeed("findmnt -no FSTYPE /").strip()


def assert_hidden_root(machine: Machine, upper: str = DEFAULT_UPPER) -> None:
    """``/`` is the root overlay with its upper on the hidden volume."""
    options = machine.succeed("findmnt -no FSTYPE,OPTIONS /").strip()
    assert options.startswith("overlay"), f"/ is not an overlay: {options}"
    assert f"upperdir={upper}" in options, f"/ is not the hidden root: {options}"


def leftover_overlays(findmnt_lines: str) -> list[str]:
    """The overlays in ``findmnt -ln -t overlay -o TARGET,OPTIONS`` output that
    are not the VM's own Nix store. The store is an overlay with its upper in
    ``/nix/.rw-store``; the VM's initrd mounts it twice, so it may be stacked.
    The initrd mounts it before the switch to the real root, so the kernel
    may report the layer paths with the initrd's ``/sysroot`` prefix."""
    leftover = []
    for line in findmnt_lines.splitlines():
        target, _, options = line.strip().partition(" ")
        options = options.strip()
        if target == "/nix/store" and (
            "upperdir=/nix/.rw-store/" in options
            or "upperdir=/sysroot/nix/.rw-store/" in options
        ):
            continue
        if line.strip():
            leftover.append(line.strip())
    return leftover


def assert_decoy_root(machine: Machine) -> None:
    """``/`` is the plain decoy root, with no next root, no overlay but the
    VM's store and no mount that reaches into a hidden layer."""
    fstype = root_fstype(machine)
    assert fstype != "overlay", "/ is still an overlay"
    machine.succeed("! grep -q ' /run/nextroot' /proc/self/mountinfo")
    overlays = machine.succeed("findmnt -ln -t overlay -o TARGET,OPTIONS || true")
    leftover = leftover_overlays(overlays)
    assert not leftover, f"overlay mounts left on the decoy: {leftover}"
    # No overlay layered on a hidden upper, no bind the session carried, and
    # nothing in the runtime directory. (A test may mount its own scratch
    # filesystem on the hidden volume; that is not a session leftover.)
    machine.succeed(
        "! grep -qE "
        "'dir=[^ ,]*/root/(upper|work|mounts)|/root/decoy/|/overlay-runtime/' "
        "/proc/self/mountinfo"
    )


def run_entries(machine: Machine) -> set[str]:
    """``/run`` two levels deep, the way the scrub's snapshot sees it."""
    out = machine.succeed(
        "find /run -xdev -mindepth 1 -maxdepth 2 \\( -path /run/udev "
        "-o -path /run/credentials -o -path /run/nextroot \\) -prune -o -print"
    )
    return set(out.splitlines())


def wall_clock(machine: Machine) -> str:
    """The guest's wall clock in seconds since the epoch."""
    return machine.succeed("date +%s").strip()


def carried_run_residue(
    machine: Machine, before: set[str], since_wall: str
) -> list[str]:
    """``/run`` entries two levels deep that were carried over a soft-reboot
    (inode change time before ``since_wall``) but were not there before
    entering: what the hidden session left behind, ``/run/nextroot`` among
    it when the decoy's start did not remove it. Sockets are carried by design
    and never listed."""
    carried = set(
        machine.succeed(
            "find /run -xdev -mindepth 1 -maxdepth 2 \\( -path /run/udev "
            "-o -path /run/credentials \\) -prune "
            f"-o ! -type s ! -newerct @{shlex.quote(since_wall)} -print"
        ).splitlines()
    )
    return sorted(carried - before)


def backend_open(machine: Machine, name: str = "data") -> bool:
    """Whether the device-mapper device ``name`` exists."""
    rc, _ = machine.execute(f"test -e /dev/mapper/{shlex.quote(name)}")
    return rc == 0


#: What the kernel prints on the console right before it cuts the power
#: (``kernel_power_off``, after it stopped the threads that print its log, so
#: the line goes out before the machine does). A reboot prints
#: :data:`RESTART_MARKER` instead and a panic :data:`PANIC_MARKER`. The suite
#: starts every machine with the driver's ``-no-reboot``, so QEMU exits on all
#: three alike, and only these lines tell a power-off from the others.
POWER_DOWN_MARKER = "reboot: Power down"

#: What the kernel prints right before it resets the machine.
RESTART_MARKER = "reboot: Restarting system"

#: What the kernel prints when it panics.
PANIC_MARKER = "Kernel panic"


def wait_for_real_power_off(machine: Machine, timeout: float = 300.0) -> None:
    """Wait, bounded, for the VM to stop as :func:`wait_for_power_off` does,
    and prove that it powered off: the kernel said so on the console of this
    boot, and it did not reboot or panic. Under ``-no-reboot`` QEMU exits on a
    reboot and on a panic too, which :func:`wait_for_power_off` alone passes."""
    wait_for_power_off(machine, timeout)
    # The driver's reader thread may still hold the last lines QEMU wrote:
    # it ends with QEMU's output, so wait for it, bounded.
    reader = getattr(machine, "serial_thread", None)
    if reader is not None:
        reader.join(timeout=30)
    console = machine.get_console_log()
    if PANIC_MARKER in console:
        cause = "the kernel panicked"
    elif RESTART_MARKER in console:
        cause = "the machine rebooted"
    elif POWER_DOWN_MARKER in console:
        return
    else:
        cause = "the kernel never said it powered off"
    tail = "\n".join(console.splitlines()[-100:])
    raise AssertionError(f"QEMU exited, but not from a power-off: {cause}\n{tail}")


def wait_for_power_off(machine: Machine, timeout: float = 300.0) -> None:
    """Wait, bounded, for the VM to power off after a power-off was enqueued
    (the driver's ``wait_for_shutdown`` has no deadline), then reset the
    driver's state so the machine can be started again."""
    import subprocess

    machine.connected = False
    if machine.process is not None:
        try:
            # While the block-write oracle watches, QEMU pauses at the
            # power-off until the oracle has read its window.
            if blockwrites.watching(machine):
                if not blockwrites.wait_for_exit(machine, timeout):
                    raise subprocess.TimeoutExpired("qemu", timeout)
            else:
                machine.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            tail = "\n".join(machine.get_console_log().splitlines()[-100:])
            why = stall.report(machine, "power-off")
            raise AssertionError(
                f"the VM did not power off within {timeout:.0f} s ({why})\n{tail}"
            ) from None
    machine.wait_for_shutdown()


def follow_power_off(
    machine: Machine,
    trigger: str | None,
    label: str,
    deadline_s: float = 600.0,
    console_index: int | None = None,
) -> PowerOffTimings:
    """Run ``trigger`` (a shell command that ends the hidden session, or
    enqueues a switch that is to power off) and follow the machine until it
    powers off: QEMU exits and the kernel said it powered off, as
    :func:`wait_for_real_power_off` proves.

    The trigger runs as :func:`follow_soft_reboot` runs it. ``trigger=None``
    waits for an ending something else starts (the watcher's automatic
    emergency, a key typed in the window); ``console_index`` then names where
    in the console log to start looking, so an ending that began before the
    call is not missed. The wait fails at once when a new userspace's backdoor
    announces itself (the machine switched or rebooted instead), when the new
    userspace is stuck, and when the trigger failed without enqueueing
    anything. A machine that neither powers off nor switches within
    ``deadline_s`` is reported with what PID 1 waits on. Returns the host-side
    time from the trigger to QEMU's exit.
    """
    if console_index is None:
        console_index = len(machine.full_console_log)
    started = time.monotonic()
    if trigger is not None:
        _start_trigger(machine, trigger)
    machine.connected = False
    deadline = started + deadline_s
    while True:
        lines = machine.full_console_log[console_index:]
        failed = trigger_failure(lines)
        if failed is not None:
            machine.log(f"{label}: last console lines:\n" + "\n".join(lines[-150:]))
            raise AssertionError(
                f"{label}: the trigger failed ({failed}) and never powered off"
            )
        came_up = backdoor_announced(lines)
        stuck = stuck_lines(lines)
        if came_up or stuck:
            machine.log(f"{label}: last console lines:\n" + "\n".join(lines[-150:]))
            what = f"the new userspace is stuck: {stuck[0]}" if stuck else "it switched"
            raise AssertionError(f"{label}: the machine did not power off: {what}")
        if blockwrites.paused_at_shutdown(machine):
            blockwrites.finish_power_off(machine)
        exited = machine.process.poll() if machine.process is not None else None
        if exited is not None:
            break
        if time.monotonic() > deadline:
            machine.log(f"{label}: last console lines:\n" + "\n".join(lines[-150:]))
            why = stall.report(machine, label)
            raise AssertionError(
                f"{label}: neither a power-off nor a switch {deadline_s:.0f} s after "
                f"the trigger ({why})"
            )
        time.sleep(
            0.5
        )  # sync-lint: allow sleep -- polls the console log under the deadline above
    off = time.monotonic()
    wait_for_real_power_off(machine, timeout=30)
    timings: PowerOffTimings = {"label": label, "trigger_to_off": off - started}
    machine.log(f"TIMING: {timings}")
    return timings


def boot_decoy(machine: Machine) -> None:
    """Start the machine again after a power-off and wait for the decoy's cold
    boot: the plain decoy root (:func:`assert_decoy_root`), the hidden mapping
    closed and no NAILS runtime directory. The hidden volume stays closed, as
    after any boot: a test that goes on opens it again as its setup does."""
    machine.start()
    machine.wait_for_unit("multi-user.target")
    assert_decoy_root(machine)
    assert not backend_open(machine), "the hidden mapping is open after a cold boot"
    machine.succeed("test ! -e /run/overlay-runtime")
