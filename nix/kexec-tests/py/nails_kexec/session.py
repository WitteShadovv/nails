"""The session cell's shutdown: how long it took, and what the decoy's journal
said about the operator's login session, from the decoy's serial console.

The session cell runs the entry, and the control's ``systemctl kexec``, from
an interactive shell of an ssh login to the decoy itself, as an operator
would. The decoy keeps its journal in RAM, since the entry refuses a
persistent one, and its journald forwards every record to the serial
console (the test instrumentation's ``ForwardToConsole``), one whole line
per write. From the cut on, the cell keeps the kernel's own lines off the
console (``dmesg -n 1``): a kernel line splits a journal line wherever it
lands. The ssh client writes the login's output there too, and a prompt,
which ends in no newline, starts the next journal line; the cell reads each
journal line from its time stamp. Three marks bound what the cell reads:

- ``down``, written to the console right after the cut to ``decoy-down``,
  before the command is typed: the start of the span;
- ``stopping``, written to the kernel log by a watch of ``systemctl
  is-system-running`` when it first answers ``stopping``, within a poll of
  50 ms and one ``systemctl`` call after logind takes the reboot;
- ``held``, written to the kernel log by the hold in the decoy's
  systemd-shutdown, its last userspace instant before the kexec, which then
  prints every mark of the kernel log, with the kernel's time stamps, on
  the console and holds.

From those it judges each run:

1. the time from ``stopping`` to ``held`` stays under :data:`BOUND`, in the
   control and in the entry;
2. no line from ``down`` to the hold says that a session scope's stop timed
   out, failed with a timeout, or killed a process with SIGKILL;
3. every line of that span that names the session (``session-N.scope``,
   ``Session N``, ``session N``), with its numbers, time stamp and colours
   taken out, is one the control's span holds too, but those of
   :data:`KNOWN`;
4. each span holds logind's note of its run's reboot request, from a
   session scope (:data:`REQUESTED`), and the entry's also the SIGTERM the
   stop of that scope sends the guard (:data:`GUARD_TERM`). A span
   without them has nothing to judge: no session lines on the console, or
   no guard in the session, would pass the other rules, so they fail.

Every flow cell's entry, the session cell's among them, also times the
guard's budget (:func:`guard_to_reboot`). An unarmed guard stops at
its first look that begins thirty seconds or more after its start and sees no
shutdown, and with the kernel loaded it powers the decoy off, so
``activate`` must ask for the reboot well inside that: a
watch marks the guard's start (``guard``), and the time from there to
``stopping`` must stay under :data:`GUARD_BOUND`.

The entry of a flow cell that is no session cell runs in a scope of its
own, which the shutdown stops with a SIGTERM to the guard as the session
cell's login scope does, and is held to the same :data:`BOUND` from
``stopping`` to ``held`` (:func:`stopping_to_held`): a guard that does not
leave at that SIGTERM holds its scope's stop until systemd kills it, after
90 s.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

#: The marks, each a line ``kexec-flow: <name>``.
DOWN = "down"
STOPPING = "stopping"
HELD = "held"
#: The mark of the guard's start, ``kexec-flow: guard <start>
#: <uptime>``: written to the kernel log by a watch once it finds the guard
#: running, with the guard's start time from its ``stat`` (in clock ticks
#: since boot) and ``/proc/uptime``'s seconds when it looked. Both read the
#: boot clock, so their difference is how long the guard had run when the
#: mark was stamped, whenever the watch found it.
GUARD = "guard"
#: The clock ticks per second of a ``stat`` start time (the kernel's
#: USER_HZ, 100 on x86).
TICKS = 100

#: The longest time from the reboot call to the kexec, in seconds. A stock
#: ``systemctl kexec`` from the same login takes about a second in the cell
#: and a few seconds on hardware; 15 s leaves room for a loaded runner and
#: stays far under the 90 s that systemd waits for a unit's stop before it
#: kills what is left, which a session the guard held up waits out.
BOUND = 15.0

#: The longest time from the guard's start to the reboot call, in
#: seconds. An unarmed guard stops at its first look that begins thirty
#: seconds or more after its start (nails-enter's ``ARM_WITHIN``) and sees
#: no shutdown; a look that sees the shutdown arms it, early or late. With
#: the call within a sixth of that time, the shutdown has been under way
#: for twenty-five seconds or more when such a look begins, however long a
#: look in between takes (systemctl and busctl, each cut off at 3 s). The
#: flow cells take a fraction of a second.
GUARD_BOUND = 5.0

#: A line that names the session.
SESSION = re.compile(r"session-\d+\.scope|[Ss]ession \d+")
#: A line that says a session scope's stop timed out or killed with SIGKILL.
TIMED_OUT = re.compile(
    r"session-\d+\.scope: (.*timed out|.*SIGKILL|Failed with result 'timeout')"
)
#: A time stamp, ``[  12.345678]``.
STAMP = re.compile(r"\[\s*(\d+\.\d+)\]\s*")
#: A terminal colour or style sequence, which journald's console lines carry.
COLOUR = re.compile(r"\x1b\[[0-9;:]*[A-Za-z]")
#: A number with the unit that follows it: pids, session numbers, sizes,
#: CPU times.
NUMBER = re.compile(r"\d+(?:\.\d+)?[A-Za-z]*")
#: systemd's resource account of a stopped unit, whose numbers and fields
#: differ from run to run.
CONSUMED = re.compile(r"Consumed .*$")

#: The session lines the entry may hold that the control does not, each in
#: full, after :func:`normalize`, with why:
KNOWN = (
    # The entry asks logind for a power-off with busctl, which two units turn
    # into the kexec; the control's systemctl kexec asks for the kexec, and
    # logind names both what was asked for and the program that asked.
    re.compile(
        r"systemd-logind\[#\]: poweroff requested from client PID # \('busctl'\) "
        r"\(unit session-#\.scope\)\.\.\."
    ),
    # The entry kills the operator's interactive shell, so the ssh login
    # ends and logind abandons the session's scope while the entry's own
    # processes still run in it: the guard (exe, as it runs from
    # /proc/self/exe) and its systemctl or busctl, and, when the shutdown
    # comes before they end, activate (its copy in RAM, named by a
    # descriptor's number) and the busctl that asked for the reboot. systemd
    # logs each process the stop of an abandoned scope sends SIGTERM to. It
    # reads the scope's processes once and then signals them one by one, and
    # names one that ended and was reaped before its turn "n/a": the guard's
    # and activate's short-lived tools often do. A stock systemctl kexec
    # leaves the shell running, so its scope is never abandoned before the
    # stop. SIGTERM only: a SIGKILL is a stop that timed out.
    re.compile(
        r"systemd\[#\]: session-#\.scope: Killing process # "
        r"\((exe|systemctl|busctl|#|n/a)\) with signal SIGTERM\."
    ),
    # The entry's login ends before the shutdown, since the entry kills the
    # operator's shell, so logind always notes its logout. The control's
    # login ends in the shutdown, and logind notes it only when sshd releases
    # the session before PID 1 has begun to stop its scope: in most runs,
    # not in all.
    re.compile(
        r"systemd-logind\[#\]: Session # logged out\. Waiting for processes to exit\."
    ),
    # systemd logs a stopped unit's resource account only once it passes a
    # threshold (1 s of CPU, 64 MB of memory, 1 MB of disk I/O), else at debug
    # level, which PID 1 does not log. The entry's work in the session passes
    # it about every other run, the control's one command never.
    re.compile(r"systemd\[#\]: session-#\.scope: Consumed #"),
)


#: logind's note of a request to end, with what was asked for, the program that
#: asked and the session scope it asked from.
REQUESTED = re.compile(
    r"systemd-logind\[\d+\]: (?P<what>\w+) requested from client PID \d+ "
    r"\('(?P<program>[^']*)'\) \(unit (?P<scope>session-\d+\.scope)\)\.\.\."
)
#: What each run asks logind for, and the program it asks with.
CONTROL_ASKS = ("kexec", "systemctl")
ENTRY_ASKS = ("poweroff", "busctl")
#: PID 1's note of the SIGTERM the stop of the session scope ``{scope}``
#: sends the guard, which runs as ``exe``.
GUARD_TERM = r"systemd\[1\]: {scope}: Killing process \d+ \(exe\) with signal SIGTERM\."


class SessionError(Exception):
    """The console lacks a mark the judgment needs."""


def login_failures(seen: str, listed: str) -> list[str]:
    """The failures of the login, from what its shell wrote (``seen``:
    ``loginctl show-session`` of its own session, then its cgroup) and from
    ``loginctl list-sessions`` (``listed``): it must be a session logind
    holds, of sshd and of class user, whose scope holds the shell."""
    fields = dict(
        line.split("=", 1)
        for line in seen.splitlines()
        if "=" in line and "::" not in line
    )
    scope = fields.get("Scope", "")
    failures = []
    if fields.get("Service") != "sshd" or fields.get("Class") != "user":
        failures.append(f"the login is not an ssh login of class user: {fields}")
    if not re.fullmatch(r"session-\d+\.scope", scope):
        failures.append(f"the login has no session scope: {fields}")
    elif not any(line.endswith(f"/{scope}") for line in seen.splitlines()):
        failures.append(f"the login's shell is not in {scope}: {seen.strip()}")
    ident = fields.get("Id", "")
    if not ident or not any(
        line.split()[:1] == [ident] for line in listed.splitlines()
    ):
        failures.append(f"logind does not list the session {ident!r}: {listed.strip()}")
    return failures


def mark(name: str) -> str:
    """The text of the mark ``name``."""
    return f"kexec-flow: {name}"


def _stamped(lines: Sequence[str], name: str, start: int) -> float:
    """The kernel time of the mark ``name``, from the first line at or after
    ``start`` that holds it with its time stamp."""
    pattern = re.compile(STAMP.pattern + re.escape(mark(name)) + r"\s*$")
    for line in lines[start:]:
        found = pattern.search(line)
        if found is not None:
            return float(found.group(1))
    raise SessionError(f"no time-stamped {mark(name)!r} on the console")


def guard_to_reboot(lines: Sequence[str]) -> float:
    """Seconds from the guard's start to the reboot call, on the
    kernel log's clock, from a run's console ``lines``: from the guard's
    start, which its time-stamped mark (:data:`GUARD`) places that long
    before its stamp, to the time-stamped ``stopping``. ``stopping`` comes
    up to a poll of 50 ms and one ``systemctl`` call after logind took the
    call, so the time read errs long; the start is known to about 10 ms
    either way (both clock readings are cut to 10 ms ticks, and the mark is
    stamped a moment after the uptime is read)."""
    pattern = re.compile(
        STAMP.pattern + re.escape(mark(GUARD)) + r" (\d+) (\d+(?:\.\d+)?)\s*$"
    )
    found = next(filter(None, map(pattern.search, lines)), None)
    if found is None:
        raise SessionError(f"no time-stamped {mark(GUARD)!r} with its two times")
    stamp, ticks, uptime = float(found[1]), int(found[2]), float(found[3])
    ran = uptime - ticks / TICKS
    if ran < 0:
        raise SessionError(f"{found[0].strip()!r}: the guard starts after the look")
    stopping = _stamped(lines, STOPPING, 0)
    seconds = stopping - (stamp - ran)
    if seconds < 0:
        raise SessionError(f"{mark(STOPPING)!r} comes before the guard's start")
    return seconds


def stopping_to_held(lines: Sequence[str]) -> float:
    """Seconds from the reboot call to the hold, on the kernel log's clock,
    from a run's console ``lines``: from the first time-stamped ``stopping``
    to the first time-stamped ``held``, which the hold prints, wherever they
    stand. A run with no cut mark (a cell that is no session cell) is read
    whole."""
    stopping = _stamped(lines, STOPPING, 0)
    held = _stamped(lines, HELD, 0)
    if held < stopping:
        raise SessionError(f"{mark(HELD)!r} is stamped before {mark(STOPPING)!r}")
    return held - stopping


def judge_stop(seconds: float, bound: float = BOUND) -> list[str]:
    """The failure of the time from the reboot call to the hold."""
    if seconds > bound:
        return [
            f"the entry took {seconds:.1f} s from the reboot call to the hold, "
            f"over the {bound:.0f} s bound: a guard that does not leave at the "
            "shutdown's SIGTERM holds its scope's stop until systemd kills it"
        ]
    return []


def judge_guard(seconds: float, bound: float = GUARD_BOUND) -> list[str]:
    """The failure of the time from the guard's start to the reboot call."""
    if seconds > bound:
        return [
            f"the entry took {seconds:.2f} s from the guard's start to the "
            f"reboot call, over the {bound:.0f} s bound: the guard stops ten "
            "seconds after its start unless it sees the shutdown, and powers "
            "the decoy off with the kernel loaded"
        ]
    return []


def normalize(line: str) -> str:
    """``line`` without its colours, its first time stamp, its numbers and
    its resource account."""
    line = COLOUR.sub("", line)
    line = STAMP.sub("", line, count=1)
    line = CONSUMED.sub("Consumed #", line)
    return NUMBER.sub("#", line).strip()


@dataclass(frozen=True)
class Shutdown:
    """What one run's console shows of its shutdown."""

    #: Seconds from ``stopping`` to ``held``, by the kernel's clock.
    seconds: float
    #: The console lines from ``down`` up to the hold that name the session.
    session: tuple[str, ...]

    @property
    def timed_out(self) -> tuple[str, ...]:
        """The lines that say a session scope's stop timed out or killed
        with SIGKILL."""
        return tuple(line for line in self.session if TIMED_OUT.search(line))

    @property
    def normalized(self) -> frozenset[str]:
        return frozenset(normalize(line) for line in self.session)


def read(lines: Sequence[str], hold: str) -> Shutdown:
    """The shutdown a run's console ``lines`` show, the first line that
    holds ``hold`` after the ``down`` mark ending the span."""
    down = next(
        (at for at, line in enumerate(lines) if line.rstrip().endswith(mark(DOWN))),
        None,
    )
    if down is None:
        raise SessionError(f"no {mark(DOWN)!r} line on the console")
    end = next((at for at in range(down, len(lines)) if hold in lines[at]), None)
    if end is None:
        raise SessionError(f"no {hold!r} after the {mark(DOWN)!r} line")
    stopping = _stamped(lines, STOPPING, down)
    held = _stamped(lines, HELD, down)
    if held < stopping:
        raise SessionError(f"{mark(HELD)!r} is stamped before {mark(STOPPING)!r}")
    span = [record for line in lines[down + 1 : end] for record in _records(line)]
    session = tuple(line for line in span if SESSION.search(line))
    return Shutdown(held - stopping, session)


def _records(line: str) -> list[str]:
    """A console line without its colours, cut at its first time stamp: the
    shell's prompt, which ends in no newline, puts the next journal line on
    its own line, and is dropped. What stands before the stamp is kept as a
    line of its own when it names the session: a journal line that lost its
    stamp and its newline still counts."""
    line = COLOUR.sub("", line)
    stamp = STAMP.search(line)
    if stamp is None:
        return [line]
    before, record = line[: stamp.start()], line[stamp.start() :]
    return [before, record] if SESSION.search(before) else [record]


def lacking(shutdown: Shutdown, asks: tuple[str, str], guard: bool) -> list[str]:
    """What a run's span lacks of what each run must show: logind's note of
    the request ``asks`` names, and with ``guard`` the guard's
    SIGTERM in the stop of the session scope that request came from."""
    scopes = [
        found.group("scope")
        for found in map(REQUESTED.search, shutdown.session)
        if found is not None and (found["what"], found["program"]) == asks
    ]
    if not scopes:
        return [f"no note of logind's {asks[0]} request by {asks[1]}"]
    if not guard:
        return []
    terms = [re.compile(GUARD_TERM.format(scope=re.escape(scope))) for scope in scopes]
    if not any(term.search(line) for term in terms for line in shutdown.session):
        return [
            "no SIGTERM to the guard (exe) in the stop of "
            + ", ".join(sorted(set(scopes)))
        ]
    return []


def judge(control: Shutdown, entry: Shutdown, bound: float = BOUND) -> list[str]:
    """The failures of the entry's shutdown against the control's."""
    failures = []
    if control.seconds > bound:
        failures.append(
            f"the control took {control.seconds:.1f} s from the reboot to the "
            f"kexec, over the {bound:.0f} s bound: the bound does not hold here"
        )
    if entry.seconds > bound:
        failures.append(
            f"the entry took {entry.seconds:.1f} s from the reboot to the kexec, "
            f"over the {bound:.0f} s bound (the control took {control.seconds:.1f} s)"
        )
    failures += [
        f"the control's journal: {lack}"
        for lack in lacking(control, CONTROL_ASKS, guard=False)
    ]
    failures += [
        f"the entry's journal: {lack}"
        for lack in lacking(entry, ENTRY_ASKS, guard=True)
    ]
    failures += [f"the entry's journal: {line.strip()}" for line in entry.timed_out]
    extra = sorted(
        line
        for line in entry.normalized - control.normalized
        if not any(known.fullmatch(line) for known in KNOWN)
    )
    failures += [f"a session line the control lacks: {line}" for line in extra]
    return failures
