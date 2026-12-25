"""A guest's serial console as text that reads whole.

The kernel prints on the same serial line as the guest's programs, and a
program's line may still be on its way when the kernel's next message starts:
the message then lands inside the line. A program that powers the machine off
right after its last line meets this most, since the kernel announces the
power-off at once. nails-init's stop then reads ``nails-init: stop``, the
kernel's message, and `` 23`` on the next line.

So a line is looked for in the console only once the guest is off, or stopped
at its panic, and there with :func:`unspliced`. A wait for the line itself
would never end.
"""

from __future__ import annotations

import re
import time
from typing import Any

#: A kernel message that starts inside another line, by its time stamp. The
#: newest kernel's console printer can be taken over in the middle of a
#: message too (by the power-off's own lines, say), so the line it lands in
#: may be the kernel's.
SPLICED = re.compile(r"(?<=[^\n])\[ *\d+\.\d{6}\] ")
#: The kernel's last word before the machine is off, starts again or hangs. It
#: prints it at every log level.
LAST = re.compile(
    r"reboot: (Power down|Restarting system|System halted)|Kernel panic - not syncing"
    r"|sysrq: Resetting"
)
#: How long that word may take to reach the driver, and the wait between two
#: looks, in seconds.
LAST_WAIT = 20.0
PAUSE = 0.2


class CutError(Exception):
    """The console lacks its end, so nothing can be said to be absent."""


def cut(console: str) -> list[str]:
    """The failure of a check that something is absent from ``console``, when
    the kernel's last word is not there: what the check looks for may only be
    missing too.

    The word proves this for the kernel's own lines alone, which it prints in
    order, those a program wrote to ``/dev/kmsg`` among them. The line of a
    program that writes to the serial port waits in a buffer, and what is still
    there when the machine goes off is lost: a console can hold the kernel's
    last word and then end in the middle of a program's line. So a check for a
    program's line also needs a line of the kernel's log that shows that the
    program did not come to write its own."""
    if LAST.search(console):
        return []
    return [
        "the console lacks the kernel's last word, so what it does not show "
        "may only be missing"
    ]


def unspliced(console: str) -> str:
    """``console`` with every line that kernel messages split joined again,
    and each of those messages on a line of its own after it. Nothing is left
    out, so what the console must not show is found here as well."""
    lines: list[str] = []
    begun = ""
    messages: list[str] = []
    for line in console.split("\n"):
        line = begun + line
        if message := SPLICED.search(line):
            begun = line[: message.start()]
            messages.append(line[message.start() :])
            continue
        lines += [line, *messages]
        begun, messages = "", []
    if messages:
        lines += [begun, *messages]
    return "\n".join(lines)


def after_power_off(machine: Any, start: int = 0, *, whole: bool = False) -> str:
    """The console from its character ``start`` on, :func:`unspliced`, once
    the guest's last lines reached the driver: the kernel's own last word is
    there, or :data:`LAST_WAIT` seconds have passed without it. On a busy host
    the lines can come more than a second after the power-off. The wait is the
    host's: the guest is off, so a guest command would hang.

    A caller that fails on what it finds asks for the ``whole`` console: it
    raises :class:`CutError` when that word never came."""

    def read() -> str:
        return unspliced(str(machine.get_console_log())[start:])

    for _ in range(round(LAST_WAIT / PAUSE)):
        if LAST.search(read()):
            break
        time.sleep(PAUSE)
    else:
        machine.log(
            f"kexec console: no last word of the kernel within {LAST_WAIT:.0f} s, "
            "so the lines before it may be missing too"
        )
    time.sleep(PAUSE)
    text = read()
    if whole and (missing := cut(text)):
        raise CutError(missing[0])
    return text
