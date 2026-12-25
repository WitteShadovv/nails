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


def after_power_off(machine: Any, start: int = 0) -> str:
    """The console from its character ``start`` on, :func:`unspliced`, once
    the guest's last lines reached the driver. The wait is the host's: the
    guest is off, so a guest command would hang."""
    time.sleep(1)
    return unspliced(str(machine.get_console_log())[start:])
