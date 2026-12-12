"""The decoy's NVMe drive after its shutdown notification, from QEMU's trace.

At the kexec the decoy kernel's NVMe driver lets its drive go: it deletes
its queues and sets the shutdown notification (``CC.SHN``). When the drive
is not the hidden disk, the hidden kernel never binds it (``nvme`` is on its
module blacklist), so from that notification on the drive takes no admin
command and is never disabled (``CC.EN`` cleared): a drive that did would
record the session in its logs. QEMU's NVMe model traces each step, and
this module counts, after the trace's last shutdown notification:

- ``pci_nvme_admin_cmd``: one admin command;
- ``pci_nvme_mmio_stopped``: one controller disable.

The cell runs with ``-trace`` for those events. The entry must show the
notification and none of the two after it. The control run, whose stock
kexec boots the decoy's own kernel with its NVMe driver, must show admin
commands after it, so the trace and the drive are live.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

#: The QEMU trace events the count reads.
NOTIFIED = "pci_nvme_mmio_shutdown_set"
ADMIN = "pci_nvme_admin_cmd"
DISABLED = "pci_nvme_mmio_stopped"
EVENTS = (NOTIFIED, ADMIN, DISABLED)


@dataclass(frozen=True)
class After:
    """What the trace shows after the last shutdown notification."""

    #: Whether the trace shows a shutdown notification at all.
    notified: bool
    #: The admin commands after it.
    admin: int
    #: The controller disables after it.
    disabled: int


def _event(name: str) -> re.Pattern[str]:
    # The log backend writes ``<pid>@<time>:<event> <args>``; older QEMUs put
    # a space before the event.
    return re.compile(r"(?:^|[\s:])" + re.escape(name) + r"(?:\s|$)")


_NOTIFIED = _event(NOTIFIED)
_ADMIN = _event(ADMIN)
_DISABLED = _event(DISABLED)


def count(lines: list[str]) -> After:
    """What the trace ``lines`` show after their last shutdown notification."""
    last = None
    for i, line in enumerate(lines):
        if _NOTIFIED.search(line):
            last = i
    if last is None:
        return After(False, 0, 0)
    rest = lines[last + 1 :]
    return After(
        True,
        sum(1 for line in rest if _ADMIN.search(line)),
        sum(1 for line in rest if _DISABLED.search(line)),
    )


def judge(after: After) -> list[str]:
    """The entry's failures: the notification must be there, and nothing
    after it."""
    if not after.notified:
        return [
            "the NVMe trace shows no shutdown notification: the decoy's driver "
            "never let its drive go, so the trace says nothing"
        ]
    failures = []
    if after.admin:
        failures.append(
            f"the NVMe drive took {after.admin} admin commands after the decoy's "
            "shutdown notification"
        )
    if after.disabled:
        failures.append(
            f"the NVMe drive was disabled {after.disabled} times after the decoy's "
            "shutdown notification"
        )
    return failures


def judge_control(after: After) -> list[str]:
    """The control's failures: its decoy kernel must start the drive again
    after the notification, or the trace is not live."""
    if not after.notified:
        return ["the control's NVMe trace shows no shutdown notification: not live"]
    if not after.admin:
        return [
            "the control's NVMe trace shows no admin command after the shutdown "
            "notification: not live"
        ]
    return []
