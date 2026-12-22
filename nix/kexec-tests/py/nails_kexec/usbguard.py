"""USBGuard in the hidden session, for the cells whose volume is on USB.

The hidden system runs USBGuard with one rule of its own (``hidden-system.nix``)
and the hidden module adds the rule for the volume's disk. A cell whose
volume lives through the session proves that rule only while the daemon
runs, so the cell also asks the daemon: it must be active, its rule set must
hold the volume's rule (a USB device by port) and the harness's own rule
after it, and a rule appended over IPC must land in the operator's rule
file, the daemon's last rule set (``/var/lib/usbguard/rules.conf``).
"""

from __future__ import annotations

import re

#: The rule a cell appends over IPC; it names no device the cells have.
PROBE = 'block id 0bad:0bad serial "nails-ipc-probe"'
#: The operator's rule file in the harness's hidden system.
RULE_FILE = "/var/lib/usbguard/rules.conf"
#: What the hidden session runs; each part prints one block.
COMMAND = (
    "systemctl is-active usbguard; echo ==; usbguard list-rules; echo ==; "
    f"usbguard append-rule '{PROBE}' >/dev/null 2>&1; echo $?; echo ==; "
    f"cat {RULE_FILE}"
)

_VOLUME = re.compile(
    r'^\d+: allow id [0-9a-f]{4}:[0-9a-f]{4} .*via-port "[0-9][0-9.-]*"$'
)
_HARNESS = re.compile(r'^\d+: allow id 46f4:0001 serial "late"$')


def judge(output: str) -> list[str]:
    """The failures in what :data:`COMMAND` printed."""
    parts = output.split("==\n")
    if len(parts) != 4:
        return [f"USBGuard's state could not be read: {output.strip()[-300:]!r}"]
    active, listed, appended, rule_file = parts
    failures = []
    if active.strip() != "active":
        failures.append(
            f"usbguard.service is {active.strip() or 'unknown'}, not active"
        )
    rules = [line.strip() for line in listed.splitlines() if line.strip()]
    volume = [i for i, rule in enumerate(rules) if _VOLUME.match(rule)]
    harness = [i for i, rule in enumerate(rules) if _HARNESS.match(rule)]
    if not volume:
        failures.append(f"USBGuard holds no rule for the volume's USB disk: {rules}")
    if not harness:
        failures.append(f"USBGuard holds no rule of the operator's file: {rules}")
    elif volume and min(harness) < max(volume):
        failures.append(f"the operator's rules come before the volume's: {rules}")
    if appended.strip() != "0":
        failures.append(f"usbguard append-rule exited {appended.strip()}")
    if PROBE not in rule_file:
        failures.append(
            f"the appended rule is not in {RULE_FILE}: {rule_file.strip()!r}"
        )
    return failures
