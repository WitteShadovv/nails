"""The power-off hook on a distribution's own systemd: ``systemctl reboot``
must end in a power-off.

The hidden system's systemd-shutdown runs nails-init as its hook, and the
hook powers off for every verb but exactly ``poweroff``. systemd 262.0 hands
its hooks an empty verb (its main wrapper clears the saved ``argv``), which
the hook once refused with exit status 2, so a reboot went through and
kept the session's RAM. This cell installs the release's nails-init as a
shutdown hook on the distribution's stock image, beside a second hook that
only writes the verb it got to the kernel log, runs ``systemctl reboot``
and requires the kernel's ``reboot: Power down``: a restart, a panic, a
new userspace or a failed nails-init hook fails it. Without the hook the
same reboot restarts the machine, so the power-off is the hook's.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Sequence
from typing import Any

#: The hook directory every distribution's systemd-shutdown reads.
HOOK_DIR = "/usr/lib/systemd/system-shutdown"
#: nails-init as the hook, by the name the hidden systems give it.
HOOK = f"{HOOK_DIR}/nails-power-off"
#: The hook that only reports its verb.
VERB_HOOK = f"{HOOK_DIR}/nails-verb"
#: What the verb hook writes before the verb, in brackets.
VERB_MARKER = "nails-hook-verb="
#: systemd-shutdown's line for nails-init's hook when it did not exit 0.
_HOOK_FAILED = re.compile(r"nails-power-off' (failed|terminated|timed out)")
_VERB = re.compile(re.escape(VERB_MARKER) + r"\[([^\]]*)\] n=(\d+)")


def install_script(source: str) -> str:
    """The shell line that installs nails-init from ``source`` as the hook,
    and the verb hook, each labelled when SELinux labels files."""
    verb = (
        "#!/bin/sh\n"
        f'echo "<2>{VERB_MARKER}[$*] n=$#" > /dev/kmsg\n'
    )
    return (
        f"set -eu; install -D -m 0755 {source} {HOOK}; "
        f"printf '%s' '{verb}' > {VERB_HOOK}; chmod 0755 {VERB_HOOK}; "
        "if command -v restorecon >/dev/null; then "
        f"restorecon -F {HOOK} {VERB_HOOK}; fi"
    )


def hook_failures(lines: Sequence[str]) -> list[str]:
    """The console lines in which systemd-shutdown says nails-init's hook
    failed."""
    return [line for line in lines if _HOOK_FAILED.search(line)]


def verbs(lines: Sequence[str]) -> list[dict[str, Any]]:
    """Every verb the verb hook reported: the arguments and their number."""
    found = (_VERB.search(line) for line in lines)
    return [{"args": m.group(1), "count": int(m.group(2))} for m in found if m]


def run(vm: Any, power_off: Any, settings: dict[str, Any]) -> None:
    """Run the cell on ``vm`` with the ``power_off`` helpers."""
    label = f"{settings['image']}-hook-reboot"
    vm.wait_for_unit("multi-user.target")
    share = settings["share"]
    vm.succeed(
        f"mkdir -p {share} && {{ mountpoint -q {share} || mount -t 9p "
        f"-o trans=virtio,version=9p2000.L {settings['tag']} {share}; }}"
    )
    vm.succeed(install_script(f"{share}/nails-init"))
    systemd = vm.succeed("systemctl --version | head -n 1").strip()
    vm.log(f"{label}: {systemd}")
    start = len(vm.full_console_log)
    try:
        power_off.follow_power_off(vm, "systemctl reboot", label, console_index=start)
    finally:
        lines = vm.full_console_log[start:]
        result = {
            "image": settings["image"],
            "systemd": systemd,
            "verbs": verbs(lines),
            "hookFailures": hook_failures(lines),
            "powerDown": any(power_off.POWER_DOWN_MARKER in line for line in lines),
            "restart": any(power_off.RESTART_MARKER in line for line in lines),
        }
        vm.log(f"{label}: {json.dumps(result)}")
        out = os.environ.get("NAILS_GATE_OUT") or os.getcwd()
        with open(os.path.join(out, f"{label}.json"), "w", encoding="utf-8") as file:
            json.dump(result, file, indent=1)
    assert not result["hookFailures"], f"{label}: {result['hookFailures']}"
