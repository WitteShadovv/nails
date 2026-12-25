"""What the update cell of the kexec lane says to its machine: a cloned
system goes from the release's version to a later one and back, over three
entries (``ci/kexec_distro.py``'s cells marked ``update``).

The first session refuses an archive with changed bytes and lays the later
version ready. The decoy's next ``check`` puts it in place and stops, since no
terminal started it, and ``activate`` enters. After that session
``update --undo`` on the decoy puts the first version back, which enters once
more. In every session ``status`` must name the version, and on Fedora the
programs and the window must carry the labels the policy gives them."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

MNT = "/mnt/data"
#: The later archive in the session, and the copy with changed bytes.
ARCHIVE = "/root/later.tar.gz"
CHANGED = "/root/changed.tar.gz"
#: What the probe runs in the session, from the volume.
RUN = f"{MNT}/etc/cell-run"

#: What every session tells.
TOLD = """
person status > /run/cell-update 2>&1
version='s/^This is version \\(.*\\)\\.$/\\1/p'
out update-version=$(sed -n "$version" /run/cell-update)
out update-waits=$(grep -c ' is ready on the volume' /run/cell-update)
if [ -e /gui/share/later ]; then out update-window=later; else out update-window=own; fi
if command -v restorecon > /dev/null; then
  restorecon -nRv /usr/local /usr/lib/systemd/system-shutdown /gui \\
    > /run/cell-relabel 2>&1
  out update-relabel=$(wc -l < /run/cell-relabel)
  while read -r line; do out update-relabel-line="$line"; done < /run/cell-relabel
  out update-window-label=$(stat -c %C /gui/bin/session)
fi
"""

#: The first session's own part.
LAY = f"""
person "update --from {CHANGED}" > /run/cell-update 2>&1
out update-changed=$?,$(grep -c '(update-signature)' /run/cell-update)
out update-left=$(ls -A /etc/nails/update 2>/dev/null | wc -l)
person "update --from {ARCHIVE}" > /run/cell-update 2>&1
out update-laid=$?
while read -r line; do out update-line="$line"; done < /run/cell-update
"""

#: The boots after the first session, by the command each starts with on the
#: decoy. A run without a terminal stops after the update is in place.
CHECK = f"systemd-run --scope --quiet {MNT}/nails check 2>&1"
UNDO = f"{MNT}/nails update --undo 2>&1"
#: How ``check`` names its stop.
STOPPED = "refused  update-placed: "


def wants(version: str, window: str, waits: bool) -> dict[str, str]:
    """What a session of ``version`` tells beside its window."""
    return {
        "update-version": version,
        "update-window": window,
        "update-waits": str(int(waits)),
        "update-relabel": "0",
    }


#: What the first session tells beside :func:`wants`.
LAID = {"update-changed": "1,1", "update-left": "0", "update-laid": "0"}


def wrong(found: Mapping[str, list[str]], want: Mapping[str, str]) -> list[str]:
    """What a session's probe fails on."""
    return [
        f"{key}={found.get(key)} (want {value})"
        for key, value in want.items()
        if found.get(key) != [value]
    ]


def decoy_wrong(done: Any, command: str, version: str) -> list[str]:
    """What the decoy's ``command`` that puts ``version`` in place fails on."""
    placed = f"Version {version}" in done.stdout and "is now in place" in done.stdout
    ends = (0, "") if command == UNDO else (1, STOPPED)
    if placed and done.returncode == ends[0] and ends[1] in done.stdout:
        return []
    return [f"{command} ended {done.returncode}: {done.stdout.strip()}"]
