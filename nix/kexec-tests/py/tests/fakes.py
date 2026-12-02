"""Stand-ins for QEMU's QMP and the host's qemu-img, for the window's tests."""

from __future__ import annotations

import copy
import json
from typing import Any

#: The disk size every stand-in drive has.
SIZE = 16 << 30


def drive(device: str, node: str, file: str, ro: bool = False) -> dict[str, Any]:
    """A ``query-block`` entry of a drive started with ``-drive id=<device>``."""
    return {
        "device": device,
        "qdev": f"/machine/peripheral/{device}",
        "inserted": {
            "node-name": node,
            "file": file,
            "ro": ro,
            "image": {"filename": file, "format": "qcow2"},
        },
    }


class FakeQmp:
    """QEMU as far as the window talks to it: its drives, their bitmaps and
    what the guest wrote to each, by bitmap."""

    def __init__(self, blocks: list[dict[str, Any]], status: str = "running") -> None:
        self.blocks = blocks
        self.status = status
        #: (node, bitmap) -> {"recording": bool, "ranges": [...]}
        self.bitmaps: dict[tuple[str, str], dict[str, Any]] = {}
        self.unmaps: dict[str, tuple[int, int]] = {}
        self.pending: list[dict[str, Any]] = []
        self.sent: list[str] = []
        self.export: tuple[str, str] | None = None

    def offline(self, node: str, name: str) -> None:
        """A bitmap QEMU loaded from the image at its open."""
        self.bitmaps[(node, name)] = {"recording": True, "ranges": []}

    def write(self, node: str, offset: int, length: int) -> None:
        """A guest write: every recording bitmap of the node marks it."""
        for (bnode, _), bitmap in self.bitmaps.items():
            if bnode == node and bitmap["recording"]:
                bitmap["ranges"].append((offset, length))

    def power_off(self, reason: str = "guest-shutdown") -> None:
        self.status = "shutdown"
        self.pending.append(
            {"event": "SHUTDOWN", "data": {"guest": True, "reason": reason}}
        )

    def count(self, node: str, name: str) -> int:
        covered: set[int] = set()
        for offset, length in self.bitmaps[(node, name)]["ranges"]:
            covered.update(range(offset // 512, (offset + length + 511) // 512))
        return len(covered) * 512

    def send(self, command: str, args: dict[str, Any] | None = None) -> Any:
        self.sent.append(command)
        args = args or {}
        if command == "query-status":
            return {"status": self.status}
        if command == "query-block":
            reply = copy.deepcopy(self.blocks)
            for block in reply:
                inserted = block.get("inserted")
                if not inserted:
                    continue
                inserted["dirty-bitmaps"] = [
                    {
                        "name": name,
                        "count": self.count(node, name),
                        "recording": bitmap["recording"],
                        "granularity": 512,
                    }
                    for (node, name), bitmap in self.bitmaps.items()
                    if node == inserted["node-name"]
                ]
            return reply
        if command == "transaction":
            for action in args["actions"]:
                data = action["data"]
                key = (data["node"], data["name"])
                if action["type"] == "block-dirty-bitmap-add":
                    self.bitmaps[key] = {"recording": True, "ranges": []}
                elif action["type"] == "block-dirty-bitmap-disable":
                    self.bitmaps[key]["recording"] = False
            return {}
        if command == "query-blockstats":
            return [
                {
                    "device": block["device"],
                    "stats": dict(
                        zip(
                            ("unmap_operations", "unmap_bytes"),
                            self.unmaps.get(block["device"], (0, 0)),
                            strict=True,
                        )
                    ),
                }
                for block in self.blocks
            ]
        if command == "block-export-add":
            self.export = (args["node-name"], args["bitmaps"][0])
            return {}
        if command in ("cont", "stop"):
            self.status = "running" if command == "cont" else "paused"
            return {}
        if command in ("nbd-server-start", "nbd-server-stop", "block-export-del"):
            return {}
        raise AssertionError(f"unexpected QMP command {command}")

    def events(self) -> list[dict[str, Any]]:
        found, self.pending = self.pending, []
        return found


class FakeTools:
    """qemu-img as far as the window runs it."""

    def __init__(self, qmp: FakeQmp, flags: list[str] | None = None) -> None:
        self.qmp = qmp
        self.flags = flags if flags is not None else ["in-use", "auto"]
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str]) -> str:
        self.calls.append(argv)
        if argv[1:3] == ["bitmap", "--add"]:
            return ""
        if argv[1] == "info":
            bitmaps = [
                {"name": "kexec-strict", "granularity": 512, "flags": self.flags}
            ]
            return json.dumps({"format-specific": {"data": {"bitmaps": bitmaps}}})
        if argv[1] == "map":
            assert self.qmp.export is not None
            node, name = self.qmp.export
            covered = sorted(
                {
                    sector
                    for offset, length in self.qmp.bitmaps[(node, name)]["ranges"]
                    for sector in range(offset // 512, (offset + length + 511) // 512)
                }
            )
            # The NBD client reports a dirty area as a hole.
            entries: list[dict[str, Any]] = []
            cursor = 0
            for sector in covered:
                if sector * 512 > cursor:
                    entries.append(
                        {"start": cursor, "length": sector * 512 - cursor, "data": True}
                    )
                entries.append({"start": sector * 512, "length": 512, "data": False})
                cursor = sector * 512 + 512
            entries.append({"start": cursor, "length": SIZE - cursor, "data": True})
            return json.dumps(entries)
        raise AssertionError(f"unexpected tool call {argv}")
