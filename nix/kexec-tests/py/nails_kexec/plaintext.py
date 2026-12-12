"""The hidden volume's stack in the build VM: its check against the layout,
and the plaintext comparison.

``check CRYPT STACK``: the table lines in CRYPT (``dmsetup table --showkeys``
of each layer, bottom first) must be what the layout's stack (a JSON object:
``offset``, ``tail``, ``layers``, ``sectors``, ``key``) says: as many crypt
layers, each one target from sector 0, the bottom one at the stack's offset
and as long as the volume less the offset and the tail, the test key in
every layer where ``key`` is given, and no layer that passes discards.

``tables CRYPT DEVICE PREFIX`` prints the shell commands that set up the
stack the entry translates the same layers to: ``PREFIX-d0``, a linear map
of the bottom layer's data area on DEVICE, the bottom layer over it at
offset 0 and every upper layer as it is, the last one named ``PREFIX-top``.
Its plaintext must equal the tools' stack. ``names CRYPT PREFIX``
prints those names top first, for their removal.

Run as a script in the build VM; it imports nothing but the standard
library.
"""

from __future__ import annotations

import json
import shlex
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Layer:
    start: int
    sectors: int
    cipher: str
    key: str
    iv_offset: str
    device: str
    offset: int
    rest: tuple[str, ...]


def parse(text: str) -> list[Layer]:
    """The crypt layers of ``dmsetup table --showkeys`` lines, in order."""
    layers = []
    for line in text.splitlines():
        if not line.strip():
            continue
        words = line.split()
        if len(words) < 8 or words[2] != "crypt":
            raise ValueError("a layer that is not one crypt target")
        start, sectors, _, cipher, key, iv_offset, device, offset = words[:8]
        layers.append(
            Layer(
                int(start),
                int(sectors),
                cipher,
                key,
                iv_offset,
                device,
                int(offset),
                tuple(words[8:]),
            )
        )
    return layers


def check(layers: list[Layer], stack: dict[str, Any]) -> list[str]:
    """What in ``layers`` differs from ``stack``; empty when nothing does."""
    found = []
    want = int(stack.get("layers", 1))
    if len(layers) != want:
        found.append(f"{len(layers)} layers, not {want}")
    if not layers:
        return found
    offset = int(stack["offset"])
    tail = int(stack.get("tail", 0))
    sectors = int(stack["sectors"])
    bottom = layers[0]
    if bottom.offset != offset:
        found.append(f"the bottom layer is at {bottom.offset}, not {offset}")
    if bottom.sectors != sectors - offset - tail:
        found.append(
            f"the bottom layer is {bottom.sectors} sectors, "
            f"not {sectors - offset - tail}"
        )
    for at, layer in enumerate(layers):
        if layer.start != 0:
            found.append(f"layer {at} starts at {layer.start}")
        if stack.get("key") is not None and layer.key != stack["key"]:
            found.append(f"layer {at} does not carry the test key")
        if "allow_discards" in layer.rest:
            found.append(f"layer {at} passes discards")
    return found


def names(count: int, prefix: str) -> list[str]:
    """The translated stack's names, bottom first: the linear map, then one
    per layer, the last ``PREFIX-top``."""
    return (
        [f"{prefix}-d0"]
        + [f"{prefix}-{n}" for n in range(1, count)]
        + [f"{prefix}-top"]
    )


def tables(layers: list[Layer], device: str, prefix: str) -> list[str]:
    """The shell commands that set up the translated stack."""
    if not layers:
        raise ValueError("no layer")
    stack = names(len(layers), prefix)
    bottom = layers[0]
    commands = [
        f"dmsetup create {stack[0]} --table "
        + shlex.quote(f"0 {bottom.sectors} linear {device} {bottom.offset}")
    ]
    for at, layer in enumerate(layers):
        offset = 0 if at == 0 else layer.offset
        words = [str(layer.start), str(layer.sectors), "crypt", layer.cipher, layer.key]
        words += [layer.iv_offset, f"/dev/mapper/{stack[at]}", str(offset), *layer.rest]
        commands.append(
            f"dmsetup create {stack[at + 1]} --table " + shlex.quote(" ".join(words))
        )
    return commands


def main(argv: list[str]) -> int:
    if len(argv) == 4 and argv[1] == "check":
        layers = parse(Path(argv[2]).read_text(encoding="utf-8"))
        found = check(layers, json.loads(Path(argv[3]).read_text(encoding="utf-8")))
        for line in found:
            print(
                f"the hidden volume's stack is not the layout's: {line}",
                file=sys.stderr,
            )
        return 1 if found else 0
    if len(argv) == 5 and argv[1] == "tables":
        layers = parse(Path(argv[2]).read_text(encoding="utf-8"))
        print("\n".join(tables(layers, argv[3], argv[4])))
        return 0
    if len(argv) == 4 and argv[1] == "names":
        layers = parse(Path(argv[2]).read_text(encoding="utf-8"))
        print("\n".join(reversed(names(len(layers), argv[3]))))
        return 0
    print(
        "usage: plaintext.py check CRYPT STACK | tables CRYPT DEVICE PREFIX"
        " | names CRYPT PREFIX",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
