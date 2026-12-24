"""The modules of a fence-lane initrd, resolved and decompressed at build time.

nails-init carries no decompressor and no modprobe: the initrd holds each
module it loads as a plain ``.ko`` under ``/lib/modules``, and the
configuration lists them in load order. This resolves a kernel's
``modules.dep`` and ``modules.builtin`` the way nails-fence's provider table
does: a built-in module needs nothing, a module loads its dependencies in the
reverse of their order in ``modules.dep`` and then itself, and a name the
kernel lacks is an error for a module the disk needs and a ``noprovider``
line for a denied character name.

The hardware clock's driver is planned apart (``RTC``): nails-init loads
it first, before any other module, to read the clock, so its modules are
the configuration's ``rtcmodule`` lines and no ``module`` line loads them
again.

Run as a script at build time (``python3 -I initrd_modules.py MODULES OUT
RTC ROOT...``); it imports nothing but the standard library.
"""

from __future__ import annotations

import gzip
import json
import lzma
import sys
from dataclasses import dataclass, field
from pathlib import Path

#: Each denied character name with a provider, and the module that
#: registers it, as nails-fence's table names them.
PROVIDERS = (
    ("sg", "sg"),
    ("bsg", "bsg"),
    ("nvme", "nvme_core"),
    ("nvme-generic", "nvme_core"),
    ("tpm", "tpm"),
    ("mtd", "mtd"),
    ("vfio", "vfio"),
    ("uio", "uio"),
    ("rpmb", "mmc_block"),
    ("firewire", "firewire_core"),
    ("dax", "dax"),
)
#: Where the initrd holds the modules.
TARGET = "/lib/modules"


def module_name(path: str) -> str:
    """The module name of a ``modules.dep`` or ``modules.builtin`` path, with
    dashes read as underscores."""
    file = path.rsplit("/", 1)[-1]
    stem, dot, rest = file.partition(".ko")
    if not stem or not dot or rest not in ("", ".xz", ".zst", ".gz"):
        raise ValueError(f"not a module path: {path!r}")
    return stem.replace("-", "_")


@dataclass
class Index:
    builtin: set[str]
    #: Each module's path and its dependencies, by name.
    deps: dict[str, tuple[str, list[str]]]

    @classmethod
    def parse(cls, builtin: str, dep: str) -> Index:
        names = {module_name(line) for line in builtin.splitlines() if line.strip()}
        deps: dict[str, tuple[str, list[str]]] = {}
        for line in dep.splitlines():
            if not line.strip():
                continue
            path, colon, rest = line.partition(":")
            if not colon:
                raise ValueError(f"modules.dep: a bad line {line!r}")
            name = module_name(path)
            if name in deps:
                raise ValueError(f"modules.dep lists {name} twice")
            deps[name] = (path, rest.split())
        return cls(names, deps)

    def load(self, name: str) -> list[str] | None:
        """The ``modules.dep`` paths that load ``name``, its own last; empty
        for a built-in; ``None`` when the kernel lacks it."""
        key = name.replace("-", "_")
        if key in self.builtin:
            return []
        if key not in self.deps:
            return None
        path, deps = self.deps[key]
        return [*reversed(deps), path]


@dataclass
class Plan:
    rtc_modules: list[str] = field(default_factory=list)
    modules: list[str] = field(default_factory=list)
    providers: list[str] = field(default_factory=list)
    noproviders: list[str] = field(default_factory=list)


def _add(paths: list[str], more: list[str]) -> None:
    for path in more:
        if path not in paths:
            paths.append(path)


def _root(index: Index, root: str) -> list[str]:
    """The paths that load ``root``. ``a|b``: the first of the names this
    kernel has, as a module or built in (a module that changed its name
    between kernels)."""
    loads = [index.load(name) for name in root.split("|")]
    load = next((each for each in loads if each is not None), None)
    if load is None:
        raise ValueError(f"the kernel has no module {root}")
    return load


def plan(index: Index, roots: list[str], rtc: str = "") -> Plan:
    """The ``modules.dep`` paths of the clock's driver ``rtc``, of ``roots``
    and of every denied name's provider, in load order, each once and the
    clock's first, and the names with no provider. A root may name
    alternatives, ``a|b``: the first the kernel has is taken."""
    found = Plan()
    if rtc:
        _add(found.rtc_modules, _root(index, rtc))
    for root in roots:
        paths = [path for path in _root(index, root) if path not in found.rtc_modules]
        _add(found.modules, paths)
    for name, module in PROVIDERS:
        load = index.load(module)
        if load is None:
            found.noproviders.append(name)
        else:
            _add(found.providers, [p for p in load if p not in found.rtc_modules])
    return found


def target(path: str) -> str:
    """Where the initrd holds the module of a ``modules.dep`` path."""
    stem = path.rsplit("/", 1)[-1].partition(".ko")[0]
    return f"{TARGET}/{stem}.ko"


def decompress(source: Path) -> bytes:
    data = source.read_bytes()
    if source.name.endswith(".ko.xz"):
        return lzma.decompress(data)
    if source.name.endswith(".ko.gz"):
        return gzip.decompress(data)
    if source.name.endswith(".ko.zst"):
        from compression import zstd

        return zstd.decompress(data)
    if source.name.endswith(".ko"):
        return data
    raise ValueError(f"not a module file: {source}")


def main(argv: list[str]) -> int:
    if len(argv) < 4:
        print("usage: initrd_modules.py MODULES-DIR OUT RTC ROOT...", file=sys.stderr)
        return 2
    tree, out, rtc, roots = Path(argv[1]), Path(argv[2]), argv[3], argv[4:]
    index = Index.parse(
        (tree / "modules.builtin").read_text(encoding="utf-8"),
        (tree / "modules.dep").read_text(encoding="utf-8"),
    )
    found = plan(index, roots, rtc)
    targets: dict[str, str] = {}
    for path in found.rtc_modules + found.modules + found.providers:
        where = target(path)
        if where in targets and targets[where] != path:
            raise ValueError(f"two modules at {where}")
        targets[where] = path
        file = out / where.lstrip("/")
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(decompress(tree / path))
    order = {
        "rtc_modules": [target(p) for p in found.rtc_modules],
        "modules": [target(p) for p in found.modules],
        "providers": [target(p) for p in found.providers],
        "noproviders": found.noproviders,
    }
    (out / "order.json").write_text(
        json.dumps(order, indent=2) + "\n", encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
