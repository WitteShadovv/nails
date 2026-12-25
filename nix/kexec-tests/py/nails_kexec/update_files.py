"""Two versions of the release for the update cells, both for a key that is
made here and thrown away: the volume's programs as the release has them, but
trusting that key, and an archive of a later version signed with it.

The programs hold the text of ``release-keys.txt``. The key takes the place of
that file's first comment line in the finished program, so what the cells run
is the release's own build."""

from __future__ import annotations

import io
import subprocess
import tarfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

#: How the first line of ``nails-kexec/src/release-keys.txt`` begins.
COMMENT = b"# The minisign public keys a release archive may be signed with"
#: The end of the name of an archive's one folder.
TARGET = "x86_64-unknown-linux-musl"
#: A file in the window's folder of the later version alone.
WINDOW_MARK = "gui/share/later"


@dataclass(frozen=True)
class Files:
    #: The version of the release's own build, and the later one.
    own: str
    later: str
    #: The release's archive with the test's key in its program.
    release: Path
    #: The later version's archive, its signature beside it as ``.minisig``.
    update: Path


def trusting(program: bytes, key: str) -> bytes:
    """``program`` with ``key`` as a line of its release keys."""
    line = f"{key}\n#".encode()
    if program.count(COMMENT) != 1 or len(line) > len(COMMENT):
        raise ValueError("the program holds no release-keys.txt as the cells know it")
    return program.replace(COMMENT, line.ljust(len(COMMENT)))


def program(archive: Path) -> bytes:
    """The program ``nails`` of a release ``archive``."""
    folder = archive.name.removesuffix(".tar.gz")
    with tarfile.open(archive, "r:gz") as tar:
        held = tar.extractfile(f"{folder}/nails")
        if held is None:
            raise ValueError(f"{archive.name} holds no program")
        return held.read()


def repack(archive: Path, folder: str, files: Mapping[str, bytes], out: Path) -> None:
    """Write ``archive`` to ``out`` with its folder named ``folder`` and the
    contents ``files`` by name, new ones at its end."""
    replaced = set()
    with tarfile.open(archive, "r:gz") as old, tarfile.open(out, "w:gz") as new:
        for member in old:
            _, _, name = member.name.partition("/")
            data = old.extractfile(member) if member.isfile() else None
            member.name = f"{folder}/{name}".rstrip("/")
            if name in files and data is not None:
                replaced.add(name)
                member.size = len(files[name])
                data = io.BytesIO(files[name])
            new.addfile(member, data)
        for name in sorted(files.keys() - replaced):
            member = tarfile.TarInfo(f"{folder}/{name}")
            member.size, member.mode = len(files[name]), 0o644
            new.addfile(member, io.BytesIO(files[name]))


def make(archive: Path, later: Path, out: Path) -> Files:
    """The two versions, from the release's ``archive`` and the folder
    ``later`` (flake.nix's ``update-test``), as files in the new folder
    ``out``."""
    out.mkdir()
    minisign = str(later / "minisign")
    public, secret = out / "key.pub", out / "key"
    pair = ["-p", str(public), "-s", str(secret)]
    subprocess.run([minisign, "-G", "-W", *pair], check=True, capture_output=True)
    key = public.read_text().splitlines()[1]

    folder = archive.name.removesuffix(".tar.gz")
    own = folder.removeprefix("nails-").removesuffix(f"-{TARGET}")
    release = out / archive.name
    repack(archive, folder, {"nails": trusting(program(archive), key)}, release)

    version = (later / "version").read_text().strip()
    files = {name: (later / name).read_bytes() for name in ("nails", "nails-init")}
    files["nails"] = trusting(files["nails"], key)
    files[WINDOW_MARK] = b"later\n"
    update = out / f"nails-{version}-{TARGET}.tar.gz"
    repack(archive, f"nails-{version}-{TARGET}", files, update)
    sign = [minisign, "-S", "-s", str(secret), "-t", f"nails {version}"]
    # minisign's own name for it depends on the kind of key.
    sign += ["-x", f"{update}.minisig", "-m", str(update)]
    subprocess.run(sign, check=True, capture_output=True)
    return Files(own, version, release, update)


def changed(archive: str, copy: str) -> str:
    """The guest's command that makes ``copy`` of ``archive`` with other bytes
    in its middle and the signature of the whole one."""
    return (
        f"cp {archive} {copy} && cp {archive}.minisig {copy}.minisig && "
        f"printf changed | dd of={copy} bs=1 conv=notrunc status=none "
        f"seek=$(($(stat -c %s {copy}) / 2)) && ! cmp -s {archive} {copy}"
    )
