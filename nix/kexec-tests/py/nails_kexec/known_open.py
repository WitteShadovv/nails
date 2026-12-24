"""The access times a whole session is known to leave on the decoy, unfixed.

A real trace of the entry, not a fault of the comparison: it blocks the
release. The cell prints each one it sees as :data:`LABEL` and still fails on
every path that is not listed, and ``ci/release.py known-open``, in
release.yml's first job, refuses a tag while a list holds a path. The fix that
stops a read takes its paths out of here. Only the comparison of a whole
session uses the lists: ``check``, ``init`` and ``init --clone`` may leave
nothing.
"""

from __future__ import annotations

LABEL = "KNOWN OPEN, blocks the release"

#: Exact paths by cell. On Fedora three programs read them at the entry: the
#: login prompt (the issue files), systemd at the restart (the two units), and
#: what NetworkManager starts when the network card goes (nm-dispatcher, its
#: libraries and their settings). On NixOS only the login prompt does.
KNOWN_OPEN: dict[str, tuple[str, ...]] = {
    "kexec-clone-f44": (
        "/etc/crypto-policies/back-ends/gnutls.config",
        "/etc/issue",
        "/etc/issue.d",
        "/etc/issue.d/22_clhm_enp0s2.issue",
        "/usr/lib/issue",
        "/usr/lib/systemd/system/kexec.target",
        "/usr/lib/systemd/system/systemd-kexec.service",
        "/usr/lib64/libffi.so.8",
        "/usr/lib64/libffi.so.8.2.0",
        "/usr/lib64/libgio-2.0.so.0",
        "/usr/lib64/libgio-2.0.so.0.8800.0",
        "/usr/lib64/libglib-2.0.so.0",
        "/usr/lib64/libglib-2.0.so.0.8800.0",
        "/usr/lib64/libgmodule-2.0.so.0",
        "/usr/lib64/libgmodule-2.0.so.0.8800.0",
        "/usr/lib64/libgmp.so.10",
        "/usr/lib64/libgmp.so.10.5.0",
        "/usr/lib64/libgnutls.so.30",
        "/usr/lib64/libgnutls.so.30.41.1",
        "/usr/lib64/libgobject-2.0.so.0",
        "/usr/lib64/libgobject-2.0.so.0.8800.0",
        "/usr/lib64/libhogweed.so.6",
        "/usr/lib64/libhogweed.so.6.10",
        "/usr/lib64/libidn2.so.0",
        "/usr/lib64/libidn2.so.0.4.0",
        "/usr/lib64/libnettle.so.8",
        "/usr/lib64/libnettle.so.8.10",
        "/usr/lib64/libnm.so.0",
        "/usr/lib64/libnm.so.0.1.0",
        "/usr/lib64/libp11-kit.so.0",
        "/usr/lib64/libp11-kit.so.0.4.8",
        "/usr/lib64/libtasn1.so.6",
        "/usr/lib64/libtasn1.so.6.6.5",
        "/usr/lib64/libunistring.so.5",
        "/usr/lib64/libunistring.so.5.0.0",
        "/usr/libexec/nm-dispatcher",
        "/usr/share/crypto-policies/DEFAULT/gnutls.txt",
        "/usr/share/crypto-policies/back-ends/DEFAULT/gnutls.config",
    ),
    "kexec-flow-p1": ("/etc/issue",),
}


def split(cell: str, paths: set[str]) -> tuple[list[str], set[str]]:
    """The ``paths`` that are listed for ``cell``, sorted, and the others."""
    known = paths & set(KNOWN_OPEN.get(cell, ()))
    return sorted(known), paths - known


def told(cell: str, known: list[str]) -> list[str]:
    """A line for each of the ``known`` paths the ``cell`` saw."""
    return [f"{LABEL}: {cell} {path}" for path in known]
