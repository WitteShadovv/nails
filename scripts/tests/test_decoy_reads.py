"""Keep every read of the decoy's files in the one reader that dates nothing.

A plain ``std::fs`` read under ``relatime`` stamps the file, each directory it
lists and each link on the way with the minute of the read: ``check`` and
``activate`` once dated a whole set of settings files that way. The entry's
crates read the decoy through ``nails_sys::decoy`` (or ``RealFilesystem``,
which goes through it while the entry runs). This scan fails on any other read
in their production code that :data:`PLAIN` does not list, by file, with how
many it holds and why none of them reads a file of the decoy's disks.

A read that is new in a listed file changes the count, so it fails too. Raise
a count only for a read of a kernel file system, of the volume or of a memory
file.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CRATES = (
    "nails-base",
    "nails-core",
    "nails-enter",
    "nails-forensics",
    "nails-kexec",
    "nails-platform",
    "nails-sys",
)
#: The window's launcher, which reads the decoy too; the rest of nails-cli
#: hands on to the crates above.
SOURCES = (*(f"{crate}/src" for crate in CRATES), "nails-cli/src/cli/gui")
#: What reads a file or a directory, or follows a link, by its path.
READS = re.compile(
    r"""
      \bfs::(?:read|read_to_string|read_dir|read_link|canonicalize|copy)\b
    | \bFile::(?:open|options)\b
    | \bOpenOptions::new\b
    | \.(?:canonicalize|read_link|read_dir)\(\)
    | \brustix::fs::(?:open|stat|statat|statx|readlink|readlinkat|access)\(
    | \b(?:rustix::fs::|statvfs::)?(?:statfs|statvfs)\(
    | \b(?:open|openat|openat2|statx|statat|readlinkat|accessat)
        \(\s*(?:rustix::fs::)?CWD\b
    | \bwith_noatime\(
    """,
    re.VERBOSE,
)
KERNEL = "/proc, /sys, /run, /dev or /proc/self/exe alone"
VOLUME = "the volume or an open directory's own entries"
OFFLINE = "not reached by the entry"
PLAIN: dict[str, tuple[int, str]] = {
    "nails-base/src/config/defaults.rs": (1, OFFLINE),
    "nails-base/src/config/effective.rs": (1, OFFLINE),
    "nails-base/src/config/loading.rs": (1, OFFLINE),
    "nails-base/src/filesystem/pinned_dir.rs": (2, VOLUME),
    "nails-base/src/filesystem/real/dir_ops.rs": (2, OFFLINE),
    "nails-base/src/filesystem/real/file_ops/mod.rs": (
        8,
        "behind the kept copy, one that writes, looks at space and access",
    ),
    "nails-base/src/filesystem/real/file_ops/secure_delete.rs": (3, OFFLINE),
    "nails-base/src/filesystem/real/file_ops/user_write.rs": (1, OFFLINE),
    "nails-base/src/filesystem/real/mod.rs": (1, OFFLINE),
    "nails-base/src/filesystem/real/mount_ops.rs": (1, KERNEL),
    "nails-base/src/filesystem/real/noatime.rs": (1, "behind the kept copy"),
    "nails-base/src/filesystem/real/system_ops.rs": (2, KERNEL),
    "nails-base/src/filesystem/udev.rs": (5, KERNEL),
    "nails-base/src/state/file.rs": (3, OFFLINE),
    "nails-base/src/state/mod.rs": (3, OFFLINE),
    "nails-cli/src/cli/gui/gate.rs": (4, KERNEL),
    "nails-cli/src/cli/gui/invoker.rs": (5, KERNEL),
    "nails-cli/src/cli/gui/mod.rs": (4, "/proc, and the volume's own files"),
    "nails-cli/src/cli/gui/runtime_dir.rs": (2, KERNEL),
    "nails-core/src/app/config_edit.rs": (1, OFFLINE),
    "nails-core/src/preflight/checks/incremental_history_flush.rs": (1, KERNEL),
    "nails-enter/src/attached.rs": (5, KERNEL),
    "nails-enter/src/clock.rs": (3, KERNEL),
    "nails-enter/src/close.rs": (1, KERNEL),
    "nails-enter/src/crashlog.rs": (1, KERNEL),
    "nails-enter/src/drive.rs": (3, KERNEL),
    "nails-enter/src/gpu.rs": (4, KERNEL),
    "nails-enter/src/iommu.rs": (5, KERNEL),
    "nails-enter/src/kernel.rs": (1, VOLUME),
    "nails-enter/src/load.rs": (1, KERNEL),
    "nails-enter/src/memfd.rs": (4, KERNEL),
    "nails-enter/src/modules.rs": (3, KERNEL),
    "nails-enter/src/netdma.rs": (3, KERNEL),
    "nails-enter/src/stack.rs": (1, KERNEL),
    "nails-kexec/src/activate.rs": (
        10,
        "kernel file systems, device nodes, open directories",
    ),
    "nails-kexec/src/battery.rs": (2, KERNEL),
    "nails-kexec/src/checks.rs": (2, KERNEL),
    "nails-kexec/src/clone.rs": (2, VOLUME),
    "nails-kexec/src/clone_ahead.rs": (
        1,
        "`init --clone`, looks through no link: reads no file",
    ),
    "nails-kexec/src/clone_busy.rs": (
        2,
        "refuses a link, or goes through the quiet copy",
    ),
    "nails-kexec/src/clone_inroot.rs": (3, VOLUME),
    "nails-kexec/src/drives.rs": (2, KERNEL),
    "nails-kexec/src/endings.rs": (4, KERNEL),
    "nails-kexec/src/entry.rs": (8, KERNEL),
    "nails-kexec/src/firmware.rs": (4, KERNEL),
    "nails-kexec/src/guard.rs": (2, KERNEL),
    "nails-kexec/src/handover.rs": (2, KERNEL),
    "nails-kexec/src/holders.rs": (5, "/proc, whose links are read and not followed"),
    "nails-kexec/src/identity.rs": (
        5,
        "/sys, /proc and /run; the decoy's /etc and /var through the quiet copy",
    ),
    "nails-kexec/src/init_nixos.rs": (5, VOLUME),
    "nails-kexec/src/installed.rs": (4, "/proc/self/exe and the volume"),
    "nails-kexec/src/iommu.rs": (7, KERNEL),
    "nails-kexec/src/journal.rs": (
        2,
        "the volume's free space, and its own directory as a path only",
    ),
    "nails-kexec/src/media.rs": (9, "/proc, /sys, /run and /dev in the session"),
    "nails-kexec/src/network.rs": (1, "the session's own marker"),
    "nails-kexec/src/platform.rs": (1, KERNEL),
    "nails-kexec/src/old_records.rs": (
        1,
        "the kind of a file through the kept copy, or by a statx",
    ),
    "nails-kexec/src/power.rs": (2, KERNEL),
    "nails-kexec/src/pre_entry.rs": (
        15,
        "/proc, /sys, paths beneath a quietly opened home, the kept copy",
    ),
    "nails-kexec/src/recorded.rs": (5, KERNEL),
    "nails-kexec/src/removable.rs": (5, KERNEL),
    "nails-kexec/src/selinux.rs": (3, VOLUME),
    "nails-kexec/src/update.rs": (
        1,
        "`update --from`, in a session only: no disk of the decoy is there",
    ),
    "nails-kexec/src/volume.rs": (2, VOLUME),
    "nails-kexec/src/volume_files.rs": (3, VOLUME),
    "nails-sys/src/crash_store.rs": (4, KERNEL),
    "nails-sys/src/decoy.rs": (6, "the reader itself"),
    "nails-sys/src/in_root.rs": (4, "behind the kept copy, and /proc/self/fd"),
    "nails-sys/src/loop_device.rs": (1, KERNEL),
    "nails-sys/src/nomount.rs": (1, "a session's own files in /run"),
    "nails-sys/src/mountinfo.rs": (1, KERNEL),
    "nails-sys/src/noatime.rs": (2, KERNEL),
    "nails-sys/src/proc.rs": (7, KERNEL),
    "nails-sys/src/ram_tree.rs": (
        2,
        "one open with O_NOATIME, of the volume's file by its own descriptor",
    ),
}


def production(text: str) -> str:
    """``text`` without its comments and what follows an inline test module."""
    text = re.split(r"(?m)^#\[cfg\(test\)\]\n(?:#\[.*\]\n)*mod \w+ \{", text)[0]
    return "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("//")
    )


def is_test(path: Path) -> bool:
    stem = path.stem
    named = stem == "tests" or stem.startswith("tests_") or stem.endswith("_tests")
    helper = stem in ("testing", "test_support", "kernel_fixtures")
    return named or helper or bool({"tests", "mock"} & set(path.parts))


def plain_reads() -> dict[str, int]:
    found = {}
    for source in SOURCES:
        for path in sorted((REPO_ROOT / source).rglob("*.rs")):
            name = path.relative_to(REPO_ROOT)
            if not is_test(name):
                count = len(READS.findall(production(path.read_text("utf-8"))))
                if count:
                    found[str(name)] = count
    return found


class DecoyReadsTest(unittest.TestCase):
    maxDiff = None

    def test_no_plain_read_is_new(self) -> None:
        expected = {name: count for name, (count, _) in PLAIN.items()}
        self.assertEqual(plain_reads(), expected)

    def test_the_scan_sees_a_read_and_skips_comments_and_tests(self) -> None:
        reads = (
            "std::fs::read_to_string(path)",
            "File::open(path)",
            "path.canonicalize()",
            "fs::read_dir(dir)",
            "with_noatime(open)",
        )
        for read in reads:
            self.assertEqual(len(READS.findall(production(read))), 1, read)
        kept = "decoy::read_text(path); fs.canonicalize(path); io::read_to_string(f)"
        self.assertEqual(READS.findall(kept), [])
        text = "// File::open(x)\nfn a() {}\n#[cfg(test)]\nmod t {\n File::open(x)\n}"
        self.assertEqual(READS.findall(production(text)), [])


if __name__ == "__main__":
    unittest.main()
