// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The snapshot of what the decoy has in `/run` before the entry adds
//! anything there.
//!
//! The entry takes it in the decoy ([`Snapshot::take`]): every entry up to two
//! levels below `/run` (three below `/run/systemd`, where runtime unit files
//! live). The transition, the emergency and the runtime units read it back to
//! tell the decoy's own entries from the ones NAILS adds. It never lists a
//! socket, `/run/udev`, `/run/credentials`, `/run/current-system`,
//! `/run/booted-system` or `/run/nextroot`.
//!
//! Nothing here logs: a name written to `/dev/kmsg` would reach the decoy's
//! ring buffer.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

/// Top-level `/run` entries the snapshot never looks into.
const PRUNED: &[&str] = &[
    "nextroot",
    "udev",
    "credentials",
    "current-system",
    "booted-system",
];

/// The `/run` subtree listed one level deeper than the rest.
const DEEP_DIR: &str = "systemd";

/// The entries of a `/run` tree, as paths relative to it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    entries: BTreeSet<OsString>,
}

impl Snapshot {
    /// List `run`: every entry up to two levels deep (three below
    /// `systemd/`), without crossing into another filesystem and without the
    /// pruned entries.
    pub fn take(run: &Path) -> Self {
        Self {
            entries: list(run).into_iter().collect(),
        }
    }

    /// Read a snapshot written with [`to_text`](Self::to_text); `None` when
    /// the file cannot be read.
    pub fn load(path: &Path) -> Option<Self> {
        std::fs::read(path).ok().map(|text| Self::from_text(&text))
    }

    /// Whether the snapshot holds `relative`.
    pub fn contains(&self, relative: &OsStr) -> bool {
        self.entries.contains(relative)
    }

    /// The snapshot as text: one entry per line, `\` and newlines escaped.
    pub fn to_text(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for entry in &self.entries {
            for &byte in entry.as_bytes() {
                match byte {
                    b'\\' => out.extend_from_slice(b"\\\\"),
                    b'\n' => out.extend_from_slice(b"\\n"),
                    other => out.push(other),
                }
            }
            out.push(b'\n');
        }
        out
    }

    /// Parse [`to_text`](Self::to_text) output.
    pub fn from_text(text: &[u8]) -> Self {
        let mut entries = BTreeSet::new();
        for line in text.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            let mut bytes = Vec::with_capacity(line.len());
            let mut escaped = false;
            for &byte in line {
                match (escaped, byte) {
                    (false, b'\\') => escaped = true,
                    (true, b'n') => {
                        bytes.push(b'\n');
                        escaped = false;
                    }
                    (true, other) => {
                        bytes.push(other);
                        escaped = false;
                    }
                    (false, other) => bytes.push(other),
                }
            }
            entries.insert(OsString::from_vec(bytes));
        }
        Self { entries }
    }
}

/// The listing behind [`Snapshot::take`].
fn list(run: &Path) -> Vec<OsString> {
    let Ok(meta) = crate::nomount::look(run, false) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    walk(run, Path::new(""), device(&meta), 1, &mut out);
    out
}

/// The device a [`look`](crate::nomount::look) read.
fn device(meta: &rustix::fs::Statx) -> (u32, u32) {
    (meta.stx_dev_major, meta.stx_dev_minor)
}

fn max_depth(relative: &Path) -> usize {
    if relative.starts_with(DEEP_DIR) { 3 } else { 2 }
}

fn walk(run: &Path, relative: &Path, dev: (u32, u32), depth: usize, out: &mut Vec<OsString>) {
    let Ok(children) = std::fs::read_dir(run.join(relative)) else {
        return;
    };
    for child in children.flatten() {
        let name = child.file_name();
        if depth == 1 && PRUNED.iter().any(|p| OsStr::new(p) == name) {
            continue;
        }
        let rel = relative.join(&name);
        out.push(rel.clone().into_os_string());
        // The decoy may keep an automount point in `/run`: the look follows
        // no link and mounts nothing, and such a point is on a device of its
        // own, so the walk does not enter it either.
        let Ok(meta) = crate::nomount::look(&run.join(&rel), false) else {
            continue;
        };
        let is_dir = rustix::fs::FileType::from_raw_mode(meta.stx_mode.into())
            == rustix::fs::FileType::Directory;
        if is_dir && device(&meta) == dev && depth < max_depth(&rel) {
            walk(run, &rel, dev, depth + 1, out);
        }
    }
}

/// journald's kmsg cursor below a `/run` root.
pub const KERNEL_SEQNUM: &str = "systemd/journal/kernel-seqnum";

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn rel(s: &str) -> OsString {
        OsString::from(s)
    }

    /// A decoy `/run` the way a real one looks, two levels deep and more.
    fn decoy_run() -> tempfile::TempDir {
        let run = tempfile::tempdir().unwrap();
        let r = run.path();
        for dir in [
            "udev/data",
            "systemd/journal",
            "systemd/system",
            "systemd/sessions",
            "credentials/x",
            "log/journal",
            "mount",
            "user",
            "lock",
        ] {
            fs::create_dir_all(r.join(dir)).unwrap();
        }
        fs::write(r.join("udev/data/b8:0"), "E:ID=1").unwrap();
        fs::write(r.join("systemd/system/decoy.service"), "").unwrap();
        fs::write(r.join("mount/utab"), "ID=1 decoy\n").unwrap();
        fs::write(r.join("decoy-file"), "").unwrap();
        std::os::unix::fs::symlink("/nix/store/aaa", r.join("current-system")).unwrap();
        run
    }

    #[test]
    fn the_snapshot_text_round_trips_awkward_names() {
        let run = tempfile::tempdir().unwrap();
        fs::write(run.path().join("a\nb"), "").unwrap();
        fs::write(run.path().join("back\\slash"), "").unwrap();
        fs::write(run.path().join(OsStr::from_bytes(b"bin\xff")), "").unwrap();
        let snap = Snapshot::take(run.path());
        assert_eq!(Snapshot::from_text(&snap.to_text()), snap);
    }

    #[test]
    fn the_snapshot_lists_two_levels_three_below_systemd_and_skips_pruned_entries() {
        let run = decoy_run();
        fs::create_dir_all(run.path().join("lock/a/b/c")).unwrap();
        let snap = Snapshot::take(run.path());
        assert!(snap.contains(&rel("systemd/system/decoy.service")));
        assert!(snap.contains(&rel("lock/a")));
        assert!(!snap.contains(&rel("lock/a/b")));
        assert!(!snap.contains(&rel("udev")));
        assert!(!snap.contains(&rel("udev/data")));
        assert!(!snap.contains(&rel("current-system")));
        assert!(!snap.contains(&rel("credentials")));
    }
}
