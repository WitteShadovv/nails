// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The per-link state the service manager keeps below `/run`, copied at entry.
//!
//! NetworkManager keeps a state file per link below
//! `/run/NetworkManager/devices`, and every profile it holds only in memory as
//! a keyfile below `/run/NetworkManager/system-connections`. systemd-resolved
//! keeps its per-link DNS settings below `/run/systemd/resolve/netif`. The
//! record holds a copy of these directories ([`snapshot`]), with the owner and
//! mode of each entry. Sockets, FIFOs and devices are never copied.
//!
//! Nothing here logs: a name written to `/dev/kmsg` would reach the decoy's
//! ring buffer.

use rustix::fs::FileType;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The runtime-state directories, relative to a `/run` root, that the copy
/// holds and the way back makes what entry left them.
pub const RUN_DIRS: &[&str] = &[
    "NetworkManager/devices",
    "NetworkManager/system-connections",
    "systemd/resolve/netif",
];

/// How deep below a runtime-state directory the copy reaches (and the way back
/// looks).
const MAX_DEPTH: usize = 4;

/// The most file content the copy holds; a larger state is not copied.
const MAX_BYTES: usize = 1 << 20;

/// How often the copy is tried. NetworkManager writes a state file under a
/// temporary name and renames it into place, so a copy taken while it does
/// can meet a name that is gone by the time it reads it.
const ATTEMPTS: usize = 3;

/// The permission bits of a mode, without the file type.
const PERMISSION_BITS: u32 = 0o7777;

/// One copied entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum Kind {
    Dir,
    File(Vec<u8>),
    Link(PathBuf),
}

/// A copied entry by its path relative to the `/run` root, with its owner and
/// permission bits; a parent sorts before its children.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunEntry {
    path: PathBuf,
    kind: Kind,
    uid: u32,
    gid: u32,
    mode: u32,
}

/// Copy the runtime-state directories of `run` below [`RUN_DIRS`], bounded in
/// depth and size. `None` when no attempt could read all of it (an entry that
/// cannot be read, or more than the size bound): the way back then leaves
/// these directories as the session leaves them.
pub fn snapshot(run: &Path) -> Option<Vec<RunEntry>> {
    retry(ATTEMPTS, || collect_all(run))
}

/// The result of the first of at most `attempts` calls of `attempt` that
/// succeeds.
fn retry<T>(attempts: usize, mut attempt: impl FnMut() -> std::io::Result<T>) -> Option<T> {
    (0..attempts).find_map(|_| attempt().ok())
}

fn collect_all(run: &Path) -> std::io::Result<Vec<RunEntry>> {
    let mut entries = Vec::new();
    let mut bytes = 0;
    let top = match crate::nomount::look(run, false) {
        Ok(top) => top,
        // Nothing below a missing `run`, as each directory would find.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(entries),
        Err(e) => return Err(e),
    };
    let dev = (top.stx_dev_major, top.stx_dev_minor);
    for dir in RUN_DIRS {
        collect(run, Path::new(dir), dev, 0, &mut entries, &mut bytes)?;
    }
    Ok(entries)
}

/// Copy `rel` below `run`, and below it the entries of a directory on
/// `dev`, the device of `run`.
fn collect(
    run: &Path,
    rel: &Path,
    dev: (u32, u32),
    depth: usize,
    entries: &mut Vec<RunEntry>,
    bytes: &mut usize,
) -> std::io::Result<()> {
    let path = run.join(rel);
    // The decoy may keep an automount point in `/run`: the look follows no
    // link and mounts nothing, and such a point is on a device of its own,
    // so the walk does not read it either.
    let meta = match crate::nomount::look(&path, false) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let file_type = FileType::from_raw_mode(meta.stx_mode.into());
    let kind = if file_type == FileType::Directory {
        Kind::Dir
    } else if file_type == FileType::RegularFile {
        let content = std::fs::read(&path)?;
        *bytes += content.len();
        if *bytes > MAX_BYTES {
            return Err(std::io::Error::other(
                "the runtime state is too large to copy",
            ));
        }
        Kind::File(content)
    } else if file_type == FileType::Symlink {
        Kind::Link(std::fs::read_link(&path)?)
    } else {
        return Ok(());
    };
    let is_dir = kind == Kind::Dir;
    entries.push(RunEntry {
        path: rel.to_path_buf(),
        kind,
        uid: meta.stx_uid,
        gid: meta.stx_gid,
        mode: u32::from(meta.stx_mode) & PERMISSION_BITS,
    });
    let same_device = (meta.stx_dev_major, meta.stx_dev_minor) == dev;
    if is_dir && same_device && depth < MAX_DEPTH {
        for child in std::fs::read_dir(&path)? {
            collect(
                run,
                &rel.join(child?.file_name()),
                dev,
                depth + 1,
                entries,
                bytes,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "network_run_tests.rs"]
mod tests;
