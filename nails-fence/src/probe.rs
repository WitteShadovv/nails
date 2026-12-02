// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The self-test's probes: an open of a device node, read-only, or a node
//! made in a tmpfs, so that the test checks the fence by its effect. No
//! probe ever writes to a device.

use crate::invalid;
use crate::sys::open_probe;
use crate::sysfs::DevNum;
use rustix::fs::{FileType, Mode};
use std::io;
use std::path::{Path, PathBuf};

/// Opening `node` must fail with exactly `EPERM`, the device program's
/// answer.
pub fn must_deny(node: &Path) -> io::Result<()> {
    match open_probe(node) {
        Err(rustix::io::Errno::PERM) => Ok(()),
        Err(errno) => Err(invalid(format!("{}: {errno}", node.display()))),
        Ok(_) => Err(invalid(format!("{} opened", node.display()))),
    }
}

/// Opening `node` must succeed; the descriptor is closed at once.
pub fn must_open(node: &Path) -> io::Result<()> {
    Ok(open_probe(node).map(drop)?)
}

/// Make a block (`block`) or character device node `name` of `dev` in
/// `dir`, a tmpfs: its path.
pub fn node(dir: &Path, name: &str, block: bool, dev: DevNum) -> io::Result<PathBuf> {
    let path = dir.join(name);
    let kind = if block { FileType::BlockDevice } else { FileType::CharacterDevice };
    rustix::fs::mknodat(rustix::fs::CWD, &path, kind, Mode::RUSR, dev.raw())?;
    Ok(path)
}

#[cfg(test)]
#[path = "probe_tests.rs"]
mod tests;
