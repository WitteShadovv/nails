// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Carrying the decoy's own filesystems through the hidden session.
//!
//! At entry, each decoy filesystem the fstab policy placed in the hidden root,
//! and each RAM filesystem the decoy's initrd mounted, is bound, read-only and
//! non-recursively, onto a directory on the hidden volume inside
//! `/run/nextroot` ([`carry`]). Mounts below `/run/nextroot` become the new
//! tree, so the hidden session holds them.

use crate::whole_root::nextroot;
use std::io;
use std::path::Path;

/// Bind the decoy mount at `source` read-only onto `at_in_nextroot` (the same
/// directory as `at_real` on the hidden volume, seen through the next root).
pub fn carry(source: &Path, at_real: &Path, at_in_nextroot: &Path) -> io::Result<()> {
    std::fs::create_dir_all(at_real)?;
    nextroot::bind_read_only(source, at_in_nextroot)
}
