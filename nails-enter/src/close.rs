// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The close: the volume leaves the decoy's kernel before the configuration
//! is written. Everything is flushed, the volume is unmounted and its
//! device-mapper layers are removed top first. Then the first 4 KiB of the
//! hidden range are read from the whole disk with `O_DIRECT`, past the
//! page cache, which may hold an older copy (an unmount can rewrite the
//! first block of a volume with no header). `nails-init` finds the disk by
//! these bytes.
//!
//! The read must be aligned to the disk's logical block size, which is
//! checked before the close, so that this refusal too comes while the
//! volume is still open.

use crate::Refusal;
use nails_fence::conf::MATCH;
use nails_fence::dm::{self, Control};
use nails_fence::sysfs::{DevNum, Sysfs};
use rustix::fs::{Mode, OFlags};
use rustix::mount::UnmountFlags;
use std::io;
use std::path::Path;

/// Refuse a range whose first byte a direct read of the disk `disk` cannot
/// start at: `start` (in 512-byte sectors) must be a multiple of the
/// disk's logical block size, which must divide [`MATCH`].
pub fn check_alignment(sys: &Sysfs, disk: DevNum, start: u64) -> Result<(), Refusal> {
    let block = sys.number(disk, "queue/logical_block_size").map_err(|e| {
        Refusal::new("close-align", format!("cannot read the disk's block size: {e}"))
    })?;
    let fits = block >= 512 && (MATCH as u64).is_multiple_of(block);
    if !fits || start.checked_mul(512).is_none_or(|at| !at.is_multiple_of(block)) {
        let text = format!("the volume's start is not aligned to the disk's {block}-byte blocks");
        return Err(Refusal::new("close-align", text));
    }
    Ok(())
}

/// A [`MATCH`]-byte window of `buf` that starts at a multiple of
/// [`MATCH`] in memory, as `O_DIRECT` wants.
pub fn aligned(buf: &mut [u8]) -> Option<&mut [u8]> {
    let skip = (MATCH - (buf.as_ptr() as usize) % MATCH) % MATCH;
    buf.get_mut(skip..skip + MATCH)
}

/// Flush, unmount the volume at `root`, and remove the device-mapper
/// devices `names`, top first.
pub fn close(ctl: &impl Control, root: &Path, names: &[String]) -> Result<(), Refusal> {
    rustix::fs::sync();
    rustix::mount::unmount(root, UnmountFlags::empty())
        .map_err(|e| Refusal::new("close", still_mounted(root, &e)))?;
    for name in names {
        dm::remove(ctl, name).map_err(|e| Refusal::new("close", still_unlocked(name, &e)))?;
    }
    Ok(())
}

/// What a volume that did not unmount from `root` is told as: open as before.
/// The close comes after the entry's attempt was noted on it.
fn still_mounted(root: &Path, error: &dyn std::fmt::Display) -> String {
    let root = root.display();
    format!(
        "could not unmount the volume: {error}; it is still open at {root}, and this attempt is \
         noted on it"
    )
}

/// What a crypt layer `name` that did not close is told as: the volume is
/// unmounted, and the kernel still holds the layer's keys.
fn still_unlocked(name: &str, error: &dyn std::fmt::Display) -> String {
    format!(
        "could not close the crypt layer {name}: {error}; the volume is unmounted but still \
         unlocked, and this attempt is noted on it"
    )
}

/// The first [`MATCH`] bytes at sector `start` of the disk whose node is
/// `node`, read past the page cache.
pub fn read_first(node: &Path, start: u64) -> io::Result<Vec<u8>> {
    let flags = OFlags::RDONLY | OFlags::DIRECT | OFlags::CLOEXEC | OFlags::NOCTTY;
    let fd = rustix::fs::open(node, flags, Mode::empty())?;
    let mut buf = vec![0u8; 2 * MATCH];
    let window = aligned(&mut buf).ok_or_else(|| io::Error::other("no aligned window"))?;
    let at = start.checked_mul(512).ok_or_else(|| io::Error::other("a start past the disk"))?;
    let mut filled = 0;
    while filled < MATCH {
        let rest = window.get_mut(filled..).ok_or_else(|| io::Error::other("a window"))?;
        match rustix::io::pread(&fd, rest, at + filled as u64)? {
            0 => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            n => filled += n,
        }
    }
    Ok(window.to_vec())
}

#[cfg(test)]
#[path = "close_tests.rs"]
mod tests;
