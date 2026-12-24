// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! A header on the disk that shows an encrypted volume is there.
//!
//! A LUKS header (`LUKS\xba\xbe` at byte 0) or a BitLocker one (`-FVE-FS-`
//! at byte 3) at the start of the partition the volume lies on, or of the
//! whole disk, tells anyone who reads the disk that a volume is there. The
//! entry onto such a volume goes on only when the volume's settings accept
//! that with the line `accept-visible-header`. A volume with no header on
//! the disk (a VeraCrypt volume, a LUKS volume with its header kept apart,
//! plain dm-crypt) enters.

use crate::Refusal;
use nails_fence::sysfs::{DevNum, Sysfs};
use std::io;
use std::path::{Path, PathBuf};

/// The settings line that accepts a visible header.
pub const ACCEPT: &str = "accept-visible-header";

/// The settings `text` without its [`ACCEPT`] lines.
pub fn without_accept(text: &str) -> String {
    text.lines().filter(|line| line.trim() != ACCEPT).map(|line| format!("{line}\n")).collect()
}

/// Whether the settings `text` hold [`ACCEPT`] as a line of its own.
pub fn accepted(text: &str) -> bool {
    text.lines().any(|line| line.trim() == ACCEPT)
}

/// The kind of header `first`, the first bytes of the volume's partition,
/// starts with, if one this version knows.
pub fn kind(first: &[u8]) -> Option<&'static str> {
    if first.starts_with(b"LUKS\xba\xbe") {
        return Some("LUKS");
    }
    if first.get(3..11) == Some(b"-FVE-FS-".as_slice()) {
        return Some("BitLocker");
    }
    None
}

fn unreadable(error: &io::Error) -> Refusal {
    Refusal::new("stack-unreadable", format!("cannot read the volume's devices: {error}"))
}

/// The node of the whole disk `disk` and the sector its partition number
/// `partition` starts at (0 for the whole disk).
fn place(sys: &Sysfs, disk: DevNum, partition: u32) -> io::Result<(PathBuf, u64)> {
    let mut name = None;
    let mut start = (partition == 0).then_some(0);
    for (dev, dev_name) in sys.devices()? {
        if dev == disk {
            name = Some(dev_name);
        } else if partition != 0
            && sys.parent(dev)? == Some(disk)
            && sys.number(dev, "partition")? == u64::from(partition)
        {
            start = Some(sys.number(dev, "start")?);
        }
    }
    match (name, start) {
        (Some(name), Some(start)) => Ok((Path::new("/dev").join(name), start)),
        _ => Err(io::Error::other("the volume's partition is gone")),
    }
}

/// Refuse a volume whose partition (`partition` of `disk`, 0 for the whole
/// disk) starts with a header [`kind`] knows, unless the settings `text`
/// accept it. `read` reads the first bytes at a sector of a disk node.
pub fn check(
    sys: &Sysfs,
    disk: DevNum,
    partition: u32,
    text: &str,
    read: impl Fn(&Path, u64) -> io::Result<Vec<u8>>,
) -> Result<(), Refusal> {
    if accepted(text) {
        return Ok(());
    }
    match found(sys, disk, partition, read)? {
        None => Ok(()),
        Some(kind) => {
            let text = format!(
                "the volume's partition starts with a {kind} header, which shows anyone who \
                 reads the disk that an encrypted volume is there; accept that with \
                 `{ACCEPT}` in the volume's settings, or use a volume with no header on the disk"
            );
            Err(Refusal::new("visible-header", text))
        }
    }
}

/// The header the partition `partition` of `disk` starts with, by its
/// product's name; `None` for none.
pub fn found(
    sys: &Sysfs,
    disk: DevNum,
    partition: u32,
    read: impl Fn(&Path, u64) -> io::Result<Vec<u8>>,
) -> Result<Option<&'static str>, Refusal> {
    let (node, start) = place(sys, disk, partition).map_err(|e| unreadable(&e))?;
    let first = read(&node, start).map_err(|e| unreadable(&e))?;
    if first.len() < 11 {
        return Err(unreadable(&io::Error::other("the read came back short")));
    }
    Ok(kind(&first))
}

#[cfg(test)]
#[path = "header_tests.rs"]
mod tests;
