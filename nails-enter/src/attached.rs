// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The storage attached at the entry.
//!
//! The entry goes on only while the hidden disk and the machine's own
//! disks are all the storage there is. A disk that can be unplugged (one on
//! USB or an SD card (an eMMC is soldered in), one that says its media is removable, one behind a
//! port the kernel marks removable) refuses while it holds media, unless it
//! is the hidden disk: a disk plugged in for the session would be bound and
//! written by the hidden system with no fence of the decoy's for it.
//!
//! The hidden disk itself may be a USB disk, but not one reached through a
//! PCIe tunnel (Thunderbolt, USB4): every PCI device on its path must not be
//! marked removable, since a tunnelled device can be swapped for another
//! that reaches memory by DMA while the session runs.
//!
//! Both read sysfs: a block device's `removable` (1 for removable media)
//! and a device's `removable` (`removable` below a port marked external,
//! `fixed` or `unknown` otherwise, absent where the bus does not say).

use crate::Refusal;
use nails_fence::sysfs::{DevNum, Sysfs};
use std::io;
use std::path::{Path, PathBuf};

fn unreadable(error: &io::Error) -> Refusal {
    Refusal::new("storage-unreadable", format!("cannot read the attached storage: {error}"))
}

/// A `removable` attribute in `dir`, `None` where there is none.
fn removable(dir: &Path) -> io::Result<Option<String>> {
    match std::fs::read_to_string(dir.join("removable")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        read => Ok(Some(read?.trim().to_string())),
    }
}

/// The directories from the disk's device up to the sysfs root.
fn path_of(sys: &Sysfs, disk: DevNum) -> io::Result<Vec<PathBuf>> {
    let top = std::fs::canonicalize(&sys.root)?;
    let mut dirs = Vec::new();
    let mut at = Some(sys.dir(disk)?);
    while let Some(dir) = at {
        if dir == top || !dir.starts_with(&top) {
            break;
        }
        at = dir.parent().map(Path::to_path_buf);
        dirs.push(dir);
    }
    Ok(dirs)
}

/// Whether the device a directory names is a PCI function: its name is
/// `<domain>:<bus>:<slot>.<function>` in hexadecimal.
fn is_pci(dir: &Path) -> bool {
    let Some(name) = dir.file_name().and_then(|name| name.to_str()) else { return false };
    let hex =
        |part: &str, len: usize| part.len() == len && part.bytes().all(|b| b.is_ascii_hexdigit());
    match name.split([':', '.']).collect::<Vec<_>>().as_slice() {
        [domain, bus, slot, function] => {
            hex(domain, 4) && hex(bus, 2) && hex(slot, 2) && hex(function, 1)
        }
        _ => false,
    }
}

/// Whether a PCI function on the path of `disk` is marked removable: the
/// disk is reached through a PCIe tunnel.
pub fn tunnelled(sys: &Sysfs, disk: DevNum) -> io::Result<bool> {
    for dir in path_of(sys, disk)? {
        if is_pci(&dir) && removable(&dir)?.as_deref() == Some("removable") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `dir` is an MMC card whose `type` is `SD`: an eMMC (`MMC`) is
/// soldered in.
fn sd_card(dir: &Path) -> io::Result<bool> {
    match std::fs::read_to_string(dir.join("type")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        read => Ok(read?.trim() == "SD"),
    }
}

/// Whether the whole disk `disk` can be unplugged.
pub fn external(sys: &Sysfs, disk: DevNum) -> io::Result<bool> {
    for (at, dir) in path_of(sys, disk)?.iter().enumerate() {
        // A name that is not text cannot be told: it counts as unpluggable.
        let Some(name) = dir.file_name().and_then(|name| name.to_str()) else { return Ok(true) };
        if name.starts_with("usb") || (name.starts_with("mmc") && sd_card(dir)?) {
            return Ok(true);
        }
        let mark = removable(dir)?;
        if (at == 0 && mark.as_deref() == Some("1")) || mark.as_deref() == Some("removable") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Refuse a hidden disk behind a PCIe tunnel, and any other disk that can
/// be unplugged and holds media.
pub fn check(sys: &Sysfs, hidden: DevNum) -> Result<(), Refusal> {
    let read = |e: io::Error| unreadable(&e);
    if tunnelled(sys, hidden).map_err(read)? {
        let text = "the volume's disk is reached through a Thunderbolt or USB4 tunnel, which \
                    lets a device reach memory while the session runs; use a disk on USB or \
                    inside the machine";
        return Err(Refusal::new("disk-tunnel", text));
    }
    for (dev, name) in sys.devices().map_err(read)? {
        if dev == hidden || sys.parent(dev).map_err(read)?.is_some() {
            continue;
        }
        if !sys.is_hardware(dev).map_err(read)? || sys.number(dev, "size").map_err(read)? == 0 {
            continue;
        }
        if external(sys, dev).map_err(read)? {
            let text = format!("the disk {name} can be unplugged; remove it, then try again");
            return Err(Refusal::new("storage-attached", text));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "attached_tests.rs"]
mod tests;
