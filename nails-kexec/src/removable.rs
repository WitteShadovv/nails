// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What counts as a removable medium in a session: the one kind of disk
//! `unfence` may open (`media.rs`). The answer is read from the devices
//! above the disk in sysfs, each by its `subsystem` link, and never from the
//! disk's name. It is an allowlist: what is not positively one of the two
//! kinds below is not removable, and neither is what cannot be read.

use std::path::Path;

/// The name of the bus or class of the device at `dir`, by its `subsystem`
/// link; `None` for a directory without one, or one that cannot be read.
fn subsystem(dir: &Path) -> Option<String> {
    let link = std::fs::read_link(dir.join("subsystem")).ok()?;
    link.file_name().and_then(|name| name.to_str()).map(str::to_string)
}

/// The USB interface the SCSI disk's device `device` hangs off: the first
/// device above the SCSI devices (the disk's, its target and its host), when
/// that is one on the USB bus.
fn usb_interface(device: &Path) -> Option<&Path> {
    let mut at = device;
    while let Some(parent) = at.parent() {
        match subsystem(parent).as_deref() {
            Some("scsi") => at = parent,
            Some("usb") => return Some(parent),
            _ => return None,
        }
    }
    None
}

/// Whether the whole disk whose sysfs directory is `dir` is positively a
/// removable medium, by the devices above it and never by its name:
///
/// - a SCSI disk whose SCSI devices (the disk's, its target and its host)
///   hang off a USB interface, as usb-storage and UAS make them;
/// - a memory card on the MMC bus whose type is `SD` (SD, SDHC and SDXC
///   cards; an eMMC and an old MMC card read `MMC`, and the kernel sets no
///   removable mark on a card's disk that could tell those two apart).
///
/// Everything else is not, and so is everything that cannot be read: a SCSI
/// host on a SATA port, on a PCI function or on virtio, an NVMe namespace,
/// a virtio disk, FireWire. A USB disk's port may be inside the machine (a
/// built-in card reader), and the test cannot tell a disk that was plugged
/// in during the session from one that was in the machine before and that
/// the system before the session did not show as a disk with a medium.
pub fn removable(dir: &Path) -> bool {
    let Ok(device) = std::fs::canonicalize(dir.join("device")) else {
        return false;
    };
    match subsystem(&device).as_deref() {
        Some("mmc") => {
            matches!(
                std::fs::read_to_string(device.join("type")).as_deref().map(str::trim),
                Ok("SD")
            )
        }
        Some("scsi") => usb_interface(&device).is_some(),
        _ => false,
    }
}

/// The serial number of the removable disk whose sysfs directory is `dir`:
/// the USB device's, or the memory card's. `None` for a disk that has none,
/// that is no removable medium, or whose serial number cannot be read.
pub fn serial(dir: &Path) -> Option<String> {
    let device = std::fs::canonicalize(dir.join("device")).ok()?;
    let file = match subsystem(&device).as_deref() {
        Some("mmc") => device.join("serial"),
        Some("scsi") => usb_interface(&device)?.parent()?.join("serial"),
        _ => return None,
    };
    let text = std::fs::read_to_string(file).ok()?;
    Some(text.trim().to_string()).filter(|text| !text.is_empty())
}

#[cfg(test)]
#[path = "removable_tests.rs"]
mod tests;
