// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The storage attached at the entry.
//!
//! The entry goes on only while the volume's disk and the machine's own
//! disks are all the storage that holds media. A disk that can be unplugged
//! refuses unless it is the volume's disk: one on USB or FireWire, a memory
//! card whose type is not an eMMC's (`MMC`), a disk whose media is removable,
//! one behind a port the kernel marks removable. The hidden kernel binds it,
//! and though its device program denies it to every program, the bind and
//! the device's own records stay. An optical drive (SCSI type 5) is asked
//! for its medium (`CDROM_DRIVE_STATUS`): only "no disc" passes, wherever it
//! sits. Another disk with no medium (size 0, an empty card reader) passes.
//!
//! The volume's disk may be a USB disk, but not one behind a Thunderbolt or
//! USB4 controller: a PCI function on its path marked removable, or a PCI
//! function on its path above a Thunderbolt host interface (the parent of a
//! `/sys/bus/thunderbolt/devices/domain<n>`) refuses. A tunnelled device
//! can be swapped for another that reaches memory by DMA while the session
//! runs. That also refuses a USB disk in a USB-C port of a discrete
//! Thunderbolt chip, whose USB controller sits below it, and one on the
//! USB controllers of AMD's integrated USB4, which share a bridge with its
//! host interfaces: a false refusal, on the closed side. A disk beside the
//! volume that sits there refuses as unpluggable.
//!
//! Not seen as unpluggable: eSATA and hot-plug SATA (libata marks only
//! removable media), an old removable MMC card (its type is `MMC`, as an
//! eMMC's), and a Thunderbolt disk on firmware that marks no port external
//! and on an integrated controller.

use crate::Refusal;
use crate::drive::controller_dir;
use crate::iommu::is_pci_address;
use nails_fence::sysfs::{DevNum, Sysfs};
use rustix::fs::{Mode, OFlags};
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

fn unreadable(error: &io::Error) -> Refusal {
    Refusal::new("storage-unreadable", format!("cannot read the attached storage: {error}"))
}

/// A file's text, trimmed, `None` where there is none.
fn read_opt(path: &Path) -> io::Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        read => Ok(Some(read?.trim().to_string())),
    }
}

/// The directories from the disk's device up to the sysfs root, then those
/// from its NVMe controller up: a multipath disk hangs below no hardware.
fn path_of(sys: &Sysfs, disk: DevNum) -> io::Result<Vec<PathBuf>> {
    let top = std::fs::canonicalize(&sys.root)?;
    let mut dirs = Vec::new();
    for from in [Some(sys.dir(disk)?), controller_dir(sys, disk)?].into_iter().flatten() {
        let below = from.ancestors().take_while(|dir| *dir != top && dir.starts_with(&top));
        dirs.extend(below.map(Path::to_path_buf));
    }
    Ok(dirs)
}

fn name_of(dir: &Path) -> Option<&str> {
    dir.file_name().and_then(|name| name.to_str())
}

fn is_pci(dir: &Path) -> bool {
    name_of(dir).is_some_and(is_pci_address)
}

/// Every PCI function at or above a Thunderbolt host interface.
fn thunderbolt_functions(sys: &Sysfs) -> io::Result<BTreeSet<PathBuf>> {
    let mut found = BTreeSet::new();
    let entries = match std::fs::read_dir(sys.root.join("bus/thunderbolt/devices")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(found),
        entries => entries?,
    };
    for entry in entries {
        let entry = entry?;
        if !entry.file_name().to_string_lossy().starts_with("domain") {
            continue;
        }
        let domain = std::fs::canonicalize(entry.path())?;
        found.extend(domain.ancestors().filter(|dir| is_pci(dir)).map(Path::to_path_buf));
    }
    Ok(found)
}

/// Whether `disk` is reached through a Thunderbolt or USB4 controller.
pub fn tunnelled(sys: &Sysfs, disk: DevNum) -> io::Result<bool> {
    let controllers = thunderbolt_functions(sys)?;
    for dir in path_of(sys, disk)? {
        if !is_pci(&dir) {
            continue;
        }
        if controllers.contains(&dir)
            || read_opt(&dir.join("removable"))?.as_deref() == Some("removable")
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `dir` is a memory card that is no eMMC: an MMC card's directory
/// (`mmc<n>:<rca>`) whose `type` is not `MMC`.
fn removable_card(dir: &Path) -> io::Result<bool> {
    let is_card = name_of(dir).is_some_and(|name| name.starts_with("mmc") && name.contains(':'));
    if !is_card {
        return Ok(false);
    }
    Ok(read_opt(&dir.join("type"))?.as_deref() != Some("MMC"))
}

/// Whether the whole disk `disk` can be unplugged.
pub fn external(sys: &Sysfs, disk: DevNum) -> io::Result<bool> {
    for (at, dir) in path_of(sys, disk)?.iter().enumerate() {
        // A name that is not text cannot be told: it counts as unpluggable.
        let Some(name) = name_of(dir) else { return Ok(true) };
        let firewire =
            name.strip_prefix("fw").is_some_and(|n| n.starts_with(|c: char| c.is_ascii_digit()));
        if name.starts_with("usb") || firewire || removable_card(dir)? {
            return Ok(true);
        }
        let mark = read_opt(&dir.join("removable"))?;
        if (at == 0 && mark.as_deref() == Some("1")) || mark.as_deref() == Some("removable") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the disk is an optical drive: its SCSI device's `type` is 5.
fn optical(sys: &Sysfs, disk: DevNum) -> io::Result<bool> {
    Ok(read_opt(&sys.dir(disk)?.join("device/type"))?.as_deref() == Some("5"))
}

/// Ask the optical drive `/dev/<name>` for its medium.
pub fn drive_status(name: &str) -> io::Result<i32> {
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let dev = rustix::fs::open(Path::new("/dev").join(name), flags, Mode::empty())?;
    nails_fence::sys::cdrom_drive_status(rustix::fd::AsFd::as_fd(&dev))
}

/// Refuse a volume disk behind a Thunderbolt or USB4 controller, and any
/// other disk that can be unplugged and holds media; `status` asks an
/// optical drive for its medium by its name.
pub fn check_with(
    sys: &Sysfs,
    hidden: DevNum,
    status: impl Fn(&str) -> io::Result<i32>,
) -> Result<(), Refusal> {
    let read = |e: io::Error| unreadable(&e);
    if tunnelled(sys, hidden).map_err(read)? {
        let text = "the volume's disk is reached through a Thunderbolt or USB4 controller, which \
                    lets a device reach memory while the session runs; use a disk inside the \
                    machine or on a USB port that is not on that controller";
        return Err(Refusal::new("disk-tunnel", text));
    }
    let attached = |name: &str| {
        let text = format!("the disk {name} can be unplugged; remove it, then try again");
        Refusal::new("storage-attached", text)
    };
    for (dev, name) in sys.devices().map_err(read)? {
        if dev == hidden || sys.parent(dev).map_err(read)?.is_some() {
            continue;
        }
        if !sys.is_hardware(dev).map_err(read)? {
            continue;
        }
        if optical(sys, dev).map_err(read)? {
            let answer = status(&name).map_err(read)?;
            if answer != nails_fence::sys::CDS_NO_DISC {
                let text = match answer {
                    2 => format!(
                        "the drive {name} has its tray open; close it empty, then try again"
                    ),
                    4 => format!("the drive {name} holds a disc; eject it, then try again"),
                    _ => format!(
                        "the drive {name} does not say that it is empty; wait a moment or eject \
                         it, then try again"
                    ),
                };
                return Err(Refusal::new("storage-attached", text));
            }
            continue;
        }
        if sys.number(dev, "size").map_err(read)? == 0 {
            continue;
        }
        if external(sys, dev).map_err(read)? || tunnelled(sys, dev).map_err(read)? {
            return Err(attached(&name));
        }
    }
    Ok(())
}

/// [`check_with`] the machine's own optical drives.
pub fn check(sys: &Sysfs, hidden: DevNum) -> Result<(), Refusal> {
    check_with(sys, hidden, drive_status)
}

#[cfg(test)]
#[path = "attached_tests.rs"]
mod tests;
