// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! An NVMe drive, as it names itself: its serial number, its model, and
//! whether it keeps the persistent event log (Identify Controller, byte 261,
//! bit 4). nails-kexec's `drives` judges what every drive of the computer
//! says.
//!
//! The drive is asked with Identify alone (nails-fence's
//! `nvme_identify_controller`), never a log read: reading the event log
//! opens a reporting context the drive counts.

use nails_fence::sysfs::{DevNum, Sysfs};
use std::io;
use std::path::{Path, PathBuf};

/// The settings file in the volume, relative to its root.
pub const SETTINGS: &str = "etc/nails/kexec.conf";

/// What an NVMe controller says of itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drive {
    /// Its model number, its words with one blank between them.
    pub model: String,
    /// Its serial number, its words with one blank between them, as the
    /// settings are read.
    pub serial: String,
    /// Whether it keeps the persistent event log.
    pub event_log: bool,
}

/// The fields of an Identify Controller page: SN (bytes 4-23), MN (24-63)
/// and LPA's bit 4 (byte 261). `None` for a page too short, or a serial
/// that is empty or not printable ASCII.
pub fn parse_identify(page: &[u8]) -> Option<Drive> {
    let text = |bytes: &[u8]| {
        let text = std::str::from_utf8(bytes)
            .ok()
            .filter(|t| t.bytes().all(|b| (0x20..0x7f).contains(&b)))?;
        Some(text.split_ascii_whitespace().collect::<Vec<_>>().join(" "))
    };
    let serial = text(page.get(4..24)?).filter(|serial| !serial.is_empty())?;
    let model = text(page.get(24..64)?)?;
    let event_log = page.get(261)? & 0x10 != 0;
    Some(Drive { model, serial, event_log })
}

/// The sysfs directory of the NVMe controller of the whole disk `disk`, or
/// `None` for a disk that is no NVMe namespace. A disk of native multipath
/// hangs below its subsystem, a virtual device, which links its controllers.
/// A namespace shared by more than one controller refuses.
pub fn controller_dir(sys: &Sysfs, disk: DevNum) -> io::Result<Option<PathBuf>> {
    let device = match std::fs::canonicalize(sys.dir(disk)?.join("device")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        device => device?,
    };
    let class = device.parent().and_then(Path::file_name).and_then(|name| name.to_str());
    match class {
        Some("nvme") => Ok(Some(device)),
        Some("nvme-subsystem") => {
            let mut found = Vec::new();
            for entry in std::fs::read_dir(&device)? {
                let name = entry?.file_name().to_string_lossy().into_owned();
                if name
                    .strip_prefix("nvme")
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                {
                    found.push(device.join(name));
                }
            }
            let [one] = found.as_slice() else {
                let text = "the NVMe disk has more than one controller or path, which this \
                            version does not support";
                return Err(io::Error::other(text));
            };
            std::fs::canonicalize(one).map(Some)
        }
        _ => Ok(None),
    }
}

/// Where a walk up to the hardware of the whole disk `disk` starts: at its
/// NVMe controller ([`controller_dir`]), else at the disk itself. A disk of
/// native multipath has no driver and no PCI function above it.
pub fn hardware_dir(sys: &Sysfs, disk: DevNum) -> io::Result<PathBuf> {
    controller_dir(sys, disk)?.map_or_else(|| sys.dir(disk), Ok)
}

/// The NVMe controller of the whole disk `disk`, as `/dev/<name>` and its
/// device number, by [`controller_dir`].
pub fn controller(sys: &Sysfs, disk: DevNum) -> io::Result<Option<(PathBuf, DevNum)>> {
    let Some(controller) = controller_dir(sys, disk)? else { return Ok(None) };
    let name = controller
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::other("a controller name"))?;
    let dev = Sysfs::dev_in(&controller)?;
    Ok(Some((Path::new("/dev").join(name), dev)))
}

#[cfg(test)]
#[path = "drive_tests.rs"]
mod tests;
