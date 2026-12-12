// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The drive the volume lies on, and its persistent event log.
//!
//! An NVMe drive that keeps the persistent event log (Identify Controller,
//! byte 261, bit 4) records for its whole life that another kernel took
//! the drive over seconds after the decoy shut down, and for how long. The
//! entry onto such a drive goes on only when the volume's settings accept
//! that record for this very drive, by its serial number: a line
//! `accept-drive-log <serial>` in the settings file. Another drive, or none
//! accepted, refuses. A drive without the log, and a disk that is no NVMe
//! drive, enter.
//!
//! The drive is asked with Identify alone (nails-fence's
//! `nvme_identify_controller`), never a log read: reading the event log
//! opens a reporting context the drive counts.

use crate::Refusal;
use nails_fence::sysfs::{DevNum, Sysfs};
use std::io;
use std::path::{Path, PathBuf};

/// The settings file in the volume, relative to its root.
pub const SETTINGS: &str = "etc/nails/kexec.conf";

/// What an NVMe controller says of itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drive {
    /// Its model number, trimmed.
    pub model: String,
    /// Its serial number, trimmed.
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
        Some(text.trim().to_string())
    };
    let serial = text(page.get(4..24)?).filter(|serial| !serial.is_empty())?;
    let model = text(page.get(24..64)?)?;
    let event_log = page.get(261)? & 0x10 != 0;
    Some(Drive { model, serial, event_log })
}

/// The NVMe controller of the whole disk `disk`, as `/dev/<name>` and its
/// device number, or `None` for a disk that is no NVMe namespace. A
/// namespace shared by more than one controller refuses.
pub fn controller(sys: &Sysfs, disk: DevNum) -> io::Result<Option<(PathBuf, DevNum)>> {
    let device = match std::fs::canonicalize(sys.dir(disk)?.join("device")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        device => device?,
    };
    let class = device.parent().and_then(Path::file_name).and_then(|name| name.to_str());
    let controller = match class {
        Some("nvme") => device,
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
                return Err(io::Error::other("an NVMe namespace on more than one controller"));
            };
            std::fs::canonicalize(one)?
        }
        _ => return Ok(None),
    };
    let name = controller
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::other("a controller name"))?;
    let dev = Sysfs::dev_in(&controller)?;
    Ok(Some((Path::new("/dev").join(name), dev)))
}

/// The serial numbers whose drive-log record the settings `text` accept.
/// Blank lines and `#` lines are skipped; any other line refuses.
pub fn accepted(text: &str) -> Result<Vec<String>, Refusal> {
    let mut serials = Vec::new();
    for line in
        text.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        match line.split_ascii_whitespace().collect::<Vec<_>>().as_slice() {
            ["accept-drive-log", serial] => serials.push((*serial).to_string()),
            // Read by `header`.
            [crate::header::ACCEPT] => {}
            _ => {
                let text =
                    format!("the volume's settings hold a line this version does not read: {line}");
                return Err(Refusal::new("settings-line", text));
            }
        }
    }
    Ok(serials)
}

/// Refuse a drive that keeps the event log unless `accepted` names its
/// serial.
pub fn check(drive: Option<&Drive>, accepted: &[String]) -> Result<(), Refusal> {
    match drive {
        Some(drive) if drive.event_log && !accepted.contains(&drive.serial) => {
            let text = format!(
                "the disk {} ({}) keeps a persistent event log, which dates every entry; \
                 accept that with `accept-drive-log {}` in the volume's settings, or use \
                 a disk without one",
                drive.model, drive.serial, drive.serial
            );
            Err(Refusal::new("drive-log", text))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
#[path = "drive_tests.rs"]
mod tests;
