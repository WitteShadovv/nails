// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Block devices as sysfs describes them, and their numbers. Every read
//! that fails is an error: nothing here turns an unreadable attribute into a
//! default.

use crate::{invalid, refuse};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

/// A device number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DevNum {
    /// Major number.
    pub major: u32,
    /// Minor number.
    pub minor: u32,
}

impl DevNum {
    /// Parse `major:minor`, as sysfs' `dev` attribute holds it.
    pub fn parse(text: &str) -> io::Result<Self> {
        let number = |part: &str| part.parse::<u32>().map_err(|_| invalid(text));
        let (major, minor) = text.trim().split_once(':').ok_or_else(|| invalid(text))?;
        Ok(Self { major: number(major)?, minor: number(minor)? })
    }

    /// From an `st_rdev` or `st_dev`.
    pub fn from_raw(raw: u64) -> Self {
        Self { major: rustix::fs::major(raw), minor: rustix::fs::minor(raw) }
    }

    /// As an `st_rdev`, for `mknod`.
    pub fn raw(self) -> u64 {
        rustix::fs::makedev(self.major, self.minor)
    }

    /// The kernel's 32-bit encoding (`new_encode_dev`), which device-mapper
    /// reads and writes: 12 bits of major, 20 of minor.
    pub fn encode(self) -> io::Result<u64> {
        refuse(self.major >= 1 << 12 || self.minor >= 1 << 20, self)?;
        let (major, minor) = (u64::from(self.major), u64::from(self.minor));
        Ok((minor & 0xff) | (major << 8) | ((minor & !0xff) << 12))
    }

    /// The inverse of [`DevNum::encode`].
    pub fn decode(raw: u64) -> io::Result<Self> {
        let raw = u32::try_from(raw).map_err(|_| invalid(raw))?;
        Ok(Self { major: (raw & 0xfff00) >> 8, minor: (raw & 0xff) | ((raw >> 12) & 0xfff00) })
    }
}

impl fmt::Display for DevNum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.major, self.minor)
    }
}

/// Where sysfs describes block devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sysfs {
    /// The sysfs root, `/sys` on a running system.
    pub root: PathBuf,
}

impl Sysfs {
    /// The device's directory.
    pub fn dir(&self, dev: DevNum) -> io::Result<PathBuf> {
        std::fs::canonicalize(self.root.join("dev/block").join(dev.to_string()))
    }

    /// The device number a device directory names.
    pub fn dev_in(dir: &Path) -> io::Result<DevNum> {
        DevNum::parse(&std::fs::read_to_string(dir.join("dev"))?)
    }

    /// An attribute of the device, trimmed.
    pub fn attr(&self, dev: DevNum, name: &str) -> io::Result<String> {
        Ok(std::fs::read_to_string(self.dir(dev)?.join(name))?.trim().to_string())
    }

    /// A numeric attribute of the device (`size`, `start`, `partition`, `ro`).
    pub fn number(&self, dev: DevNum, name: &str) -> io::Result<u64> {
        let text = self.attr(dev, name)?;
        text.parse().map_err(|_| invalid(text))
    }

    /// The disk a partition is on, or `None` for a whole disk.
    pub fn parent(&self, dev: DevNum) -> io::Result<Option<DevNum>> {
        let dir = self.dir(dev)?;
        if !dir.join("partition").try_exists()? {
            return Ok(None);
        }
        let disk = dir.parent().ok_or_else(|| invalid(dir.display()))?;
        Self::dev_in(disk).map(Some)
    }

    /// Whether hardware sits below the device (it, or its disk, has a
    /// `device` link): false for loop, device-mapper, md, zram and ram disks.
    pub fn is_hardware(&self, dev: DevNum) -> io::Result<bool> {
        if let Some(disk) = self.parent(dev)? {
            return self.is_hardware(disk);
        }
        self.dir(dev)?.join("device").try_exists()
    }

    /// Every block device: its number and kernel name, by number. One the
    /// kernel hides (its `hidden` reads 1: the path of an NVMe drive behind
    /// its multipath disk) has no number, so nothing can open it, and is
    /// left out. Any other device without a number is an error.
    pub fn devices(&self) -> io::Result<Vec<(DevNum, String)>> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(self.root.join("class/block"))? {
            let entry = entry?;
            let hidden = std::fs::read_to_string(entry.path().join("hidden"));
            match (Self::dev_in(&entry.path()), hidden.as_deref().map(str::trim)) {
                (Err(e), Ok("1")) if e.kind() == io::ErrorKind::NotFound => {}
                (dev, _) => found.push((dev?, entry.file_name().to_string_lossy().into_owned())),
            }
        }
        found.sort();
        Ok(found)
    }

    /// The TPM character devices: the number in `dev` of every entry of
    /// `class/tpm` and `class/tpmrm`, by number. A class the kernel does not
    /// have adds none; any other read that fails is an error.
    pub fn tpm_devices(&self) -> io::Result<Vec<DevNum>> {
        let mut found = Vec::new();
        for class in ["class/tpm", "class/tpmrm"] {
            let entries = match std::fs::read_dir(self.root.join(class)) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                entries => entries?,
            };
            for entry in entries {
                found.push(Self::dev_in(&entry?.path())?);
            }
        }
        found.sort();
        Ok(found)
    }
}

#[cfg(test)]
#[path = "sysfs_tests.rs"]
mod tests;
