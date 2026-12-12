// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The hardware clock on the decoy: its reading, which the configuration
//! carries for `nails-init` to compare with its own ([`read`]), and its
//! driver, which the volume's kernel needs to read it too ([`driver`]).

use rustix::fd::AsFd;
use std::fs::File;
use std::io;
use std::path::Path;

/// The hardware clock's node, the one `nails-init` reads too.
pub const RTC: &str = "/dev/rtc0";
/// The sysfs directory of that clock's device.
pub const DEVICE: &str = "/sys/class/rtc/rtc0/device";

/// The reading of the hardware clock whose node is `node` (`RTC_RD_TIME`),
/// in the seconds nails-fence counts ([`nails_fence::rtc::seconds`]). An
/// error when the node does not open (another program holds it open:
/// `EBUSY`), when the kernel refuses the read, and for a time before 1970
/// or with a field past its range.
pub fn read(node: &Path) -> io::Result<u64> {
    let file = File::open(node)?;
    let time = nails_fence::sys::rtc_read_time(file.as_fd())?;
    let refused = || io::Error::new(io::ErrorKind::InvalidData, "a time before 1970 or past range");
    nails_fence::rtc::seconds(&time).ok_or_else(refused)
}

/// The module name of the driver of the clock device whose sysfs directory
/// is `device`: the name its `driver/module` link points to, or, for a
/// driver built into the running kernel, which has no such link, the
/// driver's own name, which the clock drivers share with their modules
/// (`rtc_cmos`).
pub fn driver(device: &Path) -> io::Result<String> {
    let link = match std::fs::read_link(device.join("driver/module")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => std::fs::read_link(device.join("driver"))?,
        link => link?,
    };
    let name = link.file_name().and_then(|name| name.to_str()).map(String::from);
    name.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "a driver link with no name"))
}

#[cfg(test)]
#[path = "clock_tests.rs"]
mod tests;
