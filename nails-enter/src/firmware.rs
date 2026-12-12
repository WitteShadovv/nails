// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the machine's firmware may record of an entry.
//!
//! coreboot keeps an event log in flash (its ELOG, which SMBIOS describes
//! with a type 15 table), and the kernel's GSMI driver writes to it: a
//! kernel start, a clean or unclean stop. On such a machine the entry
//! refuses, since the decoy cannot read or clear that log. A type 15 table
//! under other firmware is the BIOS's own and refuses nothing.
//!
//! On machines whose firmware is known to keep logs of its own that no
//! interface names (an embedded controller of a Chromebook, a Dell, HP or
//! Lenovo machine), the entry goes on with a notice that the firmware may
//! date it.

use crate::Refusal;
use std::io;
use std::path::Path;

/// What sysfs says of the firmware.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    /// `/sys/class/dmi/id/bios_vendor`.
    pub bios_vendor: String,
    /// `/sys/class/dmi/id/sys_vendor`.
    pub sys_vendor: String,
    /// Whether SMBIOS holds a type 15 table (`/sys/firmware/dmi/entries/15-<n>`).
    pub event_log: bool,
    /// Whether the GSMI driver is there (`/sys/firmware/gsmi`).
    pub gsmi: bool,
    /// Whether a Chrome embedded controller is there (`/sys/class/chromeos/cros_ec`).
    pub chrome_ec: bool,
}

fn text(path: &Path) -> io::Result<String> {
    match std::fs::read_to_string(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        read => Ok(read?.trim().to_string()),
    }
}

fn exists(path: &Path) -> io::Result<bool> {
    path.try_exists()
}

/// Read the facts below the sysfs root `sys`.
pub fn read(sys: &Path) -> io::Result<Facts> {
    let mut event_log = false;
    match std::fs::read_dir(sys.join("firmware/dmi/entries")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        entries => {
            for entry in entries? {
                event_log |= entry?.file_name().to_string_lossy().starts_with("15-");
            }
        }
    }
    Ok(Facts {
        bios_vendor: text(&sys.join("class/dmi/id/bios_vendor"))?,
        sys_vendor: text(&sys.join("class/dmi/id/sys_vendor"))?,
        event_log,
        gsmi: exists(&sys.join("firmware/gsmi"))?,
        chrome_ec: exists(&sys.join("class/chromeos/cros_ec"))?,
    })
}

/// Refuse a machine whose firmware keeps a log the kernel writes; else the
/// notice to print, if its firmware may date the entry.
pub fn judge(facts: &Facts) -> Result<Option<String>, Refusal> {
    let coreboot = facts.bios_vendor.to_ascii_lowercase().contains("coreboot");
    if facts.gsmi || (coreboot && facts.event_log) {
        let text = "this machine's firmware keeps an event log in flash that records every \
                    kernel start and stop, which the entry cannot clear; it is not supported";
        return Err(Refusal::new("firmware-log", text));
    }
    let vendor = facts.sys_vendor.to_ascii_lowercase();
    let dated = facts.chrome_ec
        || ["dell", "hp", "hewlett-packard", "lenovo"]
            .iter()
            .any(|name| vendor == *name || vendor.starts_with(&format!("{name} ")));
    Ok(dated.then(|| {
        "note: this machine's firmware may keep its own record of when it ran, which can date \
         the session"
            .to_string()
    }))
}

/// [`judge`] the facts read below `sys`; a read that fails refuses.
pub fn check(sys: &Path) -> Result<Option<String>, Refusal> {
    let facts = read(sys).map_err(|e| {
        Refusal::new("unreadable", format!("cannot read the firmware's description: {e}"))
    })?;
    judge(&facts)
}

#[cfg(test)]
#[path = "firmware_tests.rs"]
mod tests;
