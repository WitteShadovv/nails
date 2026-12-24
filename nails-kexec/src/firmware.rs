// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the machine's firmware may record of an entry.
//!
//! coreboot keeps an event log in flash (its ELOG, which SMBIOS describes
//! with a type 15 table), and the kernel's GSMI driver writes to it: every
//! shutdown, clean or not, beside the firmware's own boot events. The decoy
//! could clear the log, but a clear writes an event of its own, and the
//! session's power-off is logged after the decoy has gone; the gap between
//! the decoy's last shutdown and that power-off is the session. So the
//! entry refuses on such a machine.
//!
//! The SMBIOS tables are read from `/sys/firmware/dmi/tables/DMI`, which the
//! kernel always provides (root only), and their type 15 structures parsed
//! here: a log whose header format is coreboot's (0x88) refuses whatever the
//! BIOS vendor says (Dasharo calls itself `3mdeb`), and a type 15 log on
//! firmware whose vendor is `coreboot` refuses too. A type 15 log of other
//! firmware is its own and refuses nothing. The GSMI driver
//! (`/sys/firmware/gsmi`) refuses on its own.
//!
//! On a machine with a Chrome embedded controller, and on Dell, HP and
//! Lenovo machines, whose firmware keeps logs of its own that no interface
//! names, the entry goes on with a note that the firmware may date it.
//!
//! A server's management controller (a BMC) runs while the computer is off
//! and keeps a dated log of its power (the IPMI system event log), which no
//! host can take back. It shows as an SMBIOS type 38 structure or as the
//! ACPI device `IPI0001`. Like a drive that keeps an event log
//! ([`crate::drives`]) it refuses unless the volume's settings accept
//! it for this computer ([`management`]).

use crate::Refusal;
use std::io;
use std::path::Path;

/// coreboot's event log header format in a type 15 structure.
pub const COREBOOT_LOG: u8 = 0x88;

/// What sysfs says of the firmware.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    /// `/sys/class/dmi/id/bios_vendor`.
    pub bios_vendor: String,
    /// `/sys/class/dmi/id/sys_vendor`.
    pub sys_vendor: String,
    /// The log header format of each SMBIOS type 15 structure.
    pub event_logs: Vec<u8>,
    /// Whether the GSMI driver is there (`/sys/firmware/gsmi`).
    pub gsmi: bool,
    /// Whether a Chrome embedded controller is there (`/sys/class/chromeos/cros_ec`).
    pub chrome_ec: bool,
}

/// The structures of the SMBIOS structure table `table`, each its type and
/// its formatted area, up to its end-of-table structure (type 127). `None`
/// for a table that does not parse.
fn structures(table: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut found = Vec::new();
    let mut at = 0usize;
    while at < table.len() {
        let kind = *table.get(at)?;
        let len = usize::from(*table.get(at + 1)?);
        if len < 4 {
            return None;
        }
        if kind == 127 {
            return Some(found);
        }
        found.push((kind, table.get(at..at + len)?));
        // The strings follow the formatted area and end with two zero bytes.
        let strings = at + len;
        let end = table.get(strings..)?.windows(2).position(|pair| pair == [0, 0])?;
        at = strings + end + 2;
    }
    Some(found)
}

/// The log header formats of the type 15 structures in `table`. `None` for a
/// table that does not parse.
pub fn event_logs(table: &[u8]) -> Option<Vec<u8>> {
    // The log header format is at offset 0x14 of the formatted area.
    let logs = structures(table)?.into_iter().filter(|(kind, _)| *kind == 15);
    logs.map(|(_, area)| area.get(0x14).copied()).collect()
}

/// Whether `table` holds a type 38 structure (an IPMI device). `None` for a
/// table that does not parse.
pub fn ipmi(table: &[u8]) -> Option<bool> {
    Some(structures(table)?.iter().any(|(kind, _)| *kind == 38))
}

fn text(path: &Path) -> io::Result<String> {
    match std::fs::read_to_string(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        read => Ok(read?.trim().to_string()),
    }
}

/// Read the facts below the sysfs root `sys`.
pub fn read(sys: &Path) -> io::Result<Facts> {
    let table = std::fs::read(sys.join("firmware/dmi/tables/DMI"))?;
    let event_logs =
        event_logs(&table).ok_or_else(|| io::Error::other("the SMBIOS table does not parse"))?;
    Ok(Facts {
        bios_vendor: text(&sys.join("class/dmi/id/bios_vendor"))?,
        sys_vendor: text(&sys.join("class/dmi/id/sys_vendor"))?,
        event_logs,
        gsmi: nails_core::nomount::try_exists(&sys.join("firmware/gsmi"))?,
        chrome_ec: nails_core::nomount::try_exists(&sys.join("class/chromeos/cros_ec"))?,
    })
}

/// Refuse a machine whose firmware keeps a log the kernel writes; else the
/// note to print, if its firmware may date the entry.
pub fn judge(facts: &Facts) -> Result<Option<String>, Refusal> {
    let coreboot = facts.bios_vendor.to_ascii_lowercase().contains("coreboot");
    let logs = !facts.event_logs.is_empty();
    if facts.gsmi || facts.event_logs.contains(&COREBOOT_LOG) || (coreboot && logs) {
        let text = "this machine's firmware keeps an event log in flash that records every \
                    shutdown and boot, which would date the session; it is not supported";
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

/// Whether the ACPI devices in `devices` (`/sys/bus/acpi/devices`) hold an
/// IPMI interface; none where there is no ACPI.
fn acpi_ipmi(devices: &Path) -> io::Result<bool> {
    let entries = match std::fs::read_dir(devices) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        entries => entries?,
    };
    for entry in entries {
        if entry?.file_name().to_string_lossy().starts_with("IPI0001:") {
            return Ok(true);
        }
    }
    Ok(false)
}

fn unreadable(e: io::Error) -> Refusal {
    Refusal::new("unreadable", format!("cannot tell whether a controller logs its power: {e}"))
}

/// The computer's system UUID as `accept-controller-log` names it.
pub fn uuid(sys: &Path) -> Result<String, Refusal> {
    let uuid = text(&sys.join("class/dmi/id/product_uuid")).map_err(unreadable)?;
    Ok(if uuid.is_empty() { "unknown".to_string() } else { uuid.to_ascii_lowercase() })
}

/// Refuse a computer with a management controller, below the sysfs root
/// `sys`, unless `accepted` names the computer's system UUID (`unknown` for
/// one that shows none). A read that fails refuses.
pub fn management(sys: &Path, accepted: &[String]) -> Result<(), Refusal> {
    let table = std::fs::read(sys.join("firmware/dmi/tables/DMI")).map_err(unreadable)?;
    let listed = ipmi(&table)
        .ok_or_else(|| unreadable(io::Error::other("the SMBIOS table does not parse")))?;
    if !listed && !acpi_ipmi(&sys.join("bus/acpi/devices")).map_err(unreadable)? {
        return Ok(());
    }
    let uuid = uuid(sys)?;
    if accepted.contains(&uuid) {
        return Ok(());
    }
    let text = format!(
        "this computer has a management controller (IPMI), which keeps a dated log of every \
         start and power-off; accept that with `accept-controller-log {uuid}` in the volume's \
         settings, or use a computer without one"
    );
    Err(Refusal::new("management-log", text))
}

/// [`judge`] the facts read below `sys`; a read that fails refuses.
pub fn check(sys: &Path) -> Result<Option<String>, Refusal> {
    let facts = read(sys).map_err(|e| {
        Refusal::new("unreadable", format!("cannot read the firmware's SMBIOS tables: {e}"))
    })?;
    judge(&facts)
}

#[cfg(test)]
#[path = "firmware_tests.rs"]
mod tests;
