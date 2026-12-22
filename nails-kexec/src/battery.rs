// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! A warning, not a refusal: on battery, UPower's charge history.
//!
//! UPower keeps a history of each battery's charge and rate
//! (`/var/lib/upower/history-*.dat`), a row per change. While a session
//! runs, the decoy's UPower does not: at the decoy's next start the
//! history shows a gap and a charge that dropped by what the session
//! used. On mains power the charge holds, and the gap says less. So
//! `activate` warns when the computer runs on battery while such files
//! exist, and asks for the charger. A power supply it cannot read counts
//! as on battery.

use std::path::Path;

/// Where UPower keeps its history.
pub const UPOWER_DIR: &str = "/var/lib/upower";
/// Where the kernel lists the power supplies.
pub const POWER_SUPPLY: &str = "/sys/class/power_supply";

/// A power supply, as sysfs shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Supply {
    /// `type`: `Mains`, `Battery`, `USB`, ...
    pub kind: String,
    /// `online`, for a supply that has it.
    pub online: Option<String>,
    /// `status`, for a battery.
    pub status: Option<String>,
}

/// Whether the computer runs on battery: it has a battery and no mains or
/// USB supply online, or a battery says it discharges. `None` (unreadable)
/// counts as on battery.
pub fn on_battery(supplies: Option<&[Supply]>) -> bool {
    let Some(supplies) = supplies else { return true };
    let battery = |s: &&Supply| s.kind.trim() == "Battery";
    if !supplies.iter().any(|s| battery(&s)) {
        return false;
    }
    let discharging = supplies
        .iter()
        .filter(battery)
        .any(|s| s.status.as_deref().map(str::trim) == Some("Discharging"));
    let powered = supplies
        .iter()
        .filter(|s| !battery(s))
        .any(|s| s.online.as_deref().map(str::trim) == Some("1"));
    discharging || !powered
}

/// The warning for `history`, the history files found, on battery or not.
pub fn warning(battery: bool, history: &[String]) -> Option<String> {
    let first = history.first()?;
    battery.then(|| {
        format!(
            "warning: this computer runs on battery, and UPower keeps a history of its charge \
             ({UPOWER_DIR}/{first}): the time away shows there as a gap and a drop in charge; \
             connect the charger before you go on"
        )
    })
}

/// The power supplies under `class`; `None` when it cannot be read.
pub fn supplies(class: &Path) -> Option<Vec<Supply>> {
    let entries = match std::fs::read_dir(class) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(Vec::new()),
        entries => entries.ok()?,
    };
    let attribute = |dir: &Path, name: &str| std::fs::read_to_string(dir.join(name));
    let mut found = Vec::new();
    for entry in entries {
        let dir = entry.ok()?.path();
        found.push(Supply {
            kind: attribute(&dir, "type").ok()?,
            online: attribute(&dir, "online").ok(),
            status: attribute(&dir, "status").ok(),
        });
    }
    Some(found)
}

/// The UPower history files in `dir`, read with `O_NOATIME`: none when it
/// does not exist, and `history-unreadable` when it cannot be read.
pub fn history(dir: &Path) -> Vec<String> {
    match crate::pre_entry::names_with(dir, b"history-") {
        Ok(found) => found,
        Err(_) => vec!["history-unreadable".to_owned()],
    }
}

/// The warning for this computer now.
pub fn check() -> Option<String> {
    let history = history(Path::new(UPOWER_DIR));
    warning(on_battery(supplies(Path::new(POWER_SUPPLY)).as_deref()), &history)
}

#[cfg(test)]
#[path = "battery_tests.rs"]
mod tests;
