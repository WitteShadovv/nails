// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The note for a computer that runs on its battery.
//!
//! UPower, which GNOME and KDE Plasma run, writes the battery's charge with
//! the time to `/var/lib/upower/history-charge-*.dat` on the decoy, about
//! every ten minutes and when it stops. A session on battery leaves a last
//! charge before the entry and a lower one after the decoy's next start,
//! across a time in which the decoy says the computer was off. Nothing can
//! put that charge back but the charger, so `activate` says so before its
//! question, and does not refuse.

use std::io;
use std::path::Path;

/// Where the kernel lists the batteries and chargers.
pub const POWER_SUPPLY: &str = "class/power_supply";

/// What the operator is told on battery.
pub const NOTE: &str = "Warning: this computer runs on its battery. This system keeps a history of \
                        the battery's charge, which will show the charge falling while the computer \
                        seems to be off, and nothing here can undo that. Plug in the charger now, \
                        and leave it plugged in until the computer is off again.";

/// [`NOTE`] when a battery of the computer discharges, below the sysfs root
/// `sys`. A battery of a mouse or another device (`scope` `Device`) does not
/// count; one whose state does not read does.
pub fn note(sys: &Path) -> Option<&'static str> {
    let discharges = |supply: &Path| {
        let read = |name: &str| std::fs::read_to_string(supply.join(name));
        let is = |name: &str, value: &str| read(name).is_ok_and(|text| text.trim() == value);
        is("type", "Battery")
            && !is("scope", "Device")
            && read("status").map_or_else(
                |e| e.kind() != io::ErrorKind::NotFound,
                |status| status.trim() == "Discharging",
            )
    };
    // No such directory: a computer without batteries.
    let supplies = std::fs::read_dir(sys.join(POWER_SUPPLY)).ok()?;
    supplies.flatten().any(|supply| discharges(&supply.path())).then_some(NOTE)
}

#[cfg(test)]
#[path = "battery_tests.rs"]
mod tests;
