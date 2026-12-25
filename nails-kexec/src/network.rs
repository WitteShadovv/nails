// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The network mode on both sides of the entry. `activate` refuses a volume
//! whose settings ask for a mode ([`crate::settings`]) that the system it
//! boots was not built with: the module writes a marker into that system
//! ([`MARKER`]), so a setting added after the last `init` is caught. The
//! refusal does not name the mode, since it reaches the decoy's terminal.
//! Inside the session, `status` shows the mode, whether its packet filter
//! loaded and whether tor runs; on the decoy, whose system has no marker,
//! it adds nothing.

use crate::Refusal;
use crate::settings::Network;
use nails_enter::kernel::{self, PROFILE, PROFILE_INIT};
use rustix::fd::BorrowedFd;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// The marker the mode's module writes, relative to the system's top.
pub const MARKER: &str = "etc/nails/network-mode";

/// The text of the marker of the system that `init` (the init path `pick`
/// chose) starts, in the volume open as `root`; `None` when it has none.
/// A Nix profile's system keeps it below the profile, any other system at
/// the volume's top.
pub fn marker_of(root: BorrowedFd<'_>, init: &str) -> Result<Option<String>, Refusal> {
    let path =
        if init == PROFILE_INIT { format!("{PROFILE}/{MARKER}") } else { MARKER.to_string() };
    let unreadable = |e: io::Error| {
        Refusal::new("unreadable", format!("cannot read the system's settings: {e}"))
    };
    let file = match kernel::open_in(root, &path, rustix::fs::OFlags::RDONLY) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        file => file.map_err(unreadable)?,
    };
    let mut text = String::new();
    File::from(file).read_to_string(&mut text).map_err(unreadable)?;
    Ok(Some(text))
}

/// Refuse when the settings ask for the mode `wanted` and the system's
/// marker (`marker`, `None` for none) does not name it.
pub fn fits(wanted: Network, marker: Option<&str>) -> Result<(), Refusal> {
    if wanted == Network::None || marker.map(str::trim) == Some(wanted.name()) {
        return Ok(());
    }
    Err(Refusal::new(
        "network-mode",
        "the volume's settings ask for a network mode the system was not built with: run init again",
    ))
}

/// Refuse a system the volume open as `root` starts by `init` when it was
/// not built with the mode `wanted` its settings ask for. Reads only the
/// volume.
pub fn check(root: BorrowedFd<'_>, wanted: Network, init: &str) -> Result<(), Refusal> {
    match wanted {
        Network::None => Ok(()),
        _ => fits(wanted, marker_of(root, init)?.as_deref()),
    }
}

/// What the mode does not hide, shown with the mode's row.
pub const WARNING: &[&str] = &[
    "Tor mode hides where you connect. It does not hide that you use Tor. Your internet provider",
    "and the local network see that this computer talks to Tor, and when. If the computer's",
    "everyday system never uses Tor, Tor appears on your line only while a session runs: a",
    "record outside this computer which dates your sessions, and which nothing on this computer",
    "can remove. Turn this mode on only if the everyday system also uses Tor regularly, in a way",
    "you can explain. Otherwise leave it off.",
    "This is not Tails. Browse with Tor Browser inside the session. The local network still sees",
    "this computer's MAC address and name, and devices on it stay reachable without Tor.",
];

/// The rows `status` adds for the running system's marker `marker` (`None`
/// on a system without one, which adds none), whether the packet filter's
/// unit is active (`rules`) and whether tor's is (`tor`).
pub fn status(marker: Option<&str>, rules: bool, tor: bool) -> Vec<String> {
    let Some(mode) = marker.map(str::trim) else { return Vec::new() };
    // The units' states, not the rules themselves: root can flush the rules
    // under an active unit, and a stopped unit leaves them in place.
    let rules = if rules { "active" } else { "not active" };
    let tor = if tor { "running" } else { "not running" };
    let mut rows = vec![format!(
        "network mode {}: packet filter unit {rules}, tor {tor}",
        mode.escape_debug()
    )];
    rows.extend(WARNING.iter().map(|line| (*line).to_string()));
    rows
}

/// The marker of the running system, below `top` (`/`).
pub fn running_marker(top: &Path) -> Result<Option<String>, Refusal> {
    match std::fs::read_to_string(top.join(MARKER)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => {
            Err(Refusal::new("unreadable", format!("cannot read the system's settings: {e}")))
        }
        Ok(text) => Ok(Some(text)),
    }
}

/// [`status`] of the running system: its marker below `top` (`/`), and the
/// units' states as `active` tells them.
pub fn running_status(top: &Path, active: impl Fn(&str) -> bool) -> Result<Vec<String>, Refusal> {
    let marker = running_marker(top)?;
    if marker.is_none() {
        return Ok(Vec::new());
    }
    Ok(status(marker.as_deref(), active("ferm.service"), active("tor.service")))
}

#[cfg(test)]
#[path = "network_tests.rs"]
mod tests;
