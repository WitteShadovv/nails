// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The volume's settings file ([`nails_enter::drive::SETTINGS`]), one
//! setting per line; blank lines and `#` lines are skipped, and any other
//! line refuses, so an older version never ignores a setting it does not
//! read:
//!
//! - `accept-drive-log <serial>`: the drive with that serial number, which may
//!   hold blanks, may keep its persistent event log ([`crate::drives`]);
//! - `accept-controller-log <uuid>`: the computer with that system UUID may
//!   have a management controller that logs its power
//!   ([`crate::firmware::management`]);
//! - `network tor`: the volume's system runs the network mode its module
//!   ([`crate::init_nixos::TOR_MODULE`]) sets up. `init` builds the system
//!   with it, and `activate` refuses a system built without it;
//! - `identity own`: the volume's system shows the network its own host name
//!   and machine-id, and the network can tell the two apart. Without it, every
//!   entry hands it this computer's ([`crate::identity`]).

use crate::Refusal;

/// The network mode the settings ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Network {
    /// The configuration's own network.
    #[default]
    None,
    /// Every connection through a local tor, behind its packet filter.
    Tor,
}

impl Network {
    /// The mode's name, as the module's option and its marker spell it.
    pub fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Tor => "tor",
        }
    }
}

/// Whose identity the volume's system shows the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Identity {
    /// This computer's everyday system's, handed over at every entry.
    #[default]
    Shared,
    /// Its own.
    Own,
}

impl Identity {
    /// Its name, as the module's option spells it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Shared => "shared",
            Self::Own => "own",
        }
    }
}

/// What the settings file says.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Settings {
    /// The serial numbers whose drive-log record is accepted.
    pub serials: Vec<String>,
    /// The system UUIDs whose management controller's log is accepted.
    pub controllers: Vec<String>,
    /// The network mode.
    pub network: Network,
    /// Whose identity the network sees.
    pub identity: Identity,
}

/// The settings `text` holds.
pub fn read(text: &str) -> Result<Settings, Refusal> {
    let mut settings = Settings::default();
    for line in
        text.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        match line.split_ascii_whitespace().collect::<Vec<_>>().as_slice() {
            ["accept-drive-log", serial @ ..] if !serial.is_empty() => {
                settings.serials.push(serial.join(" "));
            }
            ["accept-controller-log", uuid] => {
                settings.controllers.push(uuid.to_ascii_lowercase());
            }
            ["network", "tor"] => settings.network = Network::Tor,
            ["identity", "own"] => settings.identity = Identity::Own,
            // Read by `header::check` from the whole text.
            [crate::header::ACCEPT] => {}
            _ => {
                let text =
                    format!("the volume's settings hold a line this version does not read: {line}");
                return Err(Refusal::new("settings-line", text));
            }
        }
    }
    Ok(settings)
}

#[cfg(test)]
#[path = "settings_tests.rs"]
mod tests;
