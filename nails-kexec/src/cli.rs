// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The command line: a verb and its options, nothing else.
//!
//! ```text
//! activate [--kernel <release>]
//! activate --cancel
//! deactivate
//! emergency
//! status
//! listen
//! init <flake directory>#<configuration>
//! ```
//!
//! `guard` is the guard's own verb, which `activate` starts.

use std::ffi::OsString;

/// What to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verb {
    /// Enter, with the kernel release `--kernel` names.
    Activate { kernel: Option<String> },
    /// Unload a kernel left loaded, and power off: it may hold the keys.
    Cancel,
    /// Power off through systemd.
    Deactivate,
    /// Power off at once.
    Emergency,
    /// Power off at once on the chord or a lid's close
    /// ([`crate::endings`]), in the session.
    Listen,
    /// The guard.
    Guard,
    /// Show the last entry and whether a kernel is loaded.
    Status,
    /// Install a NixOS configuration's system onto the volume
    /// ([`crate::init_nixos`]), from the flake reference given.
    Init { source: String },
}

/// The usage line.
pub const USAGE: &str = "usage: activate [--kernel <release>] | activate --cancel | deactivate | emergency | status | listen | init <flake directory>#<configuration>";

/// The verb the arguments after the program's name ask for, `None` for
/// any other line.
pub fn parse(args: &[OsString]) -> Option<Verb> {
    let args: Vec<&str> = args.iter().map(|arg| arg.to_str()).collect::<Option<_>>()?;
    match args.as_slice() {
        ["activate"] => Some(Verb::Activate { kernel: None }),
        ["activate", "--kernel", release] if !release.is_empty() && !release.starts_with('-') => {
            Some(Verb::Activate { kernel: Some((*release).to_string()) })
        }
        ["activate", "--cancel"] => Some(Verb::Cancel),
        ["deactivate"] => Some(Verb::Deactivate),
        ["emergency"] => Some(Verb::Emergency),
        ["listen"] => Some(Verb::Listen),
        ["guard"] => Some(Verb::Guard),
        ["status"] => Some(Verb::Status),
        ["init", source] if !source.starts_with('-') => {
            Some(Verb::Init { source: (*source).to_string() })
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "cli_tests.rs"]
mod tests;
