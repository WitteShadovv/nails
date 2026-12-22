// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The command line: a verb and its options, nothing else.
//!
//! ```text
//! activate [--kernel <release>]
//! activate --cancel
//! check
//! deactivate
//! emergency
//! status
//! listen
//! media
//! unfence <major>:<minor>:<diskseq>
//! init <flake directory>#<configuration>
//! init --clone [--with <directory>]...
//! ```
//!
//! `guard` is the guard's own verb, which `activate` starts, and `refence`
//! the session udev's ([`crate::media`]).

use std::ffi::OsString;

/// What to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verb {
    /// Enter, with the kernel release `--kernel` names.
    Activate { kernel: Option<String> },
    /// Unload a kernel left loaded, and power off: it may hold the keys.
    Cancel,
    /// The readiness report: `activate`'s checks, without entering.
    Check,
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
    /// In a session: list the disks ([`crate::media`]).
    Media,
    /// In a session: open the disk of this identity.
    Unfence { identity: String },
    /// In a session: keep open only what still holds; udev's verb.
    Refence,
    /// Install a NixOS configuration's system onto the volume
    /// ([`crate::init_nixos`]), from the flake reference given.
    Init { source: String },
    /// Copy the running system onto the volume ([`crate::clone`]), with
    /// the directories `--with` adds.
    Clone { with: Vec<String> },
}

/// The usage line.
pub const USAGE: &str = "usage: activate [--kernel <release>] | activate --cancel | check | deactivate | emergency | status | listen | media | unfence <major>:<minor>:<diskseq> | init <flake directory>#<configuration> | init --clone [--with <directory>]...";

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
        ["check"] => Some(Verb::Check),
        ["deactivate"] => Some(Verb::Deactivate),
        ["emergency"] => Some(Verb::Emergency),
        ["listen"] => Some(Verb::Listen),
        ["guard"] => Some(Verb::Guard),
        ["status"] => Some(Verb::Status),
        ["init", "--clone", rest @ ..] => {
            let mut with = Vec::new();
            for pair in rest.chunks(2) {
                match pair {
                    ["--with", dir] if !dir.starts_with('-') => with.push((*dir).to_string()),
                    _ => return None,
                }
            }
            Some(Verb::Clone { with })
        }
        ["media"] => Some(Verb::Media),
        ["unfence", identity] if !identity.starts_with('-') => {
            Some(Verb::Unfence { identity: (*identity).to_string() })
        }
        ["refence"] => Some(Verb::Refence),
        ["init", source] if !source.starts_with('-') => {
            Some(Verb::Init { source: (*source).to_string() })
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "cli_tests.rs"]
mod tests;
