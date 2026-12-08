// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The command line: a verb and its options, nothing else.
//!
//! ```text
//! activate [--kernel <release>]
//! activate --cancel
//! deactivate
//! emergency
//! ```
//!
//! `guard` is the unload guard's own verb, which `activate` starts.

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
    /// The unload guard.
    Guard,
}

/// The usage line.
pub const USAGE: &str =
    "usage: activate [--kernel <release>] | activate --cancel | deactivate | emergency";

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
        ["guard"] => Some(Verb::Guard),
        _ => None,
    }
}

#[cfg(test)]
#[path = "cli_tests.rs"]
mod tests;
