// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The command line: a verb and its options, nothing else.
//!
//! ```text
//! activate [--kernel <release>]
//! activate --cancel
//! check
//! deactivate
//! emergency            (any line whose verb it is, but its help)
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

/// The options of `nails` that take the next argument as their value.
const VALUE_OPTIONS: [&str; 3] = ["-c", "--config", "--color"];

/// The verb of a line: its first argument that is neither an option nor
/// the value of one ([`VALUE_OPTIONS`]), and the first after a `--`.
fn verb_of(args: &[OsString]) -> Option<&std::ffi::OsStr> {
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let text = word.to_string_lossy();
        if text == "--" {
            return words.next().map(OsString::as_os_str);
        }
        if VALUE_OPTIONS.contains(&text.as_ref()) {
            words.next();
        } else if !text.starts_with('-') {
            return Some(word);
        }
    }
    None
}

/// Whether the line is an emergency: its verb is `emergency`, and it does
/// not ask for the help. Whatever else the line holds (`-q`, `--json`,
/// `-c <path>`, the soft-reboot engine's `--poweroff`, `--reboot` or
/// `--countdown <secs>`, a word after the verb), it powers off: an
/// emergency is never refused for how it was typed.
pub fn is_emergency(args: &[OsString]) -> bool {
    verb_of(args).is_some_and(|verb| verb == "emergency")
        && !args.iter().any(|arg| arg == "--help" || arg == "-h")
}

/// The verbs of the entry, as [`parse`] takes them.
const VERBS: [&str; 11] = [
    "activate",
    "check",
    "deactivate",
    "emergency",
    "status",
    "listen",
    "guard",
    "media",
    "unfence",
    "refence",
    "init",
];

/// The commands of the soft-reboot engine, which the switch to design A
/// removed.
const GONE: [&str; 7] =
    ["recover", "rehearse", "discard", "watch", "sleep-guard", "transition", "guard-device"];

/// The guide that says what replaces the soft-reboot engine's commands and
/// options.
pub const MIGRATION: &str = "docs/switch/migration.md";

/// What to say to a line that is no line of the entry but would have been
/// one of the soft-reboot engine: a command it removed, or a verb of the
/// entry with options it no longer takes (`--json` and the old engine's
/// own among them). `None` for any other line, and for a line that asks
/// for the help, which clap gives.
pub fn retired(args: &[OsString]) -> Option<String> {
    if parse(args).is_some() || args.iter().any(|arg| arg == "--help" || arg == "-h") {
        return None;
    }
    let verb = verb_of(args)?.to_str()?;
    if GONE.contains(&verb) {
        return Some(format!(
            "`{verb}` was a command of the soft-reboot engine, which is gone: {MIGRATION} says what replaces it"
        ));
    }
    VERBS.contains(&verb).then(|| {
        format!(
            "{USAGE}\n`{verb}` takes no other options: those of the soft-reboot engine and --json are gone, see {MIGRATION}"
        )
    })
}

/// The verb the arguments after the program's name ask for, `None` for
/// any other line.
pub fn parse(args: &[OsString]) -> Option<Verb> {
    if is_emergency(args) {
        return Some(Verb::Emergency);
    }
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
