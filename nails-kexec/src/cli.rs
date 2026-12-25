// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The command line: a verb and its options, nothing else.
//!
//! ```text
//! activate [--kernel <release>]
//! activate --cancel
//! check [--kernel <release>]
//! deactivate
//! emergency
//! status
//! listen
//! media
//! unfence <major>:<minor>:<diskseq>
//! init <flake directory>#<configuration>
//! init --clone [--with <directory>]...
//! update
//! update --from <file>
//! update --undo
//! ```
//!
//! `guard` is the guard's own verb, which `activate` starts, `let-go` that of
//! the unit it has systemd start ([`crate::handover`]), and `refence` the
//! session udev's ([`crate::media`]).

use std::ffi::OsString;

/// What to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verb {
    /// Enter, with the kernel release `--kernel` names.
    Activate { kernel: Option<String> },
    /// Unload a kernel left loaded, and power off: it may hold the keys.
    Cancel,
    /// The readiness report: `activate`'s checks, without entering, for the
    /// kernel release `--kernel` names.
    Check { kernel: Option<String> },
    /// Power off through systemd.
    Deactivate,
    /// Power off at once.
    Emergency,
    /// Power off at once on the chord or a lid's close
    /// ([`crate::endings`]), in the session.
    Listen,
    /// The guard.
    Guard,
    /// The unit's program that lets the network functions go: `activate`'s
    /// process number and its `systemctl`.
    LetGo { entry: String, systemctl: String, busctl: String },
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
    /// In a session: lay a newer release ready on the volume
    /// ([`crate::update`]).
    Update(Update),
}

/// Where `update` takes the version from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Update {
    /// The release page, after a question.
    Network,
    /// An archive, with its signature beside it.
    File(String),
    /// `--undo`: the version before, or none where one still waits.
    Undo,
}

/// The usage line.
pub const USAGE: &str = "usage: activate [--kernel <release>] | activate --cancel | check [--kernel <release>] | deactivate | emergency | status | listen | media | unfence <major>:<minor>:<diskseq> | init <flake directory>#<configuration> | init --clone [--with <directory>]... | update [--from <file> | --undo]";

/// The options of `nails` that take the next argument as their value.
const VALUE_OPTIONS: [&str; 3] = ["-c", "--config", "--color"];

/// The verb of a line, for the message [`retired`] gives: its first argument
/// that is neither an option nor the value of one ([`VALUE_OPTIONS`]), and
/// the first after a `--`. It decides no power-off: `nails` asks clap
/// whether a line is an emergency.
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

/// The verbs of the entry, as [`parse`] takes them.
const VERBS: [&str; 12] = [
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
    "update",
];

/// The commands of the soft-reboot engine, which the switch to design A
/// removed.
const GONE: [&str; 7] =
    ["recover", "rehearse", "discard", "watch", "sleep-guard", "transition", "guard-device"];

/// The guide that says what replaces the soft-reboot engine's commands and
/// options.
pub const MIGRATION: &str = "docs/migration.md";

/// What a line that stops short still needs: a new operator's slip, which has
/// nothing to do with the options of the soft-reboot engine.
fn unfinished(args: &[OsString]) -> Option<&'static str> {
    let args: Vec<&str> = args.iter().map(|arg| arg.to_str()).collect::<Option<_>>()?;
    match args.as_slice() {
        ["init"] => Some(
            "`init` needs what to install: `init --clone` copies this Debian, Ubuntu, Fedora or Arch system, `init <flake directory>#<configuration>` installs a NixOS configuration",
        ),
        ["init", "--clone", .., "--with"] => {
            Some("`--with` needs a directory: /opt, /usr/local or /var/lib/sss")
        }
        ["activate" | "check", "--kernel"] => {
            Some("`--kernel` needs a kernel release of the volume's system, such as 6.18.2")
        }
        ["update", "--from"] => {
            Some("`--from` needs the release archive, with its .minisig file beside it")
        }
        ["unfence"] => {
            Some("`unfence` needs a disk's identity, <major>:<minor>:<diskseq> as `media` lists it")
        }
        _ => None,
    }
}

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
    // `nails` powers off on every line whose verb is `emergency` before it
    // asks this (main_guard::is_emergency_line).
    if verb == "emergency" {
        return None;
    }
    if GONE.contains(&verb) {
        return Some(format!(
            "`{verb}` was a command of the soft-reboot engine, which is gone: {MIGRATION} says what replaces it"
        ));
    }
    if let Some(text) = unfinished(args) {
        return Some(text.to_string());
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
    let args: Vec<&str> = args.iter().map(|arg| arg.to_str()).collect::<Option<_>>()?;
    match args.as_slice() {
        ["activate"] => Some(Verb::Activate { kernel: None }),
        ["activate", "--kernel", release] if !release.is_empty() && !release.starts_with('-') => {
            Some(Verb::Activate { kernel: Some((*release).to_string()) })
        }
        ["activate", "--cancel"] => Some(Verb::Cancel),
        ["check"] => Some(Verb::Check { kernel: None }),
        ["check", "--kernel", release] if !release.is_empty() && !release.starts_with('-') => {
            Some(Verb::Check { kernel: Some((*release).to_string()) })
        }
        ["deactivate"] => Some(Verb::Deactivate),
        ["emergency"] => Some(Verb::Emergency),
        ["listen"] => Some(Verb::Listen),
        ["guard"] => Some(Verb::Guard),
        [crate::handover::VERB, entry, systemctl, busctl] => Some(Verb::LetGo {
            entry: (*entry).into(),
            systemctl: (*systemctl).into(),
            busctl: (*busctl).into(),
        }),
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
        ["update"] => Some(Verb::Update(Update::Network)),
        ["update", "--from", file] if !file.is_empty() && !file.starts_with('-') => {
            Some(Verb::Update(Update::File((*file).to_string())))
        }
        ["update", "--undo"] => Some(Verb::Update(Update::Undo)),
        ["init", source] if !source.starts_with('-') => {
            Some(Verb::Init { source: (*source).to_string() })
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "cli_tests.rs"]
mod tests;
