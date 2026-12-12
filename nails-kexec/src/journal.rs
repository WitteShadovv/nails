// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The entry journal: one line per event of an entry, in a file of the
//! volume. `activate` writes `attempted` with the entry's key before it
//! closes the volume; the session's tripwire writes `arrived` (with whether
//! a display and a Wi-Fi driver bound) or `no-arrival`. A line `attempted`
//! with nothing after it is an entry that never reached the session, or
//! one whose session could not write (a hang, a crash, a reset).
//!
//! The key is what decides whether an entry can come back: the running
//! kernel's release, the entered kernel's release and the firmware's
//! version. An entry on a key no earlier entry arrived with is a trial.
//! A graphics firmware version is not in the key: the kernel shows it only
//! in debugfs, which the entry does not mount.
//!
//! The next `activate` reads the journal and says, in one sentence each,
//! what the last entry did and, after one that did not arrive, which
//! `--kernel` arrived last. `status` shows the last entry.

use std::io::{self, Write};
use std::path::Path;

/// The journal, relative to the volume's root.
pub const PATH: &str = "var/lib/entry/journal";

/// The key of an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// The running kernel's release.
    pub running: String,
    /// The entered kernel's release.
    pub entered: String,
    /// The firmware's version.
    pub firmware: String,
}

impl Key {
    /// The key's words in a journal line. A value holds no blank: each blank
    /// becomes `_`, an empty value `-`.
    pub fn words(&self) -> String {
        let word = |value: &str| match value.trim() {
            "" => "-".to_string(),
            value => value.split_whitespace().collect::<Vec<_>>().join("_"),
        };
        format!(
            "running={} entered={} firmware={}",
            word(&self.running),
            word(&self.entered),
            word(&self.firmware)
        )
    }
}

/// What became of the last entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Last {
    /// No entry yet.
    None,
    /// It arrived; the rest of its line (`display=… wifi=…`).
    Arrived(String),
    /// The session said it did not arrive.
    NoArrival,
    /// Nothing after `attempted`.
    Unknown,
}

/// The attempted lines' keys, each with whether the entry arrived, oldest
/// first.
fn entries(text: &str) -> Vec<(String, Last)> {
    let mut found: Vec<(String, Last)> = Vec::new();
    for line in text.lines() {
        match line.split_once(' ').unwrap_or((line, "")) {
            ("attempted", key) => found.push((key.to_string(), Last::Unknown)),
            ("arrived", rest) => {
                if let Some(entry) = found.last_mut().filter(|e| e.1 == Last::Unknown) {
                    entry.1 = Last::Arrived(rest.to_string());
                }
            }
            ("no-arrival", _) => {
                if let Some(entry) = found.last_mut().filter(|e| e.1 == Last::Unknown) {
                    entry.1 = Last::NoArrival;
                }
            }
            _ => {}
        }
    }
    found
}

/// What became of the last entry in `text`.
pub fn last(text: &str) -> Last {
    entries(text).pop().map_or(Last::None, |(_, last)| last)
}

/// The entered release of the last entry that arrived, if any.
pub fn last_arrived_kernel(text: &str) -> Option<String> {
    entries(text).into_iter().rev().find_map(|(key, last)| match last {
        Last::Arrived(_) => entered_of(&key),
        _ => None,
    })
}

fn entered_of(key: &str) -> Option<String> {
    key.split_whitespace().find_map(|word| word.strip_prefix("entered=")).map(String::from)
}

/// Whether an entry on `key` arrived before.
pub fn known(text: &str, key: &Key) -> bool {
    let words = key.words();
    entries(text).iter().any(|(k, last)| *k == words && matches!(last, Last::Arrived(_)))
}

/// The sentence for the last entry, if it needs one.
pub fn about_last(text: &str) -> Option<String> {
    match last(text) {
        Last::None | Last::Arrived(_) => None,
        state => {
            let why = if state == Last::NoArrival {
                "the last entry did not reach its session"
            } else {
                "the last entry left no record of reaching its session"
            };
            Some(match last_arrived_kernel(text) {
                Some(release) => format!("{why}; --kernel {release} is the last one that arrived"),
                None => format!("{why}; no earlier entry arrived"),
            })
        }
    }
}

/// The sentence for an entry on a new key.
pub const TRIAL: &str = "this is the first entry with this kernel and firmware: if the screen stays dark, wait, it powers off by itself within ten minutes; never hold the power button";

/// What `status` says: the last entry, and whether a kernel is loaded.
pub fn status(text: &str, loaded: bool) -> Vec<String> {
    let entry = match last(text) {
        Last::None => "no entry yet".to_string(),
        Last::Arrived(rest) => format!("the last entry arrived ({rest})"),
        Last::NoArrival | Last::Unknown => about_last(text).unwrap_or_default(),
    };
    let kernel = if loaded {
        "a kernel is loaded: activate --cancel unloads it and powers off"
    } else {
        "no kernel is loaded"
    };
    vec![entry, kernel.to_string()]
}

/// The journal's text under `root`; empty when there is none.
pub fn read(root: &Path) -> io::Result<String> {
    match std::fs::read_to_string(root.join(PATH)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        text => text,
    }
}

/// Append `attempted` with `key` under `root`, and sync it.
pub fn attempt(root: &Path, key: &Key) -> io::Result<()> {
    let path = root.join(PATH);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut file = std::fs::OpenOptions::new().append(true).create(true).open(&path)?;
    file.write_all(format!("attempted {}\n", key.words()).as_bytes())?;
    file.sync_all()
}

#[cfg(test)]
#[path = "journal_tests.rs"]
mod tests;
