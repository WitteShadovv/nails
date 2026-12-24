// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Reading the systemd journal for a deep-scan leak search.
//!
//! The deep verify pass greps the live journal for the tokens a hidden session
//! would leave in the decoy journal if a barrier failed (the root overlay, and
//! the power-off that ends every session, which clears what is in RAM): the tool
//! name, the hidden volume mount path and the encrypted-backend command names.
//! `verify --deep` reports the hits of each token, telling sudo's records of
//! the operator's own commands from other entries and an entry kept in RAM
//! from one a persistent journal keeps on disk (see the verifier's journal
//! search).
//!
//! The journal is read through the [`JournalReader`] trait so the search logic is
//! tested against a deterministic fake, never the host journal: the real reader
//! ([`JournalctlReader`]) shells out to `journalctl --grep`, while tests inject a
//! [`FakeJournalReader`] with canned matches.

use crate::Result;
use crate::process::{ProcessCommand, ProcessRunner, RealProcessRunner};
use std::time::Duration;

/// How long a single `journalctl --grep` probe may run before it is abandoned.
///
/// A deep scan runs several probes back to back; bounding each one keeps a hung
/// or enormous journal from stalling `verify` indefinitely.
const JOURNAL_GREP_DEADLINE: Duration = Duration::from_secs(30);

/// Searches the systemd journal for a literal token.
///
/// Implementors return the journal lines that contain `needle`. An empty vector
/// means the journal was searched and nothing matched (a clean result); an
/// `Err` means the journal could not be searched at all, which the deep scan
/// reports as an area it could not inspect rather than as "clean".
pub trait JournalReader: Send + Sync {
    /// Return every journal entry whose message contains `needle`.
    fn grep(&self, needle: &str) -> Result<Vec<String>>;
}

/// The production reader: `journalctl --grep` against the live system journal.
#[derive(Debug, Default, Clone, Copy)]
pub struct JournalctlReader;

impl JournalReader for JournalctlReader {
    fn grep(&self, needle: &str) -> Result<Vec<String>> {
        let command = ProcessCommand::tool("journalctl")
            .args(grep_args(needle))
            .deadline(JOURNAL_GREP_DEADLINE);
        let (success, stdout, stderr) = RealProcessRunner.run_text(&command)?;
        matches_of(success, &stdout, &stderr)
    }
}

/// The arguments that make `journalctl` search for `needle`.
///
/// `--grep` takes a PCRE pattern, so the literal token is escaped to match
/// itself rather than being interpreted (a `.` in `nails.toml` must not match
/// an arbitrary character). `--no-pager` keeps it non-interactive and
/// `--output=cat` drops the per-line metadata so only message text is
/// returned. The search is case-sensitive: journalctl's smart case would
/// otherwise match a lowercase needle case-insensitively, and every boot's
/// systemd banner lists `+LIBCRYPTSETUP`, a feature flag, not a session trace.
/// There is no `-q`: it also hides the hint that the system journal may not be
/// read, which [`matches_of`] needs.
fn grep_args(needle: &str) -> [String; 4] {
    [
        "--no-pager".to_string(),
        "--output=cat".to_string(),
        "--case-sensitive=true".to_string(),
        format!("--grep={}", escape_pcre(needle)),
    ]
}

/// The entries a `journalctl --grep` run found, from its exit and its output.
///
/// It exits non-zero when nothing matched, so a non-zero status with no
/// stdout is a clean result, not a failure. Only a diagnostic on stderr makes
/// it an error: no journal access, journald absent, or the hint that the
/// caller sees no messages of other users and the system, as an account
/// without access to the system journal gets when it has a journal of its
/// own. An honest "not searched" is then reported instead of a false "clean".
fn matches_of(success: bool, stdout: &str, stderr: &str) -> Result<Vec<String>> {
    let matches: Vec<String> = stdout
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.is_empty() && !line.starts_with("-- "))
        .map(str::to_string)
        .collect();
    if matches.is_empty() && !success && !stderr.trim().is_empty() {
        return Err(crate::NailsError::InvalidState(format!(
            "journalctl could not search the journal: {}",
            stderr.trim()
        )));
    }
    Ok(matches)
}

/// Escape the PCRE metacharacters in `needle` so `journalctl --grep` matches it
/// as a literal string.
fn escape_pcre(needle: &str) -> String {
    const META: &[char] = &[
        '\\', '^', '$', '.', '|', '?', '*', '+', '(', ')', '[', ']', '{', '}',
    ];
    let mut escaped = String::with_capacity(needle.len());
    for ch in needle.chars() {
        if META.contains(&ch) {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

/// A deterministic [`JournalReader`] for tests: returns the canned lines whose
/// text contains the searched needle, so the deep-scan reporting is exercised
/// without touching the host journal.
#[cfg(test)]
#[derive(Debug, Default, Clone)]
pub(crate) struct FakeJournalReader {
    /// Canned journal lines. A `grep(needle)` returns those that contain
    /// `needle`.
    entries: Vec<String>,
    /// When set, every `grep` fails with this message, modelling a journal that
    /// could not be read.
    unreadable: Option<String>,
}

#[cfg(test)]
impl FakeJournalReader {
    /// A reader over the given canned journal lines.
    pub(crate) fn with_entries<I, S>(entries: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            entries: entries.into_iter().map(Into::into).collect(),
            unreadable: None,
        }
    }

    /// A reader whose every search fails, modelling an unreadable journal.
    pub(crate) fn unreadable(message: impl Into<String>) -> Self {
        Self {
            entries: Vec::new(),
            unreadable: Some(message.into()),
        }
    }
}

#[cfg(test)]
impl JournalReader for FakeJournalReader {
    fn grep(&self, needle: &str) -> Result<Vec<String>> {
        if let Some(message) = &self.unreadable {
            return Err(crate::NailsError::InvalidState(message.clone()));
        }
        Ok(self
            .entries
            .iter()
            .filter(|line| line.contains(needle))
            .cloned()
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_pcre_escapes_metacharacters() {
        assert_eq!(escape_pcre("nails.toml"), "nails\\.toml");
        assert_eq!(escape_pcre("/mnt/hidden"), "/mnt/hidden");
        assert_eq!(escape_pcre("a+b*c?"), "a\\+b\\*c\\?");
    }

    /// An account that may not read the system journal searches its own
    /// alone, and journalctl says so only without `-q`. That is no clean
    /// journal.
    #[test]
    fn a_search_of_the_own_journal_alone_is_not_a_clean_journal() {
        let args = grep_args("nails");
        assert!(
            !args.iter().any(|arg| arg == "-q" || arg == "--quiet"),
            "{args:?}"
        );

        let hint = "Hint: You are currently not seeing messages from other users and the \
                    system.\n      Users in groups 'adm', 'systemd-journal' can see all \
                    messages.\n      Pass -q to turn off this notice.\n";
        assert!(matches_of(false, "-- No entries --\n", hint).is_err());
        assert!(
            matches_of(false, "-- No entries --\n", "")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            matches_of(true, "nails activate\n", hint).unwrap(),
            ["nails activate"]
        );
    }

    #[test]
    fn fake_reader_returns_only_matching_lines() {
        let reader = FakeJournalReader::with_entries([
            "sudo: pam_unix(sudo:session): session opened for user root",
            "nails activate completed",
        ]);
        assert_eq!(
            reader.grep("nails").unwrap(),
            vec!["nails activate completed"]
        );
        assert!(reader.grep("veracrypt").unwrap().is_empty());
    }

    #[test]
    fn fake_reader_can_model_an_unreadable_journal() {
        let reader = FakeJournalReader::unreadable("permission denied");
        assert!(reader.grep("nails").is_err());
    }

    #[test]
    fn real_reader_is_refused_in_the_test_runtime() {
        // The production reader shells out to journalctl, which the process
        // runner refuses from a test context; it must surface that as an error
        // (the deep scan then reports the journal as not-checked) rather than
        // claiming a clean journal.
        assert!(JournalctlReader.grep("nails").is_err());
    }
}
