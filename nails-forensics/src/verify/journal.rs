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

/// What one search of the journal found.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct JournalHits {
    /// The entries whose message contains the token.
    pub entries: Vec<String>,
    /// What journalctl said first about entries it could not read, when it
    /// did: the journal was not searched whole then, whatever it found.
    pub unread: Option<String>,
}

/// Searches the systemd journal for a literal token.
///
/// No entries and nothing unread mean the journal was searched and nothing
/// matched (a clean result). An `Err` means the search did not run to its end,
/// which the deep scan reports as an area it could not inspect rather than as
/// "clean".
pub trait JournalReader: Send + Sync {
    /// Return every journal entry whose message contains `needle`.
    fn grep(&self, needle: &str) -> Result<JournalHits>;
}

/// The production reader: `journalctl --grep` against the live system journal.
#[derive(Debug, Default, Clone, Copy)]
pub struct JournalctlReader;

impl JournalReader for JournalctlReader {
    fn grep(&self, needle: &str) -> Result<JournalHits> {
        let command = search(needle);
        // It exits non-zero when nothing matched, so its exit says nothing.
        let (_, stdout, stderr) = RealProcessRunner.run_text(&command)?;
        Ok(hits_of(&stdout, &stderr))
    }
}

/// The `journalctl` run that searches for `needle`. It ends with nails, whose
/// window can close in the middle of a scan.
fn search(needle: &str) -> ProcessCommand {
    ProcessCommand::tool("journalctl")
        .args(grep_args(needle))
        .deadline(JOURNAL_GREP_DEADLINE)
        .end_with_nails()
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
/// read, which [`hits_of`] needs.
fn grep_args(needle: &str) -> [String; 4] {
    [
        "--no-pager".to_string(),
        "--output=cat".to_string(),
        "--case-sensitive=true".to_string(),
        format!("--grep={}", escape_pcre(needle)),
    ]
}

/// What a `journalctl --grep` run found, from its output.
///
/// Its exit says nothing: it is non-zero when nothing matched. A diagnostic on
/// stderr is what tells a clean journal from one that was not read: no journal
/// access, journald absent, a damaged file, or the hint that the caller sees
/// no messages of other users and the system. An account without access to the
/// system journal gets that hint when it has a journal of its own, also beside
/// the entries found there.
fn hits_of(stdout: &str, stderr: &str) -> JournalHits {
    let entries = stdout
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.is_empty() && !line.starts_with("-- "))
        .map(str::to_string)
        .collect();
    let mut said = stderr.lines().map(str::trim);
    JournalHits {
        entries,
        unread: said.find(|line| !line.is_empty()).map(str::to_string),
    }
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
    /// What journalctl says about the entries it could not read.
    unread: Option<String>,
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
            ..Self::default()
        }
    }

    /// This reader for an account that may not read the whole journal, with
    /// what journalctl says of it.
    pub(crate) fn in_part(mut self, unread: &str) -> Self {
        self.unread = Some(unread.to_string());
        self
    }

    /// A reader whose every search fails, modelling an unreadable journal.
    pub(crate) fn unreadable(message: impl Into<String>) -> Self {
        Self {
            unreadable: Some(message.into()),
            ..Self::default()
        }
    }
}

#[cfg(test)]
impl JournalReader for FakeJournalReader {
    fn grep(&self, needle: &str) -> Result<JournalHits> {
        if let Some(message) = &self.unreadable {
            return Err(crate::NailsError::InvalidState(message.clone()));
        }
        let found = self.entries.iter().filter(|line| line.contains(needle));
        Ok(JournalHits {
            entries: found.cloned().collect(),
            unread: self.unread.clone(),
        })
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

    #[test]
    fn a_search_ends_with_nails() {
        let command = search("nails");
        assert_eq!(command, command.clone().end_with_nails());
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
        let unread = "Hint: You are currently not seeing messages from other users and the system.";
        let hits = |entries: &[&str], unread: Option<&str>| JournalHits {
            entries: entries.iter().map(ToString::to_string).collect(),
            unread: unread.map(str::to_string),
        };
        let nothing = "-- No entries --\n";
        assert_eq!(hits_of(nothing, hint), hits(&[], Some(unread)));
        assert_eq!(hits_of(nothing, "\n"), hits(&[], None));
        // An entry of its own does not make the search whole.
        let found = hits(&["nails activate"], Some(unread));
        assert_eq!(hits_of("nails activate\n", hint), found);
    }

    #[test]
    fn fake_reader_returns_only_matching_lines() {
        let reader = FakeJournalReader::with_entries([
            "sudo: pam_unix(sudo:session): session opened for user root",
            "nails activate completed",
        ]);
        assert_eq!(
            reader.grep("nails").unwrap().entries,
            vec!["nails activate completed"]
        );
        assert!(reader.grep("veracrypt").unwrap().entries.is_empty());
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
