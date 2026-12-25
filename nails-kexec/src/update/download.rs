// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! In a session: fetch the newest release from its page at GitHub with the
//! session's own `curl`. TLS only hides which page it is. What was fetched
//! counts by its signature alone.

use super::stage::folder;
use super::{ARCHIVE_MAX, Version, claimed, held};
use crate::Refusal;
use std::fs::File;
use std::io::{self, Read};
use std::process::{Command, Stdio};

/// The project's release page. No name of the project's own is looked up.
const RELEASES: &str = "https://github.com/WitteShadovv/nails/releases";

/// The most a signature may hold.
const SIGNATURE_MAX: u64 = 64 << 10;

/// How `curl` fetches: no settings file, HTTPS only and after a redirect too,
/// an hour at most, and no longer than a minute below 1000 bytes a second.
const CURL: [&str; 18] = [
    "-q",
    "--proto",
    "=https",
    "--proto-redir",
    "=https",
    "--location",
    "--fail",
    "--silent",
    "--show-error",
    "--connect-timeout",
    "30",
    "--max-time",
    "3600",
    "--speed-limit",
    "1000",
    "--speed-time",
    "60",
    "--",
];

/// What the operator is told before the question.
pub const ASK: [&str; 5] = [
    "This asks github.com for the newest version over this computer's connection.",
    "Your network and provider see a connection to GitHub, with its time and size.",
    "GitHub sees your address and what you fetch.",
    "To avoid that, bring the two files yourself: `update --from <file>` makes no connection.",
    "Type yes to download:",
];

fn failed(text: impl std::fmt::Display) -> Refusal {
    Refusal::new("update-download", format!("the download did not work: {text}"))
}

/// A release as it was fetched, unchecked.
#[derive(Debug)]
pub(super) struct Fetched {
    pub archive: File,
    /// The text of its signature file.
    pub signature: String,
}

/// Fetches an address, up to so many bytes.
pub(super) type Fetch<'a> = &'a dyn Fn(&str, u64) -> Result<File, Refusal>;

/// The newest release's files by `fetch`, `None` where it is not newer than
/// `own`.
pub(super) fn newest(own: Version, fetch: Fetch<'_>) -> Result<Option<Fetched>, Refusal> {
    let mut signature = String::new();
    fetch(&format!("{RELEASES}/latest/download/update.minisig"), SIGNATURE_MAX)?
        .read_to_string(&mut signature)
        .map_err(|_| failed("GitHub sent no signature"))?;
    // Nobody has checked it yet. It only says which archive to fetch.
    let version =
        claimed(&signature).ok_or_else(|| failed("GitHub sent no signature of a release"))?;
    if version <= own {
        return Ok(None);
    }
    crate::activate::say(&format!("Fetching version {version}."));
    let file = folder(version);
    let archive = fetch(&format!("{RELEASES}/download/v{version}/{file}.tar.gz"), ARCHIVE_MAX)?;
    Ok(Some(Fetched { archive, signature }))
}

/// Fetch `url` with the session's `curl`.
pub(super) fn fetch(url: &str, most: u64) -> Result<File, Refusal> {
    let curl = nails_sys::tools::find(None, "curl").ok_or_else(|| {
        failed("this session has no curl. `update --from <file>` takes files you bring yourself")
    })?;
    let mut command = Command::new(curl);
    command.args(CURL).arg(url).env_clear().env("LC_ALL", "C").current_dir("/");
    output(&mut command, most).map_err(failed)
}

/// What `command` prints, at most `most` bytes, when it ends well.
fn output(command: &mut Command, most: u64) -> io::Result<File> {
    let mut child = command.stdin(Stdio::null()).stdout(Stdio::piped()).spawn()?;
    let answer = child.stdout.take().ok_or_else(|| io::Error::other("no pipe"));
    let answer = answer.and_then(|pipe| held(pipe, most));
    // The pipe is closed by now, so a tool with more to say ends.
    let status = child.wait()?;
    let answer = answer?;
    if !status.success() {
        return Err(io::Error::other(format!("curl ended with {status}")));
    }
    Ok(answer)
}

#[cfg(test)]
#[path = "download_tests.rs"]
mod tests;
