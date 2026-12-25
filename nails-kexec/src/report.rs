// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What `activate` says before its question and what `status` says: the
//! entry journal's last entry and the services that may reach other
//! machines, all read through the volume's root.

use crate::{Refusal, journal, platform, update, waiting};
use rustix::fd::BorrowedFd;

fn unreadable(what: &str) -> impl Fn(std::io::Error) -> Refusal + '_ {
    move |e| Refusal::new("unreadable", format!("cannot read {what}: {e}"))
}

/// The lines `activate` says before its question, for an entry on `key`
/// with the journal `past` and `skipped` lines of it no text. With `told`
/// the picked kernel's own sentence or offer already said how the last
/// start went.
pub fn notices(
    root: BorrowedFd<'_>,
    past: &str,
    skipped: usize,
    key: &journal::Key,
    told: bool,
) -> Result<Vec<String>, Refusal> {
    let mut lines: Vec<String> = journal::about_skipped(skipped).into_iter().collect();
    if !told {
        lines.extend(journal::about_last(past));
    }
    if !journal::seen(past, key) {
        // An update has its own note, with another limit.
        let update = waiting::update_waiting(root)?;
        lines.push(if update { journal::TRIAL_UPDATE } else { journal::TRIAL }.to_string());
    }
    let reaching = platform::reaching(root).map_err(unreadable("the started services"))?;
    lines.extend(platform::about_reaching(&reaching));
    Ok(lines)
}

/// The lines `status` says on the decoy: the version, the journal, whether a
/// kernel is `loaded`, and the services that may reach other machines.
pub fn status(root: BorrowedFd<'_>, loaded: bool) -> Result<Vec<String>, Refusal> {
    said(root, |text| journal::status(text, loaded))
}

/// The lines `status` says in a session, whose root is `root`: how this
/// session's own start went, and the services that may reach other machines.
/// Not whether a kernel is loaded: what to do about one is the decoy's.
pub fn session(root: BorrowedFd<'_>) -> Result<Vec<String>, Refusal> {
    said(root, |text| vec![journal::about_this_start(text)])
}

fn said(
    root: BorrowedFd<'_>,
    about: impl FnOnce(&str) -> Vec<String>,
) -> Result<Vec<String>, Refusal> {
    let (text, skipped) = journal::read(root).map_err(unreadable("the entry journal"))?;
    let mut lines = update::status(root)?;
    lines.extend(journal::about_skipped(skipped));
    lines.extend(about(&text));
    let reaching = platform::reaching(root).map_err(unreadable("the started services"))?;
    lines.extend(platform::about_reaching(&reaching));
    Ok(lines)
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod tests;
