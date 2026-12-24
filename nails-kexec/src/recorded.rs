// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Whether something records the terminal this program prints on
//! (`terminal-recorded`), asked before the first word of a verb that says
//! what it does: a record of the output holds every line of it, on the
//! decoy's disk, where a log of commands holds one.
//!
//! Two facts refuse. First, a program above this one records now: a
//! recorder ([`RECORDERS`]), or a sudo that holds the `timing` file of an I/O
//! log open, which sudo's plugin does for as long as it records, for
//! whatever reason it does. Second, sudo's settings have it record what it
//! runs for this user ([`sudo_records`]), or cannot be told; sudo's own
//! variables say for whom and what it runs.
//!
//! Keystrokes that `pam_tty_audit` has the kernel log hold no output and
//! reach a disk only through an audit daemon or the journal, which
//! `log-audit` and `log-journal` refuse. A recorder on the other side of the
//! terminal (tmux, a terminal emulator that logs, an ssh client) is not seen.
//!
//! The refusal's text goes into that record, so it holds none of the words
//! [`crate::checks::WITHHELD`] names, and no path the operator chose that
//! does.

use crate::Refusal;
use nails_core::preflight::{SudoRecords, Who, sudo_records};
use nails_core::{Filesystem, RealFilesystem};
use std::io;
use std::path::Path;

/// The programs that record a terminal, by the start of their file's name.
pub const RECORDERS: [&str; 5] = ["script", "tlog-rec", "asciinema", "ttyrec", "termrec"];

/// The most processes looked at above this one.
const MAX_ABOVE: usize = 256;

fn refused(text: String) -> Refusal {
    Refusal::new("terminal-recorded", text)
}

fn gone(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH))
}

/// The parent of the process in `dir` (`/proc/<pid>`), by its `stat`.
fn parent(dir: &Path) -> io::Result<u32> {
    let stat = std::fs::read_to_string(dir.join("stat"))?;
    let after = stat.rsplit_once(')').and_then(|(_, rest)| rest.split_whitespace().nth(1));
    after.and_then(|pid| pid.parse().ok()).ok_or_else(|| io::Error::other("no parent in stat"))
}

/// The file name of the program the process in `dir` runs, and its `comm`:
/// a recorder that is a script shows only in the second.
fn names(dir: &Path) -> io::Result<[String; 2]> {
    let exe = match std::fs::read_link(dir.join("exe")) {
        Ok(path) => path.file_name().map(|name| name.to_string_lossy().into_owned()),
        // A process of another user's, for a caller that is not root.
        Err(_) => None,
    };
    let comm = std::fs::read_to_string(dir.join("comm"))?.trim().to_string();
    Ok([exe.unwrap_or_else(|| comm.clone()), comm])
}

/// Whether the process in `dir` holds the `timing` file of an I/O log open.
fn holds_timing(dir: &Path) -> io::Result<bool> {
    for entry in std::fs::read_dir(dir.join("fd"))? {
        let target = match std::fs::read_link(entry?.path()) {
            Err(e) if gone(&e) => continue,
            target => target?,
        };
        if target.is_absolute() && target.file_name() == Some("timing".as_ref()) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What records this terminal among the processes above `pid` under `proc`
/// (`/proc`), if anything does.
fn above(proc: &Path, pid: u32) -> io::Result<Option<String>> {
    let mut at = parent(&proc.join(pid.to_string()))?;
    for _ in 0..MAX_ABOVE {
        if at == 0 {
            return Ok(None);
        }
        let dir = proc.join(at.to_string());
        let look = || -> io::Result<(Option<String>, u32)> {
            let [exe, comm] = names(&dir)?;
            let recorder = RECORDERS.into_iter().find(|name| {
                // A shell script of the operator's may be called `script`.
                exe.starts_with(name) || (*name != "script" && comm.starts_with(name))
            });
            let recorder = match recorder {
                Some(name) => Some(name.to_string()),
                None if exe.starts_with("sudo") && holds_timing(&dir)? => Some("sudo".into()),
                None => None,
            };
            Ok((recorder, parent(&dir)?))
        };
        match look() {
            Ok((Some(name), _)) => return Ok(Some(name)),
            Ok((None, next)) => at = next,
            // It ended meanwhile: what was above it is this one's no more.
            Err(e) if gone(&e) => return Ok(None),
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("too many processes above this one"))
}

const ANEW: &str = "delete its record, and run this in a new terminal";

/// Refuse when a program above the process `pid` records the terminal.
fn judge_above(proc: &Path, pid: u32) -> Result<(), Refusal> {
    let text = match above(proc, pid) {
        Ok(None) => return Ok(()),
        Ok(Some(name)) => format!("{name} records this terminal; end it, {ANEW}"),
        Err(e) => {
            format!("cannot tell whether a program records this terminal: {e}; try again as root")
        }
    };
    Err(refused(text))
}

/// `what` where it holds no word of [`crate::checks::WITHHELD`].
fn neutral(what: &str) -> &str {
    let lower = what.to_ascii_lowercase();
    if crate::checks::WITHHELD.iter().any(|word| lower.contains(word)) {
        "a file /etc/sudoers includes"
    } else {
        what
    }
}

/// Refuse when sudo's settings on `fs` have it record what it runs for
/// `who`, or cannot be told.
pub fn judge_settings<F: Filesystem>(fs: &F, who: &Who) -> Result<(), Refusal> {
    let text = match sudo_records(fs, who) {
        None => return Ok(()),
        Some(SudoRecords::On(settings)) => format!(
            "sudo is set to record this terminal ({}); take that out of /etc/sudoers and \
             /etc/sudoers.d, delete the records in /var/log/sudo-io (or iolog_dir), and run this \
             in a new terminal",
            settings.join(", ")
        ),
        Some(SudoRecords::Untold(what)) => {
            let what: Vec<&str> = what.iter().map(|what| neutral(what)).collect();
            format!(
                "cannot tell whether sudo records this terminal ({}); make that readable or take \
                 it out of sudo's settings, then try again",
                what.join(", ")
            )
        }
    };
    Err(refused(text))
}

/// Refuse when a program above this one records the terminal now.
pub fn by_a_program() -> Result<(), Refusal> {
    judge_above(Path::new("/proc"), std::process::id())
}

/// Refuse when sudo's settings have it record this terminal; asked as root,
/// who alone reads them.
pub fn by_settings() -> Result<(), Refusal> {
    judge_settings(&RealFilesystem, &who(|name| std::env::var(name).ok()))
}

/// Whom sudo ran this program for, by the variables `var` it set: an empty
/// one says nothing.
fn who(var: impl Fn(&str) -> Option<String>) -> Who {
    let var = |name: &str| var(name).filter(|value| !value.is_empty());
    let first = |line: String| line.split(' ').next().map(str::to_string);
    Who { user: var("SUDO_USER"), command: var("SUDO_COMMAND").and_then(first) }
}

#[cfg(test)]
#[path = "recorded_tests.rs"]
mod tests;
