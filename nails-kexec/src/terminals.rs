// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The terminals of the operator's shells, killed with them.
//!
//! A terminal emulator outlives the shell in its window: it notices the
//! shell's end and runs its own exit path, which can save a session, a
//! scrollback or its settings on the decoy's disk (Konsole's session
//! state, a multiplexer's resurrect file). So the end SIGKILLs the
//! emulator too, right after the shells, and it never gets to run that
//! path.
//!
//! An emulator is the process that holds the master side of a shell's
//! pseudo-terminal: an open `/dev/ptmx` (or `/dev/pts/ptmx`) whose
//! `fdinfo` names the index (`tty-index`) of a shell's `/dev/pts/<n>`. A
//! master whose index the kernel does not show counts as one of them, and
//! dies too. A shell on a console (`/dev/tty1`) has no emulator to kill.
//! An `sshd` session process holds the master of a login over ssh, and
//! dies the same way: its shell is gone already.

use nails_teardown::proc::{self, ProcessHandle};
use std::collections::BTreeSet;
use std::path::Path;

/// The index of a pseudo-terminal from its slave's path, `/dev/pts/<n>`.
pub fn pts_index(link: &str) -> Option<u32> {
    link.strip_prefix("/dev/pts/")?.parse().ok()
}

/// Whether a link target is a pseudo-terminal master.
pub fn is_master(link: &str) -> bool {
    matches!(link, "/dev/ptmx" | "/dev/pts/ptmx")
}

/// The index an `fdinfo` text of a master gives (`tty-index:`).
pub fn master_index(fdinfo: &str) -> Option<u32> {
    fdinfo.lines().find_map(|line| line.strip_prefix("tty-index:")?.trim().parse().ok())
}

/// Whether a holder of masters with the indexes `held` (`None` for one the
/// kernel does not name) is the terminal of a shell on `shells`.
pub fn is_terminal_of(held: &[Option<u32>], shells: &BTreeSet<u32>) -> bool {
    held.iter().any(|index| index.is_none_or(|index| shells.contains(&index)))
}

/// The pseudo-terminal indexes of the processes `pids` (by their standard
/// input, output and error) under `procfs`.
pub fn shell_terminals(procfs: &Path, pids: &[u32]) -> BTreeSet<u32> {
    let mut found = BTreeSet::new();
    for pid in pids {
        for fd in 0..3 {
            let link = std::fs::read_link(procfs.join(format!("{pid}/fd/{fd}")));
            if let Some(index) = link.ok().as_deref().and_then(|l| pts_index(&l.to_string_lossy()))
            {
                found.insert(index);
            }
        }
    }
    found
}

/// The master indexes `pid` holds under `procfs`; empty when it holds none
/// or ended.
pub fn masters(procfs: &Path, pid: u32) -> Vec<Option<u32>> {
    let dir = procfs.join(pid.to_string());
    let Ok(entries) = std::fs::read_dir(dir.join("fd")) else { return Vec::new() };
    let mut held = Vec::new();
    for entry in entries.flatten() {
        let Ok(link) = std::fs::read_link(entry.path()) else { continue };
        if !is_master(&link.to_string_lossy()) {
            continue;
        }
        let info = std::fs::read_to_string(dir.join("fdinfo").join(entry.file_name()));
        held.push(info.ok().as_deref().and_then(master_index));
    }
    held
}

/// The terminals under `procfs` of the shells on `shells`, other than pid
/// 1 and this process.
pub fn terminals(procfs: &Path, pids: &[u32], shells: &BTreeSet<u32>) -> Vec<u32> {
    let own = std::process::id();
    pids.iter()
        .copied()
        .filter(|&pid| pid != 1 && pid != own)
        .filter(|&pid| is_terminal_of(&masters(procfs, pid), shells))
        .collect()
}

/// SIGKILL the interactive shells, the newest first, then the terminals
/// they ran in; the pids signalled, the shells first.
pub fn kill_shells_and_terminals() -> Vec<u32> {
    let procfs = Path::new("/proc");
    let own = std::process::id();
    let shells: Vec<u32> = proc::pids()
        .into_iter()
        .filter(|&pid| pid != 1 && pid != own && nails_teardown::shells::is_interactive_shell(pid))
        .collect();
    let ttys = shell_terminals(procfs, &shells);
    let mut killed = nails_teardown::shells::kill_interactive_shells_newest_first();
    if ttys.is_empty() {
        return killed;
    }
    let handles: Vec<ProcessHandle> = terminals(procfs, &proc::pids(), &ttys)
        .into_iter()
        .filter_map(ProcessHandle::open)
        .collect();
    killed.extend(handles.iter().filter(|h| h.kill()).map(ProcessHandle::pid));
    killed
}

#[cfg(test)]
#[path = "terminals_tests.rs"]
mod tests;
