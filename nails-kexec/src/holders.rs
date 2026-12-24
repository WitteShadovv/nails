// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The programs that keep the volume from being closed (`volume-busy`): one
//! that stands in a folder of it (a shell after `cd`, the `sudo` typed
//! there), runs from it, maps a file of it or has one open. The unmount
//! fails for each, so the entry says it before its question.
//!
//! Told by the device of what `/proc/<pid>` leads to, asked with an empty
//! mask: that answers from memory, waits for no server and changes no access
//! time. What cannot be asked is passed over, since the close itself still
//! refuses, and then takes the attempt back ([`crate::journal::take_back`]).
//! Not found: a loop device or a swap file on the volume, a mount below it,
//! and a copy of its mount in another mount namespace.

use crate::Refusal;
use nails_fence::sysfs::DevNum;
use rustix::fs::{AtFlags, StatxFlags};
use std::path::{Path, PathBuf};

/// How many programs one refusal names.
const NAMED: usize = 5;

/// What a program does with the volume, as the text says it.
const STANDS: &str = "stands in a folder of the volume";
const RUNS: &str = "runs from the volume";
const OPEN: &str = "has a file of the volume open";

/// Whether the `/proc` link `link` leads to something on `dev`.
fn on(link: &Path, dev: DevNum) -> bool {
    let flags = AtFlags::NO_AUTOMOUNT | AtFlags::STATX_DONT_SYNC;
    rustix::fs::statx(rustix::fs::CWD, link, flags, StatxFlags::empty())
        .is_ok_and(|stat| DevNum { major: stat.stx_dev_major, minor: stat.stx_dev_minor } == dev)
}

/// The entries of the directory `dir`; none when it does not read.
fn entries(dir: &Path) -> impl Iterator<Item = PathBuf> {
    std::fs::read_dir(dir).into_iter().flatten().flatten().map(|entry| entry.path())
}

/// Whether the text of a `maps` file holds a mapping of a file on `dev`.
fn maps(text: &str, dev: DevNum) -> bool {
    text.lines().filter_map(|line| line.split_ascii_whitespace().nth(3)).any(|at| {
        let parse = |hex| u32::from_str_radix(hex, 16).ok();
        at.split_once(':').is_some_and(|(major, minor)| {
            (parse(major), parse(minor)) == (Some(dev.major), Some(dev.minor))
        })
    })
}

/// What the process in `dir` (`/proc/<pid>`) does with the volume on `dev`.
/// The folder and the open files are each task's own.
fn hold(dir: &Path, dev: DevNum) -> Option<&'static str> {
    let tasks: Vec<PathBuf> = entries(&dir.join("task")).collect();
    if tasks.iter().any(|task| on(&task.join("cwd"), dev) || on(&task.join("root"), dev)) {
        return Some(STANDS);
    }
    let mapped = || std::fs::read(dir.join("maps")).unwrap_or_default();
    if on(&dir.join("exe"), dev) || maps(&String::from_utf8_lossy(&mapped()), dev) {
        return Some(RUNS);
    }
    let open = |task: &PathBuf| entries(&task.join("fd")).any(|fd| on(&fd, dev));
    tasks.iter().any(open).then_some(OPEN)
}

/// Every process under `proc` but `own` that holds the volume on `dev`: its
/// pid, its name and what it does, by pid.
fn holders(proc: &Path, dev: DevNum, own: u32) -> Vec<(u32, String, &'static str)> {
    let mut found: Vec<_> = entries(proc)
        .filter_map(|dir| {
            let pid = dir.file_name()?.to_str()?.parse::<u32>().ok().filter(|pid| *pid != own)?;
            let what = hold(&dir, dev)?;
            let name = std::fs::read(dir.join("comm")).unwrap_or_default();
            Some((pid, String::from_utf8_lossy(&name).trim().to_owned(), what))
        })
        .collect();
    found.sort_unstable();
    found
}

/// The refusal of a volume that `found` holds.
fn judge(found: &[(u32, String, &str)]) -> Option<Refusal> {
    if found.is_empty() {
        return None;
    }
    let named = found.iter().take(NAMED);
    let mut said: Vec<String> = named
        .map(|(pid, name, what)| format!("{} (process {pid}) {what}", name.escape_debug()))
        .collect();
    if let Some(more @ 1..) = found.len().checked_sub(NAMED) {
        said.push(format!("{more} more"));
    }
    let text = format!(
        "the volume cannot be closed while programs use it: {}; in a terminal that stands there \
         type `cd /`, close the other programs, then try again",
        said.join(", ")
    );
    Some(Refusal::new("volume-busy", text))
}

/// Refuse the volume on `dev` while a process under `proc`, other than this
/// one, holds it.
pub fn check(proc: &Path, dev: DevNum) -> Option<Refusal> {
    judge(&holders(proc, dev, std::process::id()))
}

#[cfg(test)]
#[path = "holders_tests.rs"]
mod tests;
