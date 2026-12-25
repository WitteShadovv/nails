// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The programs that keep the volume from being closed (`volume-busy`): one
//! that stands in a folder of it (a shell after `cd`, the `sudo` typed
//! there), runs from it, maps a file of it or has one open. The unmount
//! fails for each, so the entry says it before its question.
//!
//! Told by the mount each one is on, as `/proc` shows it: an open file by the
//! mount's id, a folder, a root and a program by their path in the mount table
//! of their namespace. No link of `/proc` is followed: for a deleted file on
//! NFS that lookup asks the server again, and would wait for a dead one. What
//! cannot be read is passed over, since the close itself still refuses, and
//! then takes the attempt back ([`crate::journal::take_back`]). Not found: a
//! loop device or a swap file on the volume, a mount below it, and a copy of
//! its mount in another mount namespace. Named by mistake: a shell that went
//! into the mount point's folder before the volume was mounted there, which
//! `cd /` clears too.

use crate::Refusal;
use crate::pre_entry::Process;
use nails_fence::sysfs::DevNum;
use nails_sys::mountinfo::{self, MountEntry};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// How many programs one refusal names.
const NAMED: usize = 5;

/// What a program does with the volume, as the text says it.
const STANDS: &str = "stands in a folder of the volume";
const RUNS: &str = "runs from the volume";
const OPEN: &str = "has a file of the volume open";

/// The mount tables of the namespaces the processes are in, each by its link
/// `/proc/<pid>/ns/mnt`.
type Tables = HashMap<PathBuf, Vec<MountEntry>>;

/// The mount namespace of the process in `dir` (`/proc/<pid>`).
fn namespace(dir: &Path) -> Option<PathBuf> {
    std::fs::read_link(dir.join("ns/mnt")).ok()
}

/// The table of each namespace that `processes` are in, read from one whose
/// root is the namespace's own: a changed root shows a part of it only.
fn tables(proc: &Path, processes: &[Process]) -> Tables {
    let mut found = Tables::new();
    for process in processes {
        let dir = proc.join(process.pid.to_string());
        let Some(namespace) = namespace(&dir).filter(|at| !found.contains_key(at)) else {
            continue;
        };
        if std::fs::read_link(dir.join("root")).is_ok_and(|root| root == Path::new("/"))
            && let Ok(table) = mountinfo::read_mountinfo_at(&dir.join("mountinfo"))
        {
            found.insert(namespace, table);
        }
    }
    found
}

/// Whether `mount` is one of the file system on `dev`.
fn of(mount: &MountEntry, dev: DevNum) -> bool {
    DevNum::parse(&mount.dev).is_ok_and(|found| found == dev)
}

/// Whether the `/proc` link `link` names a path on `dev` by the mounts
/// `table`.
fn on(link: &Path, table: &[MountEntry], dev: DevNum) -> bool {
    std::fs::read_link(link).is_ok_and(|path| {
        let mount = path.ancestors().find_map(|at| mountinfo::top_mount_at(table, at));
        mount.is_some_and(|mount| of(mount, dev))
    })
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

/// What `process`, in `dir` (`/proc/<pid>`), does with the volume on `dev`.
/// The folder and the root are each task's own.
fn hold(dir: &Path, process: &Process, tables: &Tables, dev: DevNum) -> Option<&'static str> {
    if let Some(table) = namespace(dir).and_then(|namespace| tables.get(&namespace)) {
        let tasks = std::fs::read_dir(dir.join("task")).into_iter().flatten().flatten();
        let mut links = tasks.flat_map(|task| ["cwd", "root"].map(|name| task.path().join(name)));
        if links.any(|link| on(&link, table, dev)) {
            return Some(STANDS);
        }
        if on(&dir.join("exe"), table, dev) {
            return Some(RUNS);
        }
    }
    let mapped = std::fs::read(dir.join("maps")).unwrap_or_default();
    if maps(&String::from_utf8_lossy(&mapped), dev) {
        return Some(RUNS);
    }
    // A mount's id is the same in every namespace's table.
    let volume = |id: i32| tables.values().flatten().any(|m| m.mount_id == id && of(m, dev));
    process.fds.iter().filter_map(|fd| fd.mnt_id).any(volume).then_some(OPEN)
}

/// Each of `processes`, read from `proc`, that holds the volume on `dev`: its
/// pid, its name and what it does, by pid.
fn holders(proc: &Path, processes: &[Process], dev: DevNum) -> Vec<(u32, String, &'static str)> {
    let tables = tables(proc, processes);
    let mut found: Vec<_> = processes
        .iter()
        .filter_map(|process| {
            let what = hold(&proc.join(process.pid.to_string()), process, &tables, dev)?;
            Some((process.pid, process.name.clone(), what))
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

/// Refuse the volume on `dev` while one of `processes`, read from `proc`
/// without this one, holds it.
pub fn check(proc: &Path, processes: &[Process], dev: DevNum) -> Option<Refusal> {
    judge(&holders(proc, processes, dev))
}

#[cfg(test)]
#[path = "holders_tests.rs"]
mod tests;
