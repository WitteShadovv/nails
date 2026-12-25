// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The programs that save what this computer's disks do, with the time: the
//! third fact of `log-accounting`.
//!
//! sysstat's collector writes a sample to a file every ten minutes, started
//! by a systemd timer or by cron. With its option `-S DISK`, which the
//! packages of Debian, Ubuntu and Fedora set, a sample holds the counters of
//! every disk, a mapped one's too. One taken while the volume is open shows a
//! disk more: its number, what was read and written, and when. Arch's package
//! and NixOS's service save the totals alone unless told otherwise, which
//! still date what the disks did. PCP's pmlogger, collectd and munin keep such
//! records as well, some by the mapping's name or where it is mounted, in more
//! than one kind of record: any of theirs counts. They are here because
//! Debian's and Ubuntu's packages turn them on (Fedora's does for PCP).
//!
//! The fact is a record that changed since this system started, whoever
//! wrote it. A unit would not tell: Ubuntu's timer also runs where
//! `/etc/default/sysstat` turns the collector off, and a line of a crontab
//! has none. sysstat marks each start in its file, so with it on the file is
//! fresh from then on. Its hook for a suspend writes to the file even where
//! the collector is off, and a file it makes tells how many disks there are.
//!
//! Only names and times are read, through the reader that changes no access
//! time. Not seen are a collector that wrote nothing since the start, records
//! in another place than the package's, and one written before the clock was
//! set forward.

use crate::Refusal;
use crate::old_records::names;
use crate::pre_entry::{LATER, unreadable};
use nails_sys::mountinfo::{self, MountEntry};
use nails_sys::nomount;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// A program that keeps such records.
struct Collector {
    /// Its name.
    name: &'static str,
    /// Where it keeps them, below the root.
    dir: &'static str,
    /// How many directories lie between that one and a record.
    depth: usize,
    /// Whether a path below that directory is a record.
    record: fn(&str) -> bool,
    /// How it is removed.
    remove: &'static str,
}

const SYSSTAT: &str = "sudo apt purge sysstat on Debian and Ubuntu, sudo dnf remove sysstat on \
                       Fedora, sudo pacman -Rns sysstat on Arch, services.sysstat.enable = false \
                       on NixOS";

const COLLECTORS: [Collector; 5] = [
    // Debian's and Ubuntu's.
    Collector {
        name: "sysstat",
        dir: "var/log/sysstat",
        depth: 0,
        record: of_sysstat,
        remove: SYSSTAT,
    },
    // Everybody else's.
    Collector { name: "sysstat", dir: "var/log/sa", depth: 0, record: of_sysstat, remove: SYSSTAT },
    Collector {
        name: "PCP's pmlogger",
        dir: "var/log/pcp/pmlogger",
        depth: 1,
        record: |path| path.ends_with(".index"),
        remove: "sudo apt purge pcp on Debian and Ubuntu, sudo dnf remove pcp on Fedora",
    },
    Collector {
        name: "collectd",
        dir: "var/lib/collectd/rrd",
        depth: 2,
        record: |path| path.ends_with(".rrd"),
        remove: "sudo apt purge collectd collectd-core on Debian and Ubuntu",
    },
    Collector {
        name: "munin",
        dir: "var/lib/munin",
        depth: 1,
        record: |path| path.ends_with(".rrd"),
        remove: "sudo apt purge munin munin-node on Debian and Ubuntu",
    },
];

/// Whether `name` is a day's samples (`sa25`, `sa20261225`) or the report
/// made of them (`sar25`), packed or not.
fn of_sysstat(name: &str) -> bool {
    let day = name.strip_prefix("sar").or_else(|| name.strip_prefix("sa"));
    day.is_some_and(|day| day.starts_with(|c: char| c.is_ascii_digit()))
}

/// The records of `collector` below `root`, none on a file system of `mounts`
/// that keeps nothing past a power-off.
fn records(mounts: &[MountEntry], root: &Path, collector: &Collector) -> io::Result<Vec<PathBuf>> {
    let top = root.join(collector.dir);
    let mut found = vec![PathBuf::new()];
    for _ in 0..=collector.depth {
        let mut below = Vec::new();
        for dir in &found {
            let names = names(mounts, &top.join(dir))?;
            below.extend(names.into_iter().map(|name| dir.join(name)));
        }
        found = below;
    }
    found.retain(|path| (collector.record)(&path.to_string_lossy()));
    Ok(found.into_iter().map(|path| top.join(path)).collect())
}

/// Whether the file at `path` changed since `started`. One whose time is not
/// known did.
fn changed(path: &Path, started: SystemTime) -> io::Result<bool> {
    match nomount::look(path, true) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        stat => Ok(nomount::modified(&stat?).is_none_or(|at| at >= started)),
    }
}

/// The refusal of `collector`, whose record `file` is fresh.
fn refusal(collector: &Collector, file: &Path) -> Refusal {
    let Collector { name, dir, remove, .. } = collector;
    let file = file.to_string_lossy();
    Refusal::new(
        "log-accounting",
        format!(
            "{name} keeps dated records of this computer's activity on a disk ({}), which can \
             show when the volume was open; remove it ({remove}), delete the records it kept \
             (sudo rm -rf /{dir}), since they can show every earlier opening of the volume too, \
             {LATER}. On an SSD deleted data can stay readable",
            file.escape_debug()
        ),
    )
}

/// A refusal for each collector with a record below `root` that changed since
/// `started`.
fn judge(mounts: &[MountEntry], root: &Path, started: SystemTime) -> Result<Vec<Refusal>, Refusal> {
    let mut refused = Vec::new();
    for collector in &COLLECTORS {
        let at = root.join(collector.dir);
        for file in records(mounts, root, collector).map_err(unreadable(at.display()))? {
            if changed(&file, started).map_err(unreadable(file.display()))? {
                refused.push(refusal(collector, &file));
                break;
            }
        }
    }
    Ok(refused)
}

/// When this system started, by the clock as it is set now. Before every
/// record where that cannot be told.
fn started() -> SystemTime {
    let up = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    let up = u64::try_from(up.tv_sec).ok().map(Duration::from_secs);
    up.and_then(|up| SystemTime::now().checked_sub(up)).unwrap_or(SystemTime::UNIX_EPOCH)
}

/// The collectors that keep such records of this system, whose mounts `proc`
/// shows and whose directories lie below `root`.
pub fn check(proc: &Path, root: &Path) -> Result<Vec<Refusal>, Refusal> {
    let at = proc.join("self/mountinfo");
    let mounts = mountinfo::read_mountinfo_at(&at).map_err(unreadable(at.display()))?;
    judge(&mounts, root, started())
}

/// The directories below `root` that hold such records, fresh or old.
pub fn kept(mounts: &[MountEntry], root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for collector in &COLLECTORS {
        if !records(mounts, root, collector)?.is_empty() {
            found.push(root.join(collector.dir));
        }
    }
    Ok(found)
}

#[cfg(test)]
#[path = "activity_tests.rs"]
mod tests;
