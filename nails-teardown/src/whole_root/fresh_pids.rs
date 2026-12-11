// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The decoy's process numbers, recorded at entry.
//!
//! The entry, in the decoy, records the number of an anchor, a process the
//! decoy's boot started and every start of its service manager starts again
//! (the getty, else logind), and the lowest number the decoy's own userspace
//! holds, the floor ([`record`]). A process counts as one a start ran only
//! when it started at most [`START_WINDOW`] after the first process of that
//! start still running.
//!
//! A process a soft-reboot leaves running ([`survives_soft_reboot`]: a unit
//! with `SurviveFinalKillSignal=yes`, or a root storage daemon) keeps the
//! number and the start time it started with. It is left out of the reading,
//! and the transition leaves it running too.
//!
//! The reading must not wait on a filesystem: it tells a process's root by
//! the inode the kernel holds for it ([`file_id`]), and a process rooted on an
//! NFS or FUSE filesystem whose server no longer answers holds neither up.

use crate::proc::parse_stat;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The processes the entry may anchor on, by `comm`, in order: the getty,
/// whose number reaches wtmp, then logind.
pub const ANCHORS: [&str; 2] = ["agetty", "systemd-logind"];

/// How far above the floor an anchor may sit: one further up was started
/// again long after the boot and says nothing about where its units began.
const ANCHOR_SPAN: u32 = 2048;

/// The clock ticks a second in which `/proc/<pid>/stat` gives a process's
/// start (`USER_HZ`, what `sysconf(_SC_CLK_TCK)` returns): 100 on every
/// architecture NAILS builds for.
const TICKS_PER_SECOND: u64 = 100;

/// How long after the first process of a start still running a process may
/// have started to count as one that start ran, in clock ticks: a minute. A
/// boot or a soft-reboot usually starts its getty and logind within seconds
/// of its first units; one it starts later, after waiting for a device or a
/// password, is no anchor. A getty started again after a login that ended
/// within that minute is not told apart.
pub const START_WINDOW: u64 = 60 * TICKS_PER_SECOND;

/// A process the entry anchors on: its `comm`, its controlling terminal (the
/// getty of tty1 is told from a serial one) and its number in the decoy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    /// The process's `comm`, one of [`ANCHORS`].
    pub comm: String,
    /// Its controlling terminal, as `/proc/<pid>/stat` gives it (0 for none).
    pub tty: i32,
    /// Its number in the decoy.
    pub pid: u32,
}

/// What the entry records of the decoy's process numbers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// The lowest number the decoy's own userspace held at entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub floor: Option<u32>,
    /// The decoy's anchors at entry, in the order of [`ANCHORS`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anchors: Vec<Anchor>,
    /// The counter as the entry's switch handed over to the hidden root,
    /// which only the removed way back set: nothing sets it now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_switch: Option<u32>,
    /// The counter the removed way back set, measured when it was armed:
    /// nothing sets it now, and a record from an older release still reads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counter: Option<u32>,
}

impl Record {
    /// Whether nothing was recorded.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// A live userspace process in the root PID 1 runs in.
struct Process {
    pid: u32,
    comm: String,
    tty: i32,
    /// When it started, in clock ticks since boot.
    start: u64,
}

impl Process {
    /// Whether it started at most [`START_WINDOW`] after `first`, the first
    /// process of a start still running, so that start ran it.
    fn started_with(&self, first: &Process) -> bool {
        self.start.saturating_sub(first.start) <= START_WINDOW
    }
}

/// Every live userspace process in the root PID 1 runs in, under the procfs
/// at `proc` (`/proc` on the real system): neither PID 1 nor a kernel thread
/// nor a zombie, nor a process kept from the initrd or running in another root
/// (a chroot or a container), whose numbers say nothing about where this
/// root's start began, nor one a soft-reboot leaves running
/// ([`survives_soft_reboot`]), whose number and start can come from an
/// earlier start.
fn processes(proc: &Path) -> Vec<Process> {
    let Some(root) = file_id(&proc.join("1").join("root")) else {
        return Vec::new();
    };
    let Ok(dir) = std::fs::read_dir(proc) else {
        return Vec::new();
    };
    let cgroups = cgroups_beside(proc);
    dir.flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
        .filter(|&pid| pid > 1)
        .filter_map(|pid| {
            let dir = proc.join(pid.to_string());
            let stat = parse_stat(&std::fs::read_to_string(dir.join("stat")).ok()?)?;
            if stat.is_kernel_thread()
                || stat.state == 'Z'
                || file_id(&dir.join("root")) != Some(root)
                || survives_soft_reboot(&dir, &cgroups)
            {
                return None;
            }
            let comm = std::fs::read_to_string(dir.join("comm")).ok()?;
            Some(Process {
                pid,
                comm: comm.trim_end_matches('\n').to_string(),
                tty: stat.tty,
                start: stat.start_time,
            })
        })
        .collect()
}

/// The extended attribute systemd sets on the cgroup of a unit with
/// `SurviveFinalKillSignal=yes`, and the one it reads where the first is
/// absent (a kernel before 5.7 has no `user` attributes on cgroups).
const SURVIVE_XATTRS: [&str; 2] = [
    "user.survive_final_kill_signal",
    "trusted.survive_final_kill_signal",
];

/// The unified cgroup hierarchy beside the procfs at `proc`:
/// `/sys/fs/cgroup` for `/proc`.
pub(crate) fn cgroups_beside(proc: &Path) -> PathBuf {
    proc.parent()
        .unwrap_or(Path::new("/"))
        .join(crate::cgroup::CGROUP_ROOT.trim_start_matches('/'))
}

/// Whether a soft-reboot leaves the process at `dir` (`/proc/<pid>`) running,
/// as systemd decides before the switch, when it kills every other userspace
/// process: it sits in a cgroup systemd marked for a unit with
/// `SurviveFinalKillSignal=yes` (in the hierarchy at `cgroups`), or it runs
/// as root with an `argv[0]` that begins with `@`, as a root storage daemon
/// does. A file that cannot be read counts for neither.
pub(crate) fn survives_soft_reboot(dir: &Path, cgroups: &Path) -> bool {
    in_surviving_cgroup(dir, cgroups) || is_storage_daemon(dir)
}

/// Whether the cgroup of the process at `dir` carries one of
/// [`SURVIVE_XATTRS`] set to true, the first that is there counting.
fn in_surviving_cgroup(dir: &Path, cgroups: &Path) -> bool {
    let Some(path) = std::fs::read_to_string(dir.join("cgroup"))
        .ok()
        .and_then(|content| crate::cgroup::v2_path(&content))
    else {
        return false;
    };
    let cgroup = crate::cgroup::dir(cgroups, &path);
    SURVIVE_XATTRS.iter().find_map(|name| {
        let mut value = [0u8; 16];
        let len = rustix::fs::getxattr(&cgroup, *name, &mut value[..]).ok()?;
        Some(is_true(&value[..len]))
    }) == Some(true)
}

/// Whether the attribute value `value` reads as true, as systemd parses a
/// boolean: up to a NUL, `1`, `yes`, `y`, `true`, `t` or `on` in any case.
fn is_true(value: &[u8]) -> bool {
    let text = value.split(|&b| b == 0).next().unwrap_or_default();
    ["1", "yes", "y", "true", "t", "on"]
        .iter()
        .any(|yes| text.eq_ignore_ascii_case(yes.as_bytes()))
}

/// Whether the process at `dir` runs as root (its real uid) with an
/// `argv[0]` that begins with `@`, which systemd's soft-reboot leaves running
/// as a root storage daemon.
fn is_storage_daemon(dir: &Path) -> bool {
    std::fs::read(dir.join("cmdline")).is_ok_and(|argv| argv.first() == Some(&b'@'))
        && std::fs::read_to_string(dir.join("status"))
            .ok()
            .and_then(|status| crate::proc::parse_status_uid(&status))
            == Some(0)
}

/// The entry's part of the record, read in the decoy under the procfs at
/// `proc` and the cgroup hierarchy beside it (`/sys/fs/cgroup` for `/proc`):
/// the floor (the lowest number among them) and, for each of [`ANCHORS`], the
/// lowest-numbered such process that the floor's start ran
/// ([`START_WINDOW`]), when it sits no more than [`ANCHOR_SPAN`] above the
/// floor.
pub fn record(proc: &Path) -> Record {
    let live = processes(proc);
    let Some(first) = live.iter().min_by_key(|p| p.pid) else {
        return Record::default();
    };
    let anchors = ANCHORS
        .iter()
        .filter_map(|comm| {
            let anchor = live
                .iter()
                .filter(|p| p.comm == *comm && p.started_with(first))
                .min_by_key(|p| p.pid)?;
            (anchor.pid - first.pid <= ANCHOR_SPAN).then(|| Anchor {
                comm: anchor.comm.clone(),
                tty: anchor.tty,
                pid: anchor.pid,
            })
        })
        .collect();
    Record {
        floor: Some(first.pid),
        anchors,
        ..Record::default()
    }
}

/// The device and inode of the file `path` names, following a link: the
/// directory a `/proc/<pid>/root` link names, or a namespace.
///
/// Only the inode number is asked for, and from the inode the kernel holds
/// (`AT_STATX_DONT_SYNC`): a plain `stat` has NFS and FUSE check expired
/// attributes with their server, which waits for good on a hard NFS mount
/// whose server is gone or a FUSE filesystem whose daemon hangs. `None` when
/// the kernel reports no inode number.
fn file_id(path: &Path) -> Option<(u32, u32, u64)> {
    use rustix::fs::{AtFlags, CWD, StatxFlags, statx};
    let stat = statx(CWD, path, AtFlags::STATX_DONT_SYNC, StatxFlags::INO).ok()?;
    StatxFlags::from_bits_retain(stat.stx_mask)
        .contains(StatxFlags::INO)
        .then_some((stat.stx_dev_major, stat.stx_dev_minor, stat.stx_ino))
}

#[cfg(test)]
#[path = "fresh_pids_tests.rs"]
mod tests;
