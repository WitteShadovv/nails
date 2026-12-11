// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The decoy's processes that PID 1 would still kill at the switch into the
//! hidden root, ended first by the entry's transition step.
//!
//! PID 1 sends every process left once the transition step has ended
//! `SIGTERM` and at once `SIGKILL`. [`end_leftovers`] kills those processes as
//! PID 1 would, before the write fence, so that none of them holds a decoy
//! filesystem open, and leaves udevd's to PID 1 ([`LEFT_TO_THE_SWITCH`]).
//!
//! Like the rest of the transition, nothing here logs, and every step is
//! best effort.

use crate::proc::ProcessHandle;
use crate::whole_root::tools::{self, TOOL_BUDGET};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Where the tail steps look.
#[derive(Debug, Clone)]
pub struct Places {
    /// The procfs (`/proc`), with the cgroup hierarchy beside it
    /// (`/sys/fs/cgroup`).
    pub proc: PathBuf,
    /// `/sys/dev/block`, which names a block device by its number.
    pub sys_dev_block: PathBuf,
    /// `/sys/fs/ext4`, one folder per mounted ext4 filesystem.
    pub sys_fs_ext4: PathBuf,
    /// The process that holds journald's sockets, under `proc`: PID 1.
    pub journal_holder: u32,
    /// The folder of journald's sockets, `/run/systemd`: they lie in its
    /// `journal/` folder, a namespace's in `journal.<namespace>/`.
    pub journal_run: PathBuf,
}

impl Places {
    /// The real system.
    pub fn system() -> Self {
        Self {
            proc: PathBuf::from("/proc"),
            sys_dev_block: PathBuf::from("/sys/dev/block"),
            sys_fs_ext4: PathBuf::from("/sys/fs/ext4"),
            journal_holder: 1,
            journal_run: PathBuf::from("/run/systemd"),
        }
    }
}

/// The processes PID 1 would still signal at the switch, under the procfs at
/// `proc` (and the cgroup hierarchy beside it): every one but PID 1, `own`
/// (this step), kernel threads, zombies, and those systemd leaves running
/// across a soft-reboot (a `SurviveFinalKillSignal=yes` unit's, a root
/// storage daemon's). A process whose state cannot be read is left alone, as
/// PID 1 leaves it.
pub fn leftovers(proc: &Path, own: u32) -> Vec<u32> {
    let Ok(dir) = std::fs::read_dir(proc) else {
        return Vec::new();
    };
    let cgroups = crate::whole_root::fresh_pids::cgroups_beside(proc);
    let mut pids: Vec<u32> = dir
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
        .filter(|&pid| pid > 1 && pid != own)
        .filter(|&pid| {
            let dir = proc.join(pid.to_string());
            let Some(stat) = std::fs::read_to_string(dir.join("stat"))
                .ok()
                .and_then(|text| crate::proc::parse_stat(&text))
            else {
                return false;
            };
            !stat.is_kernel_thread()
                && stat.state != 'Z'
                && stat.state != 'X'
                && !crate::whole_root::fresh_pids::survives_soft_reboot(&dir, &cgroups)
        })
        .collect();
    pids.sort_unstable();
    pids
}

/// How many rounds [`end_leftovers`] makes: a process that forked before its
/// kill leaves a child the next round finds, and a unit PID 1 started again
/// before its stop job was queued leaves a new process.
const KILL_ROUNDS: usize = 4;

/// How long [`end_leftovers`] waits in each round for PID 1 to reap the
/// processes it killed. A process in uninterruptible sleep dies only when the
/// sleep ends.
const REAP_BUDGET: Duration = Duration::from_secs(5);

/// How long [`end_leftovers`] waits in each round for the stop jobs it queued
/// and for any other job but `own_jobs`.
const JOBS_BUDGET: Duration = Duration::from_secs(5);

/// The service each of `pids` runs in, under the procfs at `proc`: the
/// outermost `.service` of its cgroup path (`user@1000.service` for a
/// process of a user manager), each once, sorted. A process outside a
/// service (a scope, the root cgroup) has none.
pub fn services_of(proc: &Path, pids: &[u32]) -> Vec<String> {
    let mut units: Vec<String> = pids
        .iter()
        .filter_map(|&pid| service_of(proc, pid))
        .collect();
    units.sort();
    units.dedup();
    units
}

/// The outermost `.service` of the cgroup path of `pid` under the procfs at
/// `proc`, or `None` for a process outside a service or one whose cgroup
/// cannot be read.
fn service_of(proc: &Path, pid: u32) -> Option<String> {
    let content = std::fs::read_to_string(proc.join(pid.to_string()).join("cgroup")).ok()?;
    let path = crate::cgroup::v2_path(&content)?;
    path.split('/')
        .find(|segment| segment.ends_with(".service") && segment.len() > ".service".len())
        .map(str::to_string)
}

/// The services whose processes [`end_leftovers`] leaves to PID 1, which
/// ends them at the switch as at a plain soft-reboot: udevd. PID 1's final
/// kill names udevd's processes by their generic names, as a plain
/// soft-reboot does.
pub const LEFT_TO_THE_SWITCH: [&str; 1] = ["systemd-udevd.service"];

/// The processes [`end_leftovers`] ends, under the procfs at `proc`: those of
/// [`leftovers`] that run in none of the services of [`LEFT_TO_THE_SWITCH`].
pub fn to_end(proc: &Path, own: u32) -> Vec<u32> {
    leftovers(proc, own)
        .into_iter()
        .filter(|&pid| {
            service_of(proc, pid).is_none_or(|unit| !LEFT_TO_THE_SWITCH.contains(&unit.as_str()))
        })
        .collect()
}

/// End every process [`to_end`] lists on the real system (`places.proc`
/// must be `/proc`), in rounds until none is left. First it waits, bounded,
/// for every job but `own_jobs`, through `systemctl` when there is one, so
/// that a unit the soft-reboot is still stopping ends as the soft-reboot
/// stops it. Each round then queues a stop job for the services the
/// processes run in, so that PID 1 does not start one of them again under
/// `Restart=` (a queued stop job holds a restart back), SIGKILLs them, waits,
/// bounded, until PID 1 has reaped them (once a process is gone from `/proc`,
/// PID 1 has also logged what its end means for its unit, and that goes
/// before the cursor), and waits for every job but `own_jobs` and for any
/// restart still due. Returns the pids killed.
pub fn end_leftovers(places: &Places, systemctl: Option<&Path>, own_jobs: &[&str]) -> Vec<u32> {
    let own = std::process::id();
    let mut killed = Vec::new();
    if let Some(systemctl) = systemctl {
        let _ = tools::wait_for_other_jobs(systemctl, own_jobs, JOBS_BUDGET);
    }
    for _ in 0..KILL_ROUNDS {
        let pids = to_end(&places.proc, own);
        if pids.is_empty() {
            break;
        }
        if let Some(systemctl) = systemctl {
            let units = services_of(&places.proc, &pids);
            if !units.is_empty() {
                let mut args = vec!["stop", "--no-block", "--"];
                args.extend(units.iter().map(String::as_str));
                let _ = tools::run(systemctl, &args, TOOL_BUDGET);
            }
        }
        let handles: Vec<ProcessHandle> = pids
            .into_iter()
            .filter_map(ProcessHandle::open)
            .filter(ProcessHandle::kill)
            .collect();
        let deadline = Instant::now() + REAP_BUDGET;
        while handles.iter().any(is_unreaped) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        killed.extend(handles.iter().map(ProcessHandle::pid));
        if let Some(systemctl) = systemctl {
            let _ = tools::wait_for_other_jobs(systemctl, own_jobs, JOBS_BUDGET);
            let _ = settle_units(systemctl);
        }
    }
    killed
}

/// Whether the process `handle` opened is still in `/proc`: running, or a
/// zombie PID 1 has not reaped yet.
fn is_unreaped(handle: &ProcessHandle) -> bool {
    crate::proc::stat(handle.pid()).is_some_and(|s| s.start_time == handle.start_time())
}

/// How long [`settle_units`] waits for PID 1 to give up the restarts the
/// kills scheduled.
const RESTART_BUDGET: Duration = Duration::from_secs(5);

/// Wait, bounded, until no unit waits to restart: a unit with `Restart=`
/// whose process [`end_leftovers`] killed schedules a restart, which the
/// soft-reboot refuses, and PID 1 logs that refusal when the restart is due.
/// Returns whether none waits any more.
pub fn settle_units(systemctl: &Path) -> bool {
    let deadline = Instant::now() + RESTART_BUDGET;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        let Some(list) = tools::run_output(
            systemctl,
            &[
                "list-units",
                "--all",
                "--plain",
                "--no-legend",
                "--state=auto-restart",
            ],
            left.min(TOOL_BUDGET),
        ) else {
            return false;
        };
        if list.trim().is_empty() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The socket units of journald's namespaces, a pattern `systemctl` matches
/// against the loaded units.
pub const NAMESPACE_SOCKETS: &str = "systemd-journald@*.socket";

#[cfg(test)]
#[path = "tail_tests.rs"]
mod tests;
