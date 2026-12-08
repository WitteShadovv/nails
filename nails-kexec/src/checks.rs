// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The checks before the entry: the kept checks of the decoy and the kexec
//! facts.
//!
//! A check of the soft-reboot entry is kept when the fact it guards can
//! still cause a write or a record on the decoy in the window from
//! `activate` to the kexec: the decoy's own shutdown, the volume held open
//! and mounted, the shell the command was typed into. Each kept check, by
//! its identifier ([`KEPT`]), and why:
//!
//! - `binary-location` (run before the copy in RAM, since it reads the
//!   running file): a program started from the decoy's disk, or through a
//!   link there, stamps that file's access time.
//! - `hidden-volume`: a second mount of the volume stays reachable to the
//!   decoy's desktop and indexers until the close, and its names reach the
//!   journal lines of the unmount and of the crypt layers' removal.
//! - `backend-detect`: the unmount can flush pending discards, and a trim
//!   timer can fire while the volume is open.
//! - `outer-volume`: the decoy's orderly shutdown flushes a read-write outer
//!   volume of the same device, which can write over the volume.
//! - `decoy-persistence` (with no override): a persistent journal, syslog
//!   or audit log records `activate` and the shutdown, an upgrade set to
//!   install at shutdown runs then, and a crash while the volume is open
//!   writes a dump.
//! - `incremental-history-flush`: a shell that writes each command as it
//!   starts writes the `activate` line before the end kills it.
//! - `locate-database`: an updatedb running now, or started by its timer
//!   while the volume is mounted, writes the volume's names to the decoy.
//! - `unattended-upgrade-run`: the shutdown's notice makes the upgrade's
//!   shutdown helper stop the run and log that on the decoy's disk.
//! - `swap`: swap on the decoy's disks can take the pages of this process,
//!   which holds the keys, or of the mounted volume's cache.
//! - `shutdown-blockers`: a program that blocks a shutdown stops logind's
//!   reboot after the volume is closed; read through logind ([`logind`]).
//! - `tools`: the only programs the entry starts are `busctl` (logind) and
//!   `systemctl`, found in the system's own directories.
//!
//! The soft-reboot checks not kept guard only what happens while the decoy
//! keeps running beside a session, or what acts at the decoy's next boot,
//! which the kexec replaces: among them `pending-offline-update`, since only
//! the system-update generator acts on its marker, at the decoy's next
//! boot.
//!
//! The kexec facts: loading must be allowed (`kexec_load_disabled` names its
//! source when it is set), no image may be loaded already, no crash kernel
//! loaded, no load limit counting the loads and unloads, no kexec-tools
//! setting that loads its own kernel at shutdown, no hardware watchdog kept
//! armed across the kexec, no crash reporter that would keep a report of an
//! oops on the disk, systemd's two units of a kexec restart loaded
//! (`kexec.target` and `systemd-kexec.service`: logind refuses the reboot
//! when the target is masked or missing), and the program running in the
//! computer's first process namespace. In a child namespace (a container,
//! or `unshare`) its kills would not reach the shells outside, and a
//! power-off would end only that namespace and leave the machine running,
//! with a kernel loaded.
//!
//! [`logind`]: nails_enter::logind

use crate::Refusal;
use nails_core::preflight::{
    BackendDetectCheck, BinaryLocationCheck, CheckResult, DecoyPersistenceCheck, HiddenVolumeCheck,
    IncrementalHistoryFlushCheck, InspectedShell, LocateDatabaseCheck, OuterVolumeCheck,
    PreFlightCheck, PreFlightRegistry, SwapCheck, UpgradeRunCheck,
};
use nails_core::{Filesystem, RealFilesystem};
use nails_teardown::whole_root::tools::{self, Outcome, TOOL_BUDGET};
use std::path::{Path, PathBuf};

/// The kept checks run after the copy in RAM starts, in order.
pub const KEPT: [&str; 10] = [
    "hidden-volume",
    "backend-detect",
    "outer-volume",
    "decoy-persistence",
    "incremental-history-flush",
    "locate-database",
    "unattended-upgrade-run",
    "swap",
    "shutdown-blockers",
    "tools",
];

/// The kept check run before the copy in RAM starts.
pub const BEFORE_COPY: &str = "binary-location";

/// The programs the entry starts.
pub const TOOLS: [&str; 2] = ["busctl", "systemctl"];

/// The kept checks for the volume at `root`, on a decoy with a declarative
/// configuration layer or not (`layered`), with the shell the command was
/// typed into.
pub fn registry(
    root: &Path,
    layered: bool,
    shell: Option<InspectedShell>,
) -> PreFlightRegistry<RealFilesystem> {
    let root = root.to_path_buf();
    let mut registry = PreFlightRegistry::new();
    registry.add_check(Box::new(HiddenVolumeCheck::new(root.clone())));
    registry.add_check(Box::new(BackendDetectCheck::new(root.clone())));
    registry.add_check(Box::new(OuterVolumeCheck::new(root.clone())));
    registry.add_check(Box::new(
        DecoyPersistenceCheck::new(false, layered).with_hidden_root(root.clone()),
    ));
    registry.add_check(Box::new(match shell {
        Some(shell) => IncrementalHistoryFlushCheck::new(shell),
        None => IncrementalHistoryFlushCheck::disabled(),
    }));
    registry.add_check(Box::new(LocateDatabaseCheck::new(root, layered)));
    registry.add_check(Box::new(UpgradeRunCheck::new()));
    registry.add_check(Box::new(SwapCheck));
    registry.add_check(Box::new(Blockers(tools::find(None, "busctl"))));
    registry.add_check(Box::new(Tools));
    registry
}

/// The check run before the copy, for the volume at `root` and the program
/// name the shell gave.
pub fn before_copy(root: &Path, caller: Option<&std::ffi::OsStr>) -> CheckResult {
    let check = BinaryLocationCheck::new(root.to_path_buf()).with_caller_path(caller);
    match check.run(&RealFilesystem) {
        Ok(result) => result,
        Err(e) => CheckResult::fail(format!("the check did not run: {e}")),
    }
}

/// Print each result of `results` that is not a pass, and refuse when one
/// failed.
pub fn report(results: &[(String, CheckResult)]) -> Result<(), Refusal> {
    let mut failed = Vec::new();
    for (name, result) in results {
        if result.is_fail() {
            failed.push(name.as_str());
        }
        if result.is_fail() || result.is_warn() {
            let mark = if result.is_fail() { "refused" } else { "warning" };
            eprintln!("{name}: {mark}: {}", result.message());
            if let Some(fix) = result.remediation() {
                eprintln!("{fix}");
            }
        }
    }
    match failed.as_slice() {
        [] => Ok(()),
        names => Err(Refusal::new("kept-check", format!("refused by {}", names.join(", ")))),
    }
}

/// logind's shutdown blockers, by the `busctl` found.
struct Blockers(Option<PathBuf>);

impl<F: Filesystem> PreFlightCheck<F> for Blockers {
    fn name(&self) -> &'static str {
        "shutdown-blockers"
    }
    fn description(&self) -> &'static str {
        "No program blocks a shutdown"
    }
    fn run(&self, _fs: &F) -> nails_core::Result<CheckResult> {
        let blockers = self.0.as_deref().and_then(nails_enter::logind::blockers);
        Ok(match blockers {
            None => CheckResult::fail("logind does not answer, so the restart could not be asked"),
            Some(names) if names.is_empty() => {
                CheckResult::Pass("nothing blocks a shutdown".into())
            }
            Some(names) => CheckResult::fail_with(
                format!("{} block a shutdown", names.join(", ")),
                "let them finish, or end them, then try again",
            ),
        })
    }
}

/// The programs the entry starts.
struct Tools;

impl<F: Filesystem> PreFlightCheck<F> for Tools {
    fn name(&self) -> &'static str {
        "tools"
    }
    fn description(&self) -> &'static str {
        "The programs the entry starts are found"
    }
    fn run(&self, _fs: &F) -> nails_core::Result<CheckResult> {
        let missing: Vec<&str> =
            TOOLS.into_iter().filter(|t| tools::find(None, t).is_none()).collect();
        Ok(match missing.as_slice() {
            [] => CheckResult::Pass("busctl and systemctl found".into()),
            names => CheckResult::fail(format!(
                "not found in the system's directories: {}",
                names.join(", ")
            )),
        })
    }
}

/// What the entry reads of the kernel and the system for the kexec facts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    /// `/proc/sys/kernel/kexec_load_disabled`.
    pub load_disabled: String,
    /// Where it was set, when it is.
    pub disabled_by: Option<String>,
    /// `/sys/kernel/kexec_loaded`.
    pub loaded: String,
    /// `/sys/kernel/kexec_crash_loaded`, where the kernel has it.
    pub crash_loaded: Option<String>,
    /// `/proc/sys/kernel/kexec_load_limit_reboot`, where the kernel has it.
    pub limit_reboot: Option<String>,
    /// `/etc/default/kexec`, kexec-tools' setting, where it exists.
    pub default_kexec: Option<String>,
    /// `/proc/cmdline`.
    pub cmdline: String,
    /// systemd's `system.conf` and its drop-ins, in the order systemd reads
    /// them.
    pub system_conf: Vec<String>,
    /// The link `/proc/self/ns/pid`, as text.
    pub pid_ns: String,
    /// The load states of `kexec.target` and `systemd-kexec.service`, a line
    /// each, as `systemctl` prints them for [`KEXEC_UNITS`]; `None` when
    /// systemd did not answer.
    pub kexec_units: Option<String>,
}

/// The link of the computer's first process namespace: the kernel gives it
/// this inode number on every machine (`PROC_PID_INIT_INO`).
pub const FIRST_PID_NS: &str = "pid:[4026531836]";

/// The arguments of `systemctl` for the load states of the two units of a
/// kexec restart.
pub const KEXEC_UNITS: [&str; 5] =
    ["show", "--property=LoadState", "--value", "kexec.target", "systemd-kexec.service"];

/// The load states of the two units of a kexec restart, asked of `systemctl`
/// ([`KEXEC_UNITS`]); `None` with no `systemctl`, or when it did not answer.
pub fn kexec_units(systemctl: Option<&Path>) -> Option<String> {
    tools::run_output(systemctl?, &KEXEC_UNITS, TOOL_BUDGET)
}

/// Whether `text`, the answer to [`KEXEC_UNITS`], says both units are
/// loaded: two states, both `loaded`.
fn kexec_units_loaded(text: &str) -> bool {
    let states: Vec<&str> = text.lines().map(str::trim).filter(|line| !line.is_empty()).collect();
    states == ["loaded", "loaded"]
}

/// The value of `key=` in `text`'s last assignment, quotes taken off.
fn assigned<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let mut values =
        text.lines().map(str::trim).filter_map(|line| line.strip_prefix(key)?.strip_prefix('='));
    values.next_back().map(|value| value.trim().trim_matches(|c| c == '"' || c == '\''))
}

/// Whether a watchdog time is off.
fn off(value: &str) -> bool {
    matches!(value, "" | "0" | "off" | "0s")
}

/// Every kexec fact that refuses the entry.
pub fn judge(facts: &Facts) -> Vec<Refusal> {
    let mut refused = Vec::new();
    if facts.load_disabled.trim() != "0" {
        let by = facts.disabled_by.as_deref().unwrap_or("a write since this system started");
        refused.push(Refusal::new(
            "kexec-disabled",
            format!(
                "loading a kernel is switched off (kexec_load_disabled, set by {by}); it stays off \
                 until a restart, and a change to that setting is visible and dated"
            ),
        ));
    }
    if facts.loaded.trim() != "0" {
        let text = "a kernel is loaded for a restart already; unload it with `activate --cancel`";
        refused.push(Refusal::new("kexec-loaded", text));
    }
    if facts.crash_loaded.as_deref().is_some_and(|text| text.trim() != "0") {
        refused.push(Refusal::new(
            "crash-kernel",
            "a crash kernel is loaded, which would write this memory to a disk",
        ));
    }
    if facts.limit_reboot.as_deref().is_some_and(|text| text.trim() != "-1") {
        let text = "this kernel limits kernel loads (kexec_load_limit_reboot) and counts every \
                    load and unload; the entry needs no limit (-1), which takes a restart";
        refused.push(Refusal::new("kexec-limit", text));
    }
    let load_kexec = facts.default_kexec.as_deref().and_then(|text| assigned(text, "LOAD_KEXEC"));
    if load_kexec.is_some_and(|value| matches!(value, "true" | "yes" | "1")) {
        let text =
            "kexec-tools loads a kernel of its own at shutdown (LOAD_KEXEC in /etc/default/kexec)";
        refused.push(Refusal::new("load-kexec", text));
    }
    let word = facts
        .cmdline
        .split_ascii_whitespace()
        .find_map(|w| w.strip_prefix("systemd.watchdog_sec="));
    let kexec_watchdog =
        facts.system_conf.iter().filter_map(|t| assigned(t, "KExecWatchdogSec")).next_back();
    if word.is_some_and(|value| !off(value)) || kexec_watchdog.is_some_and(|value| !off(value)) {
        let text = "a hardware watchdog stays armed across the restart (systemd.watchdog_sec= or \
                    KExecWatchdogSec=) and would reset the machine into this system";
        refused.push(Refusal::new("watchdog", text));
    }
    if facts.kexec_units.as_deref().map(kexec_units_loaded) != Some(true) {
        let text = "systemd would not start the restart: kexec.target or systemd-kexec.service \
                    is masked or missing, or systemd did not answer";
        refused.push(Refusal::new("kexec-target", text));
    }
    if facts.pid_ns.trim() != FIRST_PID_NS {
        let text = "this program does not run in the computer's first process namespace (it \
                    runs in a container, or under unshare): it would not reach the shells \
                    outside, and its power-off would end only that namespace";
        refused.push(Refusal::new("pid-namespace", text));
    }
    refused
}

/// Where `kexec_load_disabled` was set: the command line, or the first
/// sysctl file that names it.
pub fn disabled_source(cmdline: &str, sysctl_files: &[(PathBuf, String)]) -> Option<String> {
    if cmdline.split_ascii_whitespace().any(|w| w.starts_with("sysctl.kernel.kexec_load_disabled="))
    {
        return Some("the kernel command line".into());
    }
    let names = |text: &String| text.contains("kexec_load_disabled");
    let file = sysctl_files.iter().find(|(_, text)| names(text));
    file.map(|(path, _)| path.display().to_string())
}

/// Whether the unit `unit` is active, by `systemctl is-active`; an answer
/// that did not come counts as active.
pub fn active(systemctl: &Path, unit: &str) -> bool {
    tools::run(systemctl, &["is-active", "--quiet", unit], TOOL_BUDGET) != Outcome::Refused
}

#[cfg(test)]
#[path = "checks_tests.rs"]
mod tests;
