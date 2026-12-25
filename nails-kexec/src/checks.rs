// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The checks before the entry: the kept checks of the decoy, the kexec
//! facts, and where the entry runs.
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
//! - `backend-entries`: a line of the decoy's fstab or crypttab, the one for
//!   the initramfs too, that opens or mounts the volume, or one of its
//!   clonetab, veritytab or integritytab, names it on the decoy's disk, `noauto` or not, and the decoy's next boot
//!   may open it, or write to it for a clonetab line. The attach gate of
//!   `hidden-volume` lets such a line be, since it makes no write to the volume
//!   land elsewhere.
//! - `suspicious-nails-reference` (on NixOS): a `.nix` file of the decoy's
//!   `/etc/nixos` that names the volume, its device or this program is read by
//!   an examination, as the lines of `backend-entries` are.
//! - `backend-detect`: the unmount can flush pending discards, and a trim
//!   timer can fire while the volume is open.
//! - `outer-volume`: the decoy's orderly shutdown flushes a read-write outer
//!   volume of the same device, which can write over the volume.
//! - `backend-partition-type`: the decoy's next boot mounts, swaps on or asks
//!   the passphrase of a volume whose partition, on a disk it boots from, has
//!   one of the types systemd acts on, and the partition table shows the type.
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
//! - `residue-catalog` (warns only): a channel the residue catalog probes by
//!   path is live, such as LVM's metadata archive or udisks2's state, which
//!   names the volume's storage, or the time stamps of timers and the clock.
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
//! armed across the kexec, no hardware watchdog timer running (such as the
//! chipset's `iTCO_wdt`, which firmware can start; one that does not show
//! its state refuses too), no crash reporter that would keep a report of an
//! oops on the disk, systemd's two units of a power-off loaded
//! (`poweroff.target` and `systemd-poweroff.service`: logind refuses the
//! power-off when the target is masked or missing), a systemd that is recent
//! enough ([`systemd_version`]), and the program running in the
//! computer's first process namespace. In a child namespace (a container,
//! or `unshare`) its kills would not reach the shells outside, and a
//! power-off would end only that namespace and leave the machine running,
//! with a kernel loaded.
//!
//! Where the entry runs ([`judge_unit`]). The end kills the operator's
//! shells before the final load, and the restart must outlive them. So the
//! entry refuses, while the volume is still open and the refusal can be
//! read:
//!
//! - in a systemd unit that is no scope. A service stops when its main
//!   process ends, and systemd then sends the rest of it SIGTERM: started
//!   from a shell that runs as such a service, or as the service's own main
//!   process, `activate` and the guard would get that SIGTERM in the middle
//!   of the end, on every attempt. Under `systemd-run -t` the shell runs as
//!   a service, and under `run0` too where `run0` opens no login session
//!   (no `pam_systemd` in its PAM stack, or `--slice`). A scope has no main
//!   process and stops only when it is told to;
//! - in the scope of a login whose programs logind ends once the login
//!   does (`KillUserProcesses`, `KillOnlyUsers`, `KillExcludeUsers`, as
//!   logind holds them, by its own rule): the shell kill ends the login.
//!   A login on a console or over ssh, `machinectl shell` and `run0` with
//!   `pam_systemd` (without `--slice`) each open a login session, so this
//!   rule judges them, not the one above.
//!
//! Each refusal names the way out that works anywhere: a scope of its own,
//! `systemd-run --scope`. A terminal that runs inside a compositor's
//! service is refused too, though it would have worked: the rule is a
//! positive one. What the rule does not foresee: a user record of its own
//! that tells logind to end that user's programs, a user manager that stops
//! at once when the user's last login ends (`UserStopDelaySec=0`) above a
//! scope of its, a scope that another unit takes down with it (`BindsTo=`),
//! and a stop someone asks for by hand. A machine with no unified control
//! group hierarchy is refused, since the unit cannot be told.
//!
//! [`logind`]: nails_enter::logind

use crate::Refusal;
use nails_core::preflight::{
    BackendDetectCheck, BackendEntriesCheck, BackendPartitionTypeCheck, BinaryLocationCheck,
    CheckResult, DecoyPersistenceCheck, HiddenVolumeCheck, IncrementalHistoryFlushCheck,
    InspectedShell, LocateDatabaseCheck, OuterVolumeCheck, PreFlightCheck, PreFlightRegistry,
    ResidueCatalogCheck, SuspiciousNailsReferenceCheck, SwapCheck, UpgradeRunCheck,
};
use nails_core::process::systemd_version::property_version;
use nails_core::{Filesystem, RealFilesystem, RuntimeEnv, TargetUser};
use nails_enter::logind::Kill;
use nails_sys::tools::{self, TOOL_BUDGET};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The kept checks run after the copy in RAM starts, in order; [`ON_A_LAYER`]
/// only on a decoy with a declarative configuration layer.
pub const KEPT: [&str; 14] = [
    "hidden-volume",
    "backend-entries",
    "suspicious-nails-reference",
    "backend-detect",
    "outer-volume",
    "backend-partition-type",
    "decoy-persistence",
    "incremental-history-flush",
    "locate-database",
    "unattended-upgrade-run",
    "residue-catalog",
    "swap",
    "shutdown-blockers",
    "tools",
];

/// The kept check of the decoy's own configuration, which only a decoy with a
/// declarative configuration layer (NixOS) has.
pub const ON_A_LAYER: &str = "suspicious-nails-reference";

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
    registry.add_check(Box::new(BackendEntriesCheck::new(root.clone())));
    if layered {
        registry.add_check(Box::new(SuspiciousNailsReferenceCheck::new(root.clone())));
    }
    registry.add_check(Box::new(BackendDetectCheck::new(root.clone())));
    registry.add_check(Box::new(OuterVolumeCheck::new(root.clone())));
    registry.add_check(Box::new(BackendPartitionTypeCheck::new(root.clone())));
    registry.add_check(Box::new(
        DecoyPersistenceCheck::new(false, layered).with_hidden_root(root.clone()),
    ));
    registry.add_check(Box::new(match shell {
        Some(shell) => IncrementalHistoryFlushCheck::new(shell),
        None => IncrementalHistoryFlushCheck::disabled(),
    }));
    registry.add_check(Box::new(LocateDatabaseCheck::new(root, layered)));
    registry.add_check(Box::new(UpgradeRunCheck::new()));
    registry.add_check(Box::new(ResidueCatalogCheck::new()));
    registry.add_check(Box::new(SwapCheck));
    registry.add_check(Box::new(Blockers(tools::find(None, "busctl"))));
    registry.add_check(Box::new(Tools));
    registry
}

/// The `swap` check alone, as [`registry`] runs it, on the system `fs`
/// reads: `init --clone` makes it before it asks for a password, which
/// chpasswd holds in memory a disk swap could take.
pub fn swap_on<F: Filesystem>(fs: &F) -> Result<(), Refusal> {
    let result = match SwapCheck.run(fs) {
        Ok(result) => result,
        Err(e) => CheckResult::fail(format!("the check did not run: {e}")),
    };
    report(&[("swap".to_string(), result)])
}

/// The `backend-entries` and `backend-partition-type` checks alone, as
/// [`registry`] runs them, for the volume at `root` on the system `fs`
/// reads: `init` makes them before it writes, since a file system this
/// system mounts by a line or by its partition's type is this system's own.
pub fn not_this_systems<F: Filesystem>(fs: &F, root: &Path) -> Result<(), Refusal> {
    let entries = BackendEntriesCheck::new(root.to_path_buf()).run(fs);
    let kind = BackendPartitionTypeCheck::new(root.to_path_buf()).run(fs);
    let result = |found: nails_core::Result<CheckResult>| match found {
        Ok(result) => result,
        Err(e) => CheckResult::fail(format!("the check did not run: {e}")),
    };
    report(&[
        ("backend-entries".to_string(), result(entries)),
        ("backend-partition-type".to_string(), result(kind)),
    ])
}

/// The check run before the copy, for the volume at `root` and the
/// directories of the caller's `PATH`.
pub fn before_copy(root: &Path) -> CheckResult {
    let path = RuntimeEnv::from_process_env().path;
    let check = BinaryLocationCheck::new(root.to_path_buf()).with_caller_path(path.as_deref());
    match check.run(&RealFilesystem) {
        Ok(result) => result,
        Err(e) => CheckResult::fail(format!("the check did not run: {e}")),
    }
}

/// The kept checks' results for the volume at `root`, each by its name, on
/// this system and with the shell the operator typed into.
pub fn kept(root: &Path) -> Result<Vec<(String, CheckResult)>, Refusal> {
    let platform = nails_core::platform::detect_platform(&RealFilesystem);
    let platform =
        platform.map_err(|e| Refusal::new("platform", format!("cannot tell this system: {e}")))?;
    let operator = TargetUser::resolve_with(&RuntimeEnv::from_process_env()).ok();
    let shell = InspectedShell::typed(operator.as_ref())
        .or_else(|| operator.as_ref().map(InspectedShell::login));
    let registry = registry(root, platform.has_config_layer(), shell);
    Ok(registry.run_all_detailed(&RealFilesystem).0)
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
                // One line, whatever the text holds: the window reads it by its
                // start.
                eprintln!("  fix: {}", fix.replace('\n', " "));
            }
        }
    }
    match failed.as_slice() {
        [] => Ok(()),
        names => Err(Refusal::new("kept-check", format!("refused by {}", names.join(", ")))),
    }
}

/// The words no text that something may record holds: not the refusal of a
/// recorded terminal ([`crate::recorded`]), whose text goes into the record.
pub const WITHHELD: [&str; 6] =
    ["other system", "hidden", "protected", "written", "nails", "decoy"];

/// What a logind that answered neither time is told as.
pub const SILENT: &str = "logind did not answer, asked twice";

/// `ask` logind, and once more where it does not answer: on a busy computer
/// the first answer can come too late.
pub fn twice<T>(ask: impl Fn() -> Option<T>) -> Option<T> {
    ask().or_else(ask)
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
        let Some(busctl) = &self.0 else {
            return Ok(CheckResult::fail_with(
                "busctl was not found, so logind could not be asked",
                "busctl is a part of systemd: reinstall systemd, then try again",
            ));
        };
        Ok(match twice(|| nails_enter::logind::blockers(busctl)) {
            None => CheckResult::fail_with(
                SILENT,
                "wait a moment and try again; if it stays silent, restart this computer",
            ),
            Some(names) if names.is_empty() => {
                CheckResult::Pass("nothing blocks a shutdown".into())
            }
            Some(names) => CheckResult::fail_with(
                format!("{} block a shutdown", names.join(", ").escape_debug()),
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
    /// The load states of `poweroff.target` and `systemd-poweroff.service`, a
    /// line each, as `systemctl` prints them for [`POWER_OFF_UNITS`]; `None`
    /// when systemd did not answer.
    pub power_off_units: Option<String>,
    /// The hardware watchdogs under [`WATCHDOG_CLASS`]; `None` when the
    /// directory could not be read.
    pub watchdogs: Option<Vec<Watchdog>>,
}

/// Where the kernel lists its hardware watchdogs.
pub const WATCHDOG_CLASS: &str = "/sys/class/watchdog";

/// A hardware watchdog, as its directory under [`WATCHDOG_CLASS`] shows it;
/// an attribute is `None` where the kernel does not show it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Watchdog {
    /// The directory's name, such as `watchdog0`.
    pub name: String,
    /// `identity`, the driver's name for it, such as `iTCO_wdt`.
    pub identity: Option<String>,
    /// `state`: `active` while its timer runs.
    pub state: Option<String>,
    /// `timeout`, in seconds.
    pub timeout: Option<String>,
}

/// The hardware watchdogs under `class`: none when it does not exist.
pub fn watchdogs(class: &Path) -> std::io::Result<Vec<Watchdog>> {
    let entries = match std::fs::read_dir(class) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries?,
    };
    let attribute = |dir: &Path, name: &str| match std::fs::read_to_string(dir.join(name)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        text => text.map(Some),
    };
    let mut found = Vec::new();
    for entry in entries {
        let dir = entry?.path();
        found.push(Watchdog {
            name: dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
            identity: attribute(&dir, "identity")?,
            state: attribute(&dir, "state")?,
            timeout: attribute(&dir, "timeout")?,
        });
    }
    Ok(found)
}

/// The refusal of a hardware watchdog whose timer runs or cannot be told:
/// it would reset the machine in the hidden session, and a warm reset
/// starts this system with that session's memory still in place.
fn hardware_watchdog(dogs: Option<&[Watchdog]>) -> Option<Refusal> {
    const FIX: &str = "stop it (RuntimeWatchdogSec=off in systemd's settings, or stop the program \
                       that holds /dev/watchdog), or disable it in the firmware setup, then try \
                       again";
    let Some(dogs) = dogs else {
        let text = format!(
            "cannot read the hardware watchdogs ({WATCHDOG_CLASS}); one left running would \
             reset the machine during the session"
        );
        return Some(Refusal::new("hardware-watchdog", text));
    };
    let dog = dogs.iter().find(|dog| dog.state.as_deref().map(str::trim) != Some("inactive"))?;
    let identity = dog.identity.as_deref().map_or("an unknown driver", str::trim);
    let timeout = dog.timeout.as_deref().map_or("an unknown", str::trim);
    let how = match dog.state.as_deref() {
        Some(_) => format!("is running with a {timeout} s timeout"),
        None => "does not show whether it is running".to_owned(),
    };
    let text = format!(
        "the hardware watchdog {} ({identity}) {how}, and would reset the machine during the \
         session, which starts this system on the session's memory; {FIX}",
        dog.name
    );
    Some(Refusal::new("hardware-watchdog", text))
}

/// The link of the computer's first process namespace: the kernel gives it
/// this inode number on every machine (`PROC_PID_INIT_INO`).
pub const FIRST_PID_NS: &str = "pid:[4026531836]";

/// The oldest systemd NAILS supports on this system
/// (`docs/decoy-requirements.md`).
pub const MIN_SYSTEMD: u32 = 254;

/// The first systemd that may let nobody be for an empty `KillExcludeUsers=`.
/// Older ones hold such a setting as none, which lets root be, and answer an
/// empty list for the default. Releases 259.11, 260.7, 261.5 and 262.2 tell the
/// two apart and answer `root` for the default, so an empty list then lets
/// nobody be. The major version alone does not tell 259.10 from 259.11. The
/// version is PID 1's: a logind restarted into a newer systemd while PID 1
/// still runs an older one, before the reboot an upgrade asks for, is read by
/// the older rule.
const EMPTY_SPARES_NOBODY: u32 = 259;

/// The arguments of `busctl` for the version of the running systemd. It is a
/// constant of the program, so systemd reads no file for the answer, and it
/// is asked for alone: every property at once has it read files.
const VERSION: [&str; 6] = [
    "--timeout=2",
    "get-property",
    "org.freedesktop.systemd1",
    "/org/freedesktop/systemd1",
    "org.freedesktop.systemd1.Manager",
    "Version",
];

/// The major version of the running systemd, asked through `busctl`: `None`
/// with no answer.
fn running_systemd(busctl: &Path) -> Option<u32> {
    property_version(&tools::run_output(busctl, &VERSION, TOOL_BUDGET)?)
}

/// Refuse unless the running systemd is [`MIN_SYSTEMD`] or newer: with no
/// `busctl` or no answer, the version is not known.
pub fn systemd_version(busctl: Option<&Path>) -> Result<(), Refusal> {
    let found = match busctl.and_then(running_systemd) {
        Some(version) if version >= MIN_SYSTEMD => return Ok(()),
        Some(version) => format!("this system runs systemd {version}"),
        None => "systemd did not tell its version".to_owned(),
    };
    let text = format!("{found}, and systemd {MIN_SYSTEMD} or newer is needed");
    Err(Refusal::new("systemd-version", text))
}

/// [`systemd_version`] with this system's `busctl`: `activate` and `check`
/// make it with the kexec facts, `init` before it writes or asks.
pub fn systemd_here() -> Result<(), Refusal> {
    systemd_version(tools::find(None, "busctl").as_deref())
}

/// Every refusal of [`judge`] for `facts`, and [`systemd_here`]'s.
pub fn judge_here(facts: &Facts) -> Vec<Refusal> {
    let mut refused = judge(facts);
    refused.extend(systemd_here().err());
    refused
}

/// The two units of the power-off that becomes the restart
/// ([`crate::handover`]).
pub const POWER_OFF_UNITS: [&str; 2] = ["poweroff.target", "systemd-poweroff.service"];

/// The arguments of `systemctl` for the units systemd holds, one line each:
/// name, load state, active state. systemd answers from its memory. Asked
/// for one unit by name (`show`, `is-active`, a D-Bus property), it loads a
/// unit it does not hold from the disk, and `show` has it read the preset
/// files too: that dates those files, since systemd reads them through the
/// system's own mounts.
pub const LIST_UNITS: [&str; 6] =
    ["list-units", "--all", "--plain", "--no-legend", "--no-pager", "--full"];

/// The arguments of `systemctl` for the state of unit files, which it reads
/// itself (`--root`), without access times as every tool here, and asks
/// systemd nothing. One line each: name, state. A unit with no file has none.
const LIST_FILES: [&str; 6] =
    ["--root=/", "list-unit-files", "--plain", "--no-legend", "--no-pager", "--full"];

/// The word at `column` of the line of `list` that starts with `unit`.
pub(crate) fn listed<'a>(list: &'a str, unit: &str, column: usize) -> Option<&'a str> {
    let line = list.lines().find(|line| line.split_whitespace().next() == Some(unit))?;
    line.split_whitespace().nth(column)
}

/// The state of `unit`'s file ([`LIST_FILES`]), empty when it has none;
/// `None` when `systemctl` did not answer. [`POWER_OFF_UNITS`] are asked for too:
/// systemd ships both, so a list without either is no answer.
pub fn file_state(systemctl: &Path, unit: &str) -> Option<String> {
    let mut args = LIST_FILES.to_vec();
    args.extend(POWER_OFF_UNITS);
    args.push(unit);
    let list = tools::run_output(systemctl, &args, TOOL_BUDGET)?;
    POWER_OFF_UNITS.iter().find(|unit| listed(&list, unit, 1).is_some())?;
    Some(listed(&list, unit, 1).unwrap_or_default().to_owned())
}

/// The load states of [`POWER_OFF_UNITS`], one line each: the one systemd holds,
/// and for a unit it does not hold what its file says it would be. `None`
/// with no `systemctl`, or when it did not answer.
pub fn power_off_units(systemctl: Option<&Path>) -> Option<String> {
    let systemctl = systemctl?;
    let held = tools::run_output(systemctl, &LIST_UNITS, TOOL_BUDGET)?;
    let mut states = String::new();
    for unit in POWER_OFF_UNITS {
        let file = file_state(systemctl, unit)?;
        let on_disk = match file.as_str() {
            "" => "not-found",
            "masked" | "masked-runtime" | "bad" => file.as_str(),
            _ => "loaded",
        };
        // Both must do: a mask made since systemd read the unit counts too.
        let state =
            if on_disk == "loaded" { listed(&held, unit, 1).unwrap_or(on_disk) } else { on_disk };
        states.push_str(state);
        states.push('\n');
    }
    Some(states)
}

/// Whether `text`, the answer of [`power_off_units`], says both units are
/// loaded: two states, both `loaded`.
fn power_off_units_loaded(text: &str) -> bool {
    let states: Vec<&str> = text.lines().map(str::trim).filter(|line| !line.is_empty()).collect();
    states == ["loaded", "loaded"]
}

/// What logind says of the login whose scope the entry runs in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    /// The login's user.
    pub user: String,
    /// logind's settings for what a login leaves behind.
    pub kill: Kill,
    /// The major version of the running systemd, which an empty
    /// `KillExcludeUsers` is read by; `None` when it did not tell.
    pub systemd: Option<u32>,
}

impl Login {
    /// The login of `user`, its settings asked through `busctl`; `None` when
    /// logind does not answer.
    pub fn of(user: String, busctl: &Path) -> Option<Login> {
        let kill = nails_enter::logind::kill(busctl)?;
        Some(Login { user, kill, systemd: running_systemd(busctl) })
    }

    /// Whether logind ends this login's programs once the login ends: with an
    /// empty `KillExcludeUsers`, root's are let be only under a systemd known
    /// to be older than [`EMPTY_SPARES_NOBODY`].
    fn is_ended(&self) -> bool {
        let older = self.systemd.is_some_and(|version| version < EMPTY_SPARES_NOBODY);
        self.kill.ends(&self.user, older)
    }
}

/// The endings of systemd's unit names.
const UNIT_TYPES: [&str; 11] = [
    ".scope",
    ".service",
    ".slice",
    ".socket",
    ".mount",
    ".swap",
    ".automount",
    ".target",
    ".timer",
    ".path",
    ".device",
];

/// The innermost systemd unit of the control group that `cgroup`, the text
/// of `/proc/self/cgroup`, names on its unified line (`0::<path>`): the
/// last part of the path that is a unit's name.
pub fn innermost_unit(cgroup: &str) -> Option<&str> {
    let path = cgroup.lines().find_map(|line| line.strip_prefix("0::"))?;
    path.rsplit('/').find(|part| UNIT_TYPES.iter().any(|unit| part.ends_with(unit)))
}

/// The identifier of the login whose scope `unit` is: logind names a
/// login's scope `session-<identifier>.scope`.
pub fn session_of(unit: &str) -> Option<&str> {
    unit.strip_prefix("session-")?.strip_suffix(".scope").filter(|id| !id.is_empty())
}

/// Why the entry does not run where `cgroup` (the text of
/// `/proc/self/cgroup`) says it does, `None` when it may: only in a scope,
/// and in a login's scope only when logind (`login`, `None` when it did not
/// answer) lets that login's programs be once the login ends.
pub fn judge_unit(cgroup: &str, login: Option<&Login>) -> Option<Refusal> {
    let elsewhere = "start it from a login on a console or over ssh, or in a scope of its own \
                     (systemd-run --scope)";
    let Some(unit) = innermost_unit(cgroup) else {
        let text = format!("cannot tell which systemd unit this program runs in; {elsewhere}");
        return Some(Refusal::new("unit", text));
    };
    if !unit.ends_with(".scope") {
        let text = format!(
            "this program runs in {unit}, which is no scope: such a unit can stop once the shell \
             this was started from ends, in the middle of the restart; {elsewhere}"
        );
        return Some(Refusal::new("unit", text));
    }
    // Any other scope is no login's: logind's settings do not reach it.
    session_of(unit)?;
    let text = match login {
        Some(login) if !login.is_ended() => return None,
        Some(login) => format!(
            "logind ends the programs of a login of {} once its shell ends (its settings \
             KillUserProcesses, KillOnlyUsers and KillExcludeUsers), which would stop the \
             restart halfway; start it from a login that logind lets be, as root's is unless \
             set otherwise, or in a scope of its own (systemd-run --scope)",
            login.user
        ),
        None => "logind does not say whether it ends this login's programs once its shell \
                 ends; start it in a scope of its own (systemd-run --scope)"
            .to_string(),
    };
    Some(Refusal::new("unit", text))
}

/// The value of `key=` in `text`'s last assignment, quotes taken off, with
/// blanks around the `=` or not, as systemd reads it.
fn assigned<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let pairs = text.lines().filter_map(|line| line.split_once('='));
    let mut values = pairs.filter(|(name, _)| name.trim() == key).map(|(_, value)| value);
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
        let text = "a kernel is loaded for a restart already; `activate --cancel` unloads it and \
                    powers this computer off, since one left by an entry that stopped holds the \
                    volume's keys";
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
    refused.extend(hardware_watchdog(facts.watchdogs.as_deref()));
    if facts.power_off_units.as_deref().map(power_off_units_loaded) != Some(true) {
        let text = "systemd would not start the restart: poweroff.target or \
                    systemd-poweroff.service is masked or missing, or systemd did not answer";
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

/// Whether the unit `unit` is active or on its way there or back, by
/// [`LIST_UNITS`]: a unit systemd does not hold is not. An answer that did not
/// come, or that lists nothing, counts as active.
pub fn active(systemctl: &Path, unit: &str) -> bool {
    let list = tools::run_output(systemctl, &LIST_UNITS, TOOL_BUDGET);
    let Some(list) = list.filter(|list| !list.trim().is_empty()) else { return true };
    !matches!(listed(&list, unit, 2), None | Some("inactive" | "failed"))
}

/// How far the hardware clock may fall behind the time this program measures
/// between its two readings: the whole seconds both readings drop, and a
/// small correction of the clock by the running kernel.
pub const CLOCK_SLACK: u64 = 2;

/// The refusal of a hardware clock that did not read: `e` is why.
pub fn clock_unread(e: &io::Error) -> Refusal {
    let text = if e.raw_os_error() == Some(libc::EBUSY) {
        "another program holds the hardware clock open (/dev/rtc0); end it, then try again"
            .to_string()
    } else {
        format!("the hardware clock does not read (/dev/rtc0: {e})")
    };
    Refusal::new("clock", text)
}

/// The hardware clock's reading `now` as the configuration forms, against
/// the reading `before` taken `elapsed` earlier, before the question: the
/// reading the configuration carries. Refused when it does not read, when it
/// reads earlier than `before`, and when the clock gained less than `elapsed`
/// (in whole seconds) but [`CLOCK_SLACK`], as a clock that stands, runs slow
/// or was set back does:
/// the next start would take the image for younger than it is.
pub fn formed(before: u64, elapsed: Duration, now: io::Result<u64>) -> Result<u64, Refusal> {
    let now = now.map_err(|e| clock_unread(&e))?;
    let behind = match now.checked_sub(before) {
        Some(gained) => gained.saturating_add(CLOCK_SLACK) < elapsed.as_secs(),
        None => true,
    };
    if behind {
        let text = format!(
            "the hardware clock moved from {before} to {now} in {} s: it stands, runs slow or was \
             set back. If the clock setting changed between UTC and local time since this \
             computer started, restart it once, then try again",
            elapsed.as_secs()
        );
        return Err(Refusal::new("clock", text));
    }
    Ok(now)
}

#[cfg(test)]
#[path = "checks_tests.rs"]
mod tests;
