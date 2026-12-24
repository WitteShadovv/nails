// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `activate` from the copy in RAM, in the order of the crate's docs: every
//! step that can refuse comes while the volume is still open, then the
//! close, the configuration and the end ([`crate::finish`]).

use crate::accepts::Accepts;
use crate::checks::{self, Facts};
pub use crate::checks::{CLOCK_SLACK, clock_unread, formed};
use crate::finish::{self, Ended, Machine};
use crate::wiped::Wiped;
use crate::words::{self, MODPROBE_DIRS, SYSCTL_DIRS, SYSTEM_CONF_DIRS};
use crate::{
    Cancel, Refusal, battery, drives, firmware, guard, header, iommu, journal, network, offer,
    platform, pre_entry, report, settings, volume,
};
use nails_enter::guard::Seen;
use nails_enter::modules::{self, Found, Index};
use nails_enter::{
    attached, clock, close, crashlog, drive, gpu, initrd, kernel, load, logind, memfd, netdma,
    stack,
};
use nails_fence::conf::{self, Conf};
use nails_fence::providers::{self, Provider};
use nails_fence::sys::{self, Secret};
use nails_fence::sysfs::Sysfs;
use nails_sys::decoy;
use nails_sys::tools::{self, Outcome};
use rustix::fd::AsFd;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::time::Instant;

/// Where the volume keeps nails-init, as nails-init reads it after the
/// switch.
pub const NAILS_INIT: &str = "/usr/local/sbin/nails-init";
/// A NixOS hidden system's power-off hook; [`kernel::hook_of`] names each
/// system's.
pub const HOOK: &str = kernel::PROFILE_HOOK;

/// Write a line to standard error, which may be gone once the shells are.
pub fn say(text: &str) {
    match writeln!(io::stderr(), "{text}") {
        Ok(()) | Err(_) => {}
    }
}

/// Refuse, while the volume is still open, a volume whose copy of
/// nails-init or power-off hook is not an executable file holding the
/// bytes of the `init` this entry boots: nails-init compares them after the
/// switch, and systemd-shutdown runs only an executable hook.
pub fn check_hook(
    root: rustix::fd::BorrowedFd<'_>,
    init: &[u8],
    hook: &str,
) -> Result<(), Refusal> {
    for path in [NAILS_INIT, hook] {
        let same = (|| -> io::Result<bool> {
            if !kernel::executable(root, path)? {
                return Ok(false);
            }
            let mut bytes = Vec::new();
            File::from(kernel::open_in(root, path, rustix::fs::OFlags::RDONLY)?)
                .read_to_end(&mut bytes)?;
            Ok(bytes == init)
        })();
        if !matches!(same, Ok(true)) {
            return Err(Refusal::new(
                "kernel-hook",
                "the volume's start program or power-off hook is not an executable copy of the one this entry boots",
            ));
        }
    }
    Ok(())
}

/// The decoy's running kernel, for a decoy in lockdown, read through a
/// detached copy of its mounts, each `noatime` (no access time changes, a
/// separate `/boot` read but an automount never triggered), and that copy,
/// which its modules are read through too.
pub(crate) fn running_kernel(wanted: Option<&str>) -> Result<(kernel::Kernel, File), Refusal> {
    let view = nails_sys::noatime::quiet_copy(Path::new("/")).ok_or_else(|| {
        Refusal::new(
            "kernel-lockdown",
            "the running kernel is in lockdown and its image cannot be read without changing access times",
        )
    })?;
    let uname = rustix::system::uname();
    let (release, version) = (uname.release().to_string_lossy(), uname.version().to_string_lossy());
    running_kernel_in(File::from(view), &release, &version, &read("/proc/version")?, wanted)
}

/// [`running_kernel`] through the copy `view`, for the running `release`
/// and `version` and `/proc/version`'s text `proc`. `--kernel` (`wanted`)
/// must name the running release.
pub fn running_kernel_in(
    view: File,
    release: &str,
    version: &str,
    proc: &str,
    wanted: Option<&str>,
) -> Result<(kernel::Kernel, File), Refusal> {
    if wanted.is_some_and(|wanted| wanted != release) {
        let text = "the running kernel is in lockdown, so only its own release can boot";
        return Err(Refusal::new("kernel-release", text));
    }
    let k = kernel::decoy_kernel(view.as_fd(), release, version, proc)?;
    Ok((k, view))
}

/// The kernel to boot, the volume's init, and the copy of the decoy's
/// mounts its modules are read through (`None`: the volume itself). In
/// lockdown (`locked`) the decoy's running kernel from `running`, and the
/// volume must hold what its system needs on that release
/// ([`kernel::volume_fits`]); otherwise the volume's own kernel.
pub fn pick(
    root: &File,
    locked: bool,
    wanted: Option<&str>,
    running: impl FnOnce(Option<&str>) -> Result<(kernel::Kernel, File), Refusal>,
) -> Result<(kernel::Kernel, String, Option<File>), Refusal> {
    if locked {
        let (k, view) = running(wanted)?;
        let start = kernel::volume_fits(root.as_fd(), &k.release)?;
        Ok((k, start, Some(view)))
    } else {
        let (k, start) = kernel::volume_kernel(root.as_fd(), wanted)?;
        Ok((k, start, None))
    }
}

/// The RAM disk's file of the decoy's clock convention, which nails-init
/// reads before the switch (its `zone` module).
pub const CLOCK_FILE: &str = "/clock";

/// Whether `name` is a time zone name, the one test nails-init reads it by.
pub use nails_fence::rtc::zone_name;

/// The decoy's clock convention as [`CLOCK_FILE`]'s line, from the text of
/// its `/etc/adjtime` and the target of its `/etc/localtime` (each `None`
/// where there is none): `local` when adjtime's third line says `LOCAL`,
/// else `utc`, then the zone the link names below a `zoneinfo` directory.
pub fn clock_from(adjtime: Option<&str>, localtime: Option<&str>) -> String {
    let local =
        adjtime.and_then(|text| text.lines().nth(2)).is_some_and(|mode| mode.trim() == "LOCAL");
    let zone = localtime
        .and_then(|target| target.rsplit_once("zoneinfo/").map(|(_, zone)| zone.to_string()))
        .filter(|zone| zone_name(zone));
    let mode = if local { "local" } else { "utc" };
    match zone {
        Some(zone) => format!("{mode} {zone}\n"),
        None => format!("{mode}\n"),
    }
}

/// The decoy's clock convention, read through a detached `noatime` copy of
/// its `/etc`, so that reading the link and the file changes no access
/// time.
pub(crate) fn decoy_clock() -> Result<String, Refusal> {
    let view = nails_sys::noatime::quiet_copy(Path::new("/etc")).ok_or_else(|| {
        Refusal::new(
            "unreadable",
            "cannot read this system's clock settings without changing access times",
        )
    })?;
    clock_in(view.as_fd()).map_err(|e| {
        Refusal::new("unreadable", format!("cannot read this system's clock settings: {e}"))
    })
}

/// The clock convention of the `etc` directory open as `etc`: `adjtime`
/// (a file, at most 4 KiB, never a FIFO) and the target of `localtime`.
pub fn clock_in(etc: rustix::fd::BorrowedFd<'_>) -> io::Result<String> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let adjtime = match rustix::fs::openat(etc, "adjtime", flags, Mode::empty()) {
        Ok(fd) => {
            if rustix::fs::fstat(&fd)?.st_mode & libc::S_IFMT != libc::S_IFREG {
                return Err(io::Error::other("adjtime is not a file"));
            }
            let mut text = String::new();
            File::from(fd).take(4096).read_to_string(&mut text)?;
            Some(text)
        }
        Err(rustix::io::Errno::NOENT) => None,
        Err(e) => return Err(e.into()),
    };
    let localtime = match rustix::fs::readlinkat(etc, "localtime", Vec::new()) {
        Ok(target) => Some(target.to_string_lossy().into_owned()),
        Err(rustix::io::Errno::NOENT | rustix::io::Errno::INVAL) => None,
        Err(e) => return Err(e.into()),
    };
    Ok(clock_from(adjtime.as_deref(), localtime.as_deref()))
}

/// The clock file for a system started with `start`: none for a NixOS
/// system, whose configuration sets the clock mode and the zone itself;
/// the decoy's (`read`) for any other.
pub fn clock_for(
    start: &str,
    read: impl FnOnce() -> Result<String, Refusal>,
) -> Result<Option<String>, Refusal> {
    if start == kernel::PROFILE_INIT { Ok(None) } else { read().map(Some) }
}

/// A clone (an init that is not a Nix profile's) boots with
/// `lockdown=integrity`: on a decoy not in lockdown, refuse early a volume
/// kernel whose configuration says the module would not run
/// ([`crate::kconfig`]). Under lockdown the running kernel boots, and
/// it has the module. nails-init checks the mode itself in the session.
pub fn clone_lockdown(
    root: rustix::fd::BorrowedFd<'_>,
    k: &kernel::Kernel,
    start: &str,
    locked: bool,
) -> Result<(), Refusal> {
    if !locked && nails_fence::cmdline::locks_down(start) {
        crate::kconfig::check(root, k)?;
    }
    Ok(())
}

/// Whether securityfs is mounted at `/sys/kernel/security`.
pub(crate) fn securityfs() -> bool {
    securityfs_at(Path::new("/sys/kernel/security"))
}

/// Whether securityfs is mounted at `path`, by the file system's type.
pub fn securityfs_at(path: &Path) -> bool {
    #[allow(clippy::useless_conversion)]
    let magic = |f_type| i64::from(f_type) == i64::from(libc::SECURITYFS_MAGIC as u32);
    matches!(rustix::fs::statfs(path), Ok(fs) if magic(fs.f_type))
}

/// Every read and lookup of this system's files from here until the guard
/// goes changes no access time ([`decoy::quiet`]). The guard holds every
/// mount, the volume's too: it must go before the close.
pub(crate) fn quiet() -> Result<decoy::Quiet, Refusal> {
    decoy::quiet().map_err(|e| Refusal::new("unreadable", e.to_string()))
}

/// A file's text, `None` when it does not exist, read without changing an
/// access time ([`decoy`]).
pub(crate) fn read_opt(path: &str) -> Result<Option<String>, Refusal> {
    match decoy::read_text(Path::new(path)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Refusal::new("unreadable", format!("cannot read {path}: {e}"))),
        Ok(text) => Ok(Some(text)),
    }
}

pub(crate) fn read(path: &str) -> Result<String, Refusal> {
    let missing = || Refusal::new("unreadable", format!("cannot read {path}: it does not exist"));
    read_opt(path)?.ok_or_else(missing)
}

pub(crate) fn unreadable(what: &str) -> impl Fn(io::Error) -> Refusal + '_ {
    move |e| Refusal::new("unreadable", format!("cannot read {what}: {e}"))
}

/// The target of the link `path`, as text.
fn read_link(path: &str) -> Result<String, Refusal> {
    let link = decoy::read_link(Path::new(path)).map_err(unreadable(path))?;
    Ok(link.to_string_lossy().into_owned())
}

/// What logind (`busctl`) says of the login whose scope `cgroup` names,
/// when it names one: `None` for any other unit, with no `busctl`, and when
/// logind does not answer.
fn login_of(cgroup: &str, busctl: Option<&Path>) -> Option<checks::Login> {
    let id = checks::innermost_unit(cgroup).and_then(checks::session_of)?;
    let busctl = busctl?;
    let user = logind::session_user(busctl, id)?;
    Some(checks::Login { user, kill: logind::kill(busctl)? })
}

/// Refuse a volume in a file of this system before anything else looks at it
/// ([`stack::on_a_disk`]). A device-mapper control that does not open is left
/// to the reading of the stack, which refuses it.
pub(crate) fn on_a_disk(dev: nails_fence::sysfs::DevNum) -> Result<(), Refusal> {
    let sys = Sysfs { root: PathBuf::from("/sys") };
    let Ok(ctl) = sys::open_control() else { return Ok(()) };
    stack::on_a_disk(&sys, |dev| nails_fence::dm::table(&ctl, dev), dev)
}

/// The kept checks, the kexec facts, where the entry runs, and the checks
/// of the window before the entry ([`pre_entry`]) for the volume `volume`.
fn check(volume: &volume::Volume) -> Result<(), Refusal> {
    let root = volume.root.as_path();
    checks::report(&checks::kept(root)?)?;
    let mut refused = judged()?;
    refused.extend(pre_entry::check(pre_entry::target(root, volume.dev)?)?);
    // The last is returned, and the caller prints it: each once, in order.
    let last = refused.pop();
    refused.iter().for_each(crate::readiness::say_refused);
    last.map_or(Ok(()), Err)
}

/// Every refusal the kexec facts and the unit the entry runs in give: none
/// when it may go on. A fact that does not read refuses on its own.
pub(crate) fn judged() -> Result<Vec<Refusal>, Refusal> {
    let cmdline = read("/proc/cmdline")?;
    let load_disabled = read("/proc/sys/kernel/kexec_load_disabled")?;
    let mut sysctl = Vec::new();
    if load_disabled.trim() != "0" {
        sysctl = words::conf_files(&SYSCTL_DIRS).map_err(unreadable("the sysctl settings"))?;
    }
    let mut system_conf: Vec<String> = read_opt("/etc/systemd/system.conf")?.into_iter().collect();
    let drop_ins =
        words::conf_files(&SYSTEM_CONF_DIRS).map_err(unreadable("systemd's settings"))?;
    system_conf.extend(drop_ins.into_iter().map(|(_, text)| text));
    let facts = Facts {
        disabled_by: checks::disabled_source(&cmdline, &sysctl),
        load_disabled,
        loaded: read(load::KEXEC_LOADED)?,
        crash_loaded: read_opt("/sys/kernel/kexec_crash_loaded")?,
        limit_reboot: read_opt("/proc/sys/kernel/kexec_load_limit_reboot")?,
        default_kexec: read_opt("/etc/default/kexec")?,
        cmdline,
        system_conf,
        pid_ns: read_link("/proc/self/ns/pid")?,
        kexec_units: checks::kexec_units(tools::find(None, "systemctl").as_deref()),
        watchdogs: checks::watchdogs(Path::new(checks::WATCHDOG_CLASS)).ok(),
    };
    let mut refused = checks::judge_here(&facts);
    let cgroup = read("/proc/self/cgroup")?;
    let login = login_of(&cgroup, tools::find(None, "busctl").as_deref());
    refused.extend(checks::judge_unit(&cgroup, login.as_ref()));
    Ok(refused)
}

/// What stands in the way of logind's reboot that can be known before it
/// is asked: a program that blocks a shutdown (`blockers`, `None` when
/// logind did not answer), a shutdown already under way (`seen`, one look
/// as the guard looks), or a sleep logind began (`sleep`). logind refuses
/// the reboot for each, and that refusal would come after the load.
pub fn ready_from(
    blockers: Option<Vec<String>>,
    seen: Seen,
    sleep: Option<bool>,
) -> Result<(), Refusal> {
    match blockers {
        Some(names) if names.is_empty() => {}
        _ => {
            return Err(Refusal::new(
                "shutdown-blockers",
                "a program blocks a shutdown now, or logind does not answer",
            ));
        }
    }
    if seen != Seen::Preparing(false) || sleep != Some(false) {
        return Err(Refusal::new(
            "shutdown-under-way",
            "a shutdown or a sleep is under way already, or logind does not answer",
        ));
    }
    Ok(())
}

/// [`ready_from`], asked of logind (`busctl`) and systemd (`systemctl`) now,
/// with systemd's own state first, as the guard looks.
pub(crate) fn ready(busctl: &Path, systemctl: Option<&Path>) -> Result<(), Refusal> {
    let state = || {
        let args = ["is-system-running"];
        tools::run_output_any_status(systemctl?, &args, tools::TOOL_BUDGET)
    };
    let seen = guard::look(|| false, state, || logind::preparing_for_shutdown(busctl));
    ready_from(logind::blockers(busctl), seen, logind::preparing_for_sleep(busctl))
}

/// The decoy kernel's crash stores muted, and its crash reporters stopped
/// or refused.
fn mute_crashes() -> Result<(), Refusal> {
    mute_stores(Path::new("/sys"), Path::new("/proc"))?;
    let systemctl = tools::find(None, "systemctl")
        .ok_or_else(|| Refusal::new("crash-reporter", "no systemctl"))?;
    reporters(&systemctl, "/proc/sys/kernel/dmesg_restrict", true).map(drop)
}

/// The crash stores below the sysfs and procfs `sys` and `proc` muted, and
/// the facts read back judged.
fn mute_stores(sys: &Path, proc: &Path) -> Result<(), Refusal> {
    let facts = crashlog::mute(sys, proc).map_err(|e| {
        Refusal::new("crash-collector", format!("the crash store did not take the mute: {e}"))
    })?;
    if let Some(note) = crashlog::judge(&facts)? {
        say(note);
    }
    Ok(())
}

/// The crash reporters, by `systemctl`: apport refuses, kerneloops refuses
/// unless the file `dmesg_restrict` keeps the kernel log from other users,
/// and abrt is stopped or refuses. Without `stop` (the readiness report)
/// a running abrt is left as it is and named in the note this answers.
pub(crate) fn reporters(
    systemctl: &Path,
    dmesg_restrict: &str,
    stop: bool,
) -> Result<Option<&'static str>, Refusal> {
    let refused = |text: &str| Refusal::new("crash-reporter", text);
    if checks::active(systemctl, "apport.service") {
        return Err(refused(
            "apport keeps reports of kernel crashes on the disk; stop and disable it first",
        ));
    }
    let restricted = read_opt(dmesg_restrict)?.is_some_and(|t| t.trim() == "1");
    if !restricted && checks::active(systemctl, "kerneloops.service") {
        return Err(refused("kerneloops reads kernel crashes from a log every user may read here"));
    }
    for unit in ["abrtd.service", "abrt-oops.service"] {
        if checks::active(systemctl, unit) {
            if !stop {
                return Ok(Some(ABRT_NOTE));
            }
            let stopped =
                tools::run(systemctl, &["stop", unit], tools::TOOL_BUDGET) == Outcome::Done;
            if !stopped || checks::active(systemctl, unit) {
                return Err(refused("abrt keeps crash reports on the disk, and did not stop"));
            }
        }
    }
    Ok(None)
}

/// What the readiness report says of a running abrt, which `activate` stops.
pub const ABRT_NOTE: &str = "abrt runs; the entry stops it, and refuses if it does not stop";

/// `cryptsetup refresh --disable-keyring -- <name>` by `cryptsetup`, and
/// whether it may ask for a passphrase. It reads one from `input` (this
/// process's standard input) only when that is a terminal. A pipe (the
/// window's helper, or `printf yes |`) holds the answer to the question, not
/// a passphrase, so there it reads `/dev/null`: a layer opened by a token
/// still refreshes, and one that needs a passphrase fails and the entry
/// refuses (`crypt-keyring`).
pub fn refresh_command(
    cryptsetup: &Path,
    name: &str,
    input: std::os::fd::OwnedFd,
) -> (std::process::Command, bool) {
    use std::io::IsTerminal;
    let terminal = input.is_terminal();
    let mut command = std::process::Command::new(cryptsetup);
    command.args(["refresh", "--disable-keyring", "--", name]);
    if terminal {
        command.stdin(input);
    } else {
        command.stdin(std::process::Stdio::null());
    }
    (command, terminal)
}

/// Run [`refresh_command`] for `name` on the operator's terminal, in a
/// mount namespace where nothing it reads changes an access time; where
/// that namespace cannot be made, it does not run.
fn refresh_keyring(name: &str) -> io::Result<bool> {
    if !nails_sys::noatime::may_spawn_without_access_times() {
        return Err(io::Error::other("no namespace without access times"));
    }
    let cryptsetup =
        tools::find(None, "cryptsetup").ok_or_else(|| io::Error::other("no cryptsetup"))?;
    let input = io::stdin().as_fd().try_clone_to_owned()?;
    let (mut command, terminal) = refresh_command(&cryptsetup, name, input);
    nails_sys::noatime::spawn_without_access_times(&mut command);
    refreshed(&mut command, terminal)
}

/// Whether the refresh `command` succeeded; one that failed without a
/// `terminal` to ask on is an error.
fn refreshed(command: &mut std::process::Command, terminal: bool) -> io::Result<bool> {
    if command.status()?.success() {
        return Ok(true);
    }
    if !terminal {
        return Err(io::Error::other("no terminal to ask for its passphrase on"));
    }
    Ok(false)
}

/// The NVMe controllers in `class` (`/sys/class/nvme`) other than the
/// volume's `own`, each as a configuration `nobind` line: its PCI
/// function's address and `vendor:device`, which nails-init keeps from
/// every driver. A controller that is not a PCI function, one behind VMD,
/// two on one function, or anything that does not read refuses.
pub fn others(class: &Path, own: &str) -> Result<Vec<String>, Refusal> {
    let refused = |text: String| Refusal::new("nvme-other", text);
    let read = |path: PathBuf| match std::fs::read_to_string(&path) {
        Ok(text) => Ok(text.trim().trim_start_matches("0x").to_string()),
        Err(e) => Err(refused(format!("cannot read {}: {e}", path.display()))),
    };
    let (mut lines, mut seen) = (Vec::new(), std::collections::BTreeSet::new());
    let entries = std::fs::read_dir(class)
        .map_err(|e| refused(format!("cannot list the NVMe drives: {e}")))?;
    for entry in entries {
        let entry = entry.map_err(|e| refused(format!("cannot list the NVMe drives: {e}")))?;
        let function = std::fs::canonicalize(entry.path().join("device"))
            .map_err(|e| refused(format!("cannot tell an NVMe drive's device: {e}")))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let address =
            function.file_name().and_then(|a| a.to_str()).filter(|a| iommu::is_pci_address(a));
        let Some(address) = address else {
            return Err(refused(format!("the NVMe drive {name} is no PCI device")));
        };
        if !seen.insert(address.to_string()) {
            return Err(refused("two NVMe controllers share one PCI function".into()));
        }
        // VMD gives its functions domains of five digits or more; nails-init
        // writes the overrides before vmd.ko loads, when they do not exist.
        let vmd = address.split(':').next().is_some_and(|domain| domain.len() > 4);
        if name != own && vmd {
            return Err(refused(format!(
                "the NVMe drive {name} sits behind a VMD controller, which this version \
                 cannot keep unused"
            )));
        }
        if name != own {
            let id =
                format!("{}:{}", read(function.join("vendor"))?, read(function.join("device"))?);
            lines.push(format!("{address} {id}"));
        }
    }
    lines.sort();
    Ok(lines)
}

/// The NVIDIA functions nails-init keeps from every driver, each as a
/// configuration `nobind` line: every `10de` display function (class
/// `0x03`) and every `10de` audio function (class `0x0403`) on the slot of
/// one. `sys` is the sysfs root (`/sys`). Whatever does not read refuses
/// (`unreadable`).
pub fn nvidia(sys: &Path) -> Result<Vec<String>, Refusal> {
    let devices = sys.join("bus/pci/devices");
    let refused = |what: &Path, e: io::Error| {
        Refusal::new("unreadable", format!("cannot read {}: {e}", what.display()))
    };
    let mut found = Vec::new();
    for entry in std::fs::read_dir(&devices).map_err(|e| refused(&devices, e))? {
        let function = entry.map_err(|e| refused(&devices, e))?.path();
        let read = |name: &str| match std::fs::read_to_string(function.join(name)) {
            Ok(text) => Ok(text.trim().trim_start_matches("0x").to_string()),
            Err(e) => Err(refused(&function.join(name), e)),
        };
        if read("vendor")? != "10de" {
            continue;
        }
        let address = function.file_name().and_then(|a| a.to_str());
        let Some(address) = address.filter(|a| iommu::is_pci_address(a)) else {
            let why = io::Error::new(io::ErrorKind::InvalidData, "no PCI address");
            return Err(refused(&function, why));
        };
        let slot = address.rsplit_once('.').map(|(slot, _)| slot.to_string());
        found.push((address.to_string(), slot, read("class")?, read("device")?));
    }
    let display = |class: &str| class.starts_with("03");
    let slots: Vec<_> = found.iter().filter(|f| display(&f.2)).map(|f| f.1.clone()).collect();
    let mut lines: Vec<String> = found
        .into_iter()
        .filter(|(_, slot, class, _)| {
            display(class) || (class.starts_with("0403") && slots.contains(slot))
        })
        .map(|(address, _, _, device)| format!("{address} 10de:{device}"))
        .collect();
    lines.sort();
    Ok(lines)
}

/// What the volume's settings must accept on this computer ([`Accepts`]):
/// the event log of an NVMe drive, on every drive ([`drives::drives`]), a
/// management controller's log ([`firmware::management`]), and a header that
/// shows on the volume's partition (`disk` and the partition's number,
/// [`header::check`]). With it the `nobind` lines of the NVMe drives beside
/// the volume's ([`others`]). A read that fails refuses on its own.
pub(crate) fn to_accept(
    sys: &Sysfs,
    (disk, partition): (nails_fence::sysfs::DevNum, u32),
    root: &File,
) -> Result<(Vec<String>, Accepts), Refusal> {
    let refused = |text: String| Refusal::new("drive", text);
    let class = sys.root.join("class/nvme");
    let controller = drive::controller(sys, disk)
        .map_err(|e| refused(format!("cannot tell the disk's drive: {e}")))?;
    let nobind = match controller {
        Some((node, _)) => {
            let own = node.file_name().and_then(|n| n.to_str());
            others(&class, own.ok_or_else(|| refused("the drive has no name".into()))?)?
        }
        // No NVMe driver loads in the session, so none needs a line.
        None => Vec::new(),
    };
    let text = volume::settings(root.as_fd())?;
    let accepted = settings::read(&text)?;
    let identify = |name: &str| -> io::Result<Vec<u8>> {
        let open = File::open(Path::new("/dev").join(name))?;
        sys::nvme_identify_controller(open.as_fd())
    };
    let found = drives::drives(&class, identify)
        .map_err(|e| refused(format!("an NVMe drive did not answer: {e}")))?;
    let header = header::check(sys, disk, partition, &text, close::read_first);
    Ok((nobind, Accepts::judge(&found, &sys.root, header, &accepted)?))
}

/// The storage form the modules `names` need (nails-fence's `STORAGE`).
pub fn storage(names: &[String]) -> &'static str {
    let loads = |name: &str| names.iter().any(|module| module == name);
    match (loads("nvme"), loads("vmd")) {
        (true, true) => "",
        (true, false) => ",vmd",
        (false, _) => ",nvme,vmd",
    }
}

/// The modules: the configuration's `rtcmodule`, `module` and `provider`
/// paths in the RAM disk, the denied names without a provider, and the
/// files with their places in the RAM disk.
pub(crate) struct Modules {
    pub(crate) rtc: Vec<String>,
    pub(crate) modules: Vec<String>,
    pub(crate) providers: Vec<String>,
    pub(crate) noproviders: Vec<String>,
    pub(crate) files: Vec<(String, Vec<u8>)>,
}

/// Resolve the modules the session needs in the kernel's tree: first the
/// hardware clock's driver, which nails-init loads before any other module
/// to read the clock, and which the volume's kernel must have; then the
/// rest, without the clock's.
/// The kernel's `modules.builtin`, read by `text`, after the check that it
/// builds in no module the command line keeps out.
fn builtin_of(text: impl Fn(&str) -> Result<String, Refusal>) -> Result<String, Refusal> {
    let builtin = text("modules.builtin")?;
    platform::check_built_in(Some(&builtin))?;
    Ok(builtin)
}

pub(crate) fn resolve(
    root: &File,
    sys: &Sysfs,
    k: &kernel::Kernel,
    layers: &[stack::Layer],
    disk: nails_fence::sysfs::DevNum,
) -> Result<Modules, Refusal> {
    let read_tree = |name: &str| -> Result<Vec<u8>, Refusal> {
        let path = format!("{}/{name}", k.modules);
        let file = kernel::open_in(root.as_fd(), &path, rustix::fs::OFlags::RDONLY)
            .map_err(unreadable(name))?;
        let mut bytes = Vec::new();
        File::from(file).read_to_end(&mut bytes).map_err(unreadable(name))?;
        Ok(bytes)
    };
    let text = |name: &str| {
        String::from_utf8(read_tree(name)?)
            .map_err(|_| Refusal::new("unreadable", format!("{name} is not text")))
    };
    let (dep, builtin) = (text("modules.dep")?, builtin_of(text)?);
    let index = Index::parse(
        &dep,
        &text("modules.alias")?,
        &text("modules.softdep")?,
        &builtin,
        &read_tree("modules.builtin.modinfo")?,
    )
    .map_err(unreadable("the kernel's module index"))?;
    if [index.lookup("nvme"), index.lookup("vmd")].contains(&Some(Found::Builtin)) {
        return Err(Refusal::new(
            "kernel-storage",
            "the volume's kernel has the NVMe or VMD driver built in, which this version cannot keep unused",
        ));
    }
    crate::stub::first(&index)?;
    let dir = sys.dir(disk).map_err(unreadable("the disk's devices"))?;
    let chain = modules::disk_chain(Path::new("/sys/devices"), &dir)
        .map_err(unreadable("the disk's drivers"))?;
    index.disk_drivers(&chain)?;
    // The stub first, before any driver that could take an NVIDIA function.
    let mut needs = vec![("pci_stub".to_string(), true)];
    needs.extend(chain);
    needs.push(("zram".into(), false));
    for layer in layers {
        needs.extend(modules::crypto_needs(&layer.cipher)?);
    }
    needs.extend(["dm_mod", "dm_crypt", "ext4"].map(|name| (name.to_string(), true)));
    let driver = clock::driver(Path::new(clock::DEVICE))
        .map_err(unreadable("the hardware clock's driver"))?;
    let rtc = index.closure(&[(driver, true)])?;
    let needed = index.closure(&needs)?;
    let resolved = providers::resolve(&builtin, &dep);
    let (provider_paths, noproviders) =
        provider_lines(resolved.map_err(unreadable("the kernel's module index"))?);
    let (paths, all) = module_files(&rtc, needed, &provider_paths);
    let names = words::module_names(&paths);
    if vmd_bound(Path::new(VMD_DRIVER))? && !names.iter().any(|name| name == "vmd") {
        return Err(Refusal::new(
            "vmd",
            "a VMD controller drives disks here, and the volume's disk is not behind it",
        ));
    }
    let ram = |list: &[String]| {
        list.iter()
            .map(|path| initrd::ram_path(path).map_err(unreadable(path)))
            .collect::<Result<Vec<_>, _>>()
    };
    Ok(Modules {
        rtc: ram(&rtc)?,
        modules: ram(&paths)?,
        providers: ram(&provider_paths)?,
        noproviders,
        files: initrd::read_modules(root.as_fd(), &k.modules, &all)?,
    })
}

/// The `module` paths of the session, `needed` without the clock driver's
/// `rtc`, which load before them all on lines of their own, and every file
/// the RAM disk carries, each once: the clock's, the session's, then the
/// `providers` neither holds.
pub fn module_files(
    rtc: &[String],
    needed: Vec<String>,
    providers: &[String],
) -> (Vec<String>, Vec<String>) {
    let paths: Vec<String> = needed.into_iter().filter(|path| !rtc.contains(path)).collect();
    let mut all = rtc.to_vec();
    all.extend(paths.iter().cloned());
    for path in providers {
        if !all.contains(path) {
            all.push(path.clone());
        }
    }
    (paths, all)
}

/// The `provider` paths of `resolved`, each once in its first place (two
/// denied names can share a module, as `nvme` and `nvme-generic` share
/// `nvme_core`), and the denied names this kernel has no provider of.
pub fn provider_lines(resolved: Vec<Provider>) -> (Vec<String>, Vec<String>) {
    let (mut paths, mut none) = (Vec::new(), Vec::new());
    for provider in resolved {
        match provider {
            Provider::Module(_, load) => {
                for path in load {
                    if !paths.contains(&path) {
                        paths.push(path);
                    }
                }
            }
            Provider::None(name) => none.push(name.to_string()),
            Provider::Builtin(_) => {}
        }
    }
    (paths, none)
}

/// Where sysfs shows the VMD driver.
const VMD_DRIVER: &str = "/sys/bus/pci/drivers/vmd";

/// Whether the VMD driver, whose sysfs directory is `driver`, holds a PCI
/// function.
fn vmd_bound(driver: &Path) -> Result<bool, Refusal> {
    let entries = match std::fs::read_dir(driver) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        entries => entries.map_err(unreadable("the VMD driver"))?,
    };
    for entry in entries {
        if entry.map_err(unreadable("the VMD driver"))?.file_name().to_string_lossy().contains(':')
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The link a pending offline update leaves at the root of a system
/// (PackageKit's, read by systemd's system-update generator).
pub const SYSTEM_UPDATE: &str = "system-update";

/// Whether the system under the volume's root `root` has an offline update
/// waiting: its link, looked at without following it. Any error but its
/// absence refuses.
pub fn update_waiting(root: rustix::fd::BorrowedFd<'_>) -> Result<bool, Refusal> {
    match rustix::fs::statat(root, SYSTEM_UPDATE, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(rustix::io::Errno::NOENT) => Ok(false),
        Err(e) => Err(unreadable("the volume's update link")(e.into())),
    }
}

/// What the operator is told when an update waits: it installs at the
/// next start, whose end then powers off.
pub const UPDATE_NOTE: &str = "An update is waiting. It installs during this start, then the computer turns off. Start again after that.";

/// A line of standard input: the operator's answer, empty at its end.
pub(crate) fn answer() -> io::Result<String> {
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).map(|_| answer)
}

/// The question, a line of its own: the window's helper knows it by its text.
pub const QUESTION: &str = "This system shuts down now and the volume closes. Save your work first: what is not saved is lost. Type yes to go on:";

/// List what the next start does not carry, and ask the operator.
fn confirm(decoy: &str, modules: &[String], dirs: &[&str], update: bool) -> Result<(), Refusal> {
    let dropped =
        words::dropped(decoy, modules, dirs).map_err(unreadable("the modprobe settings"))?;
    if !dropped.is_empty() {
        say("The next start does not carry these start settings of this system:");
        dropped.iter().for_each(|setting| say(&format!("  {setting}")));
    }
    if update {
        say(UPDATE_NOTE);
    }
    say(QUESTION);
    let answer = answer().map_err(|e| Refusal::new("not-confirmed", format!("no answer: {e}")))?;
    if answer.trim() != "yes" {
        return Err(Refusal::new("not-confirmed", "not confirmed; the volume is still open"));
    }
    Ok(())
}

/// The refusal of a step after the close, which failed with an error.
fn closed(what: &'static str) -> impl Fn(io::Error) -> Refusal {
    move |e| {
        let text = format!("{what}: {e}; the volume is closed, so mount it again to try again");
        Refusal::new("end", text)
    }
}

/// A session identifier.
fn session_id() -> io::Result<[u8; 16]> {
    let mut id = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut id)?;
    Ok(id)
}

/// The running system's side of the end, with the guard once it started.
struct Real<'a> {
    cancel: &'a Cancel,
    kernel: &'a File,
    initrd: &'a mut Wiped,
    /// The configuration with the keys, in this process's locked memory until
    /// the load: the RAM disk's memory file is mapped nowhere, so nothing
    /// locks it, and a zram swap could take a page of it while the end waits.
    conf: Option<Secret>,
    cmdline: &'a str,
    busctl: &'a Path,
    systemctl: Option<&'a Path>,
    guard: Option<Child>,
}

impl Machine for Real<'_> {
    fn cancelled(&self) -> bool {
        self.cancel.is_set()
    }
    fn kill_shells(&mut self) {
        drop(nails_sys::shells::kill_interactive_shells_newest_first());
    }
    fn start_guard(&mut self) -> io::Result<()> {
        self.guard = Some(guard::spawn(self.busctl, self.systemctl)?);
        Ok(())
    }
    fn guard_alive(&mut self) -> bool {
        self.guard.as_mut().is_some_and(guard::alive)
    }
    fn load(&mut self) -> io::Result<()> {
        // Wiped at the end of the block: no copy but the RAM disk's is left.
        if let Some(conf) = self.conf.take() {
            initrd::append_conf(self.initrd, conf.expose())?;
        }
        load::load(self.kernel, self.initrd, self.cmdline)
    }
    fn zero_ram_disk(&mut self) {
        match initrd::zero(self.initrd) {
            Ok(()) | Err(_) => {}
        }
    }
    fn unbind_network(&mut self) -> io::Result<()> {
        netdma::unbind_all(Path::new(netdma::PCI_DEVICES)).map(drop)
    }
    fn reboot(&mut self) -> Outcome {
        logind::reboot_via_kexec(self.busctl)
    }
    fn unload(&mut self) -> io::Result<bool> {
        load::unload().and_then(|()| load::loaded(Path::new(load::KEXEC_LOADED)))
    }
}

/// The configuration nails-init reads: the session and the hardware clock's
/// reading, the stack's range and
/// crypt layers bottom first, the range's first bytes, the hidden system's
/// init and power-off hook, and the module lists (to load, the providers of
/// denied names, the denied names with none) in their order. The fence
/// lane's harness writes the same file for the same inputs, which a golden
/// test holds.
fn configuration(
    (session, rtc): ([u8; 16], u64),
    stack: stack::Stack,
    first: Vec<u8>,
    (init, hook): (String, &str),
    [rtc_modules, modules, providers, noproviders, nobind]: [Vec<String>; 5],
) -> Conf {
    Conf {
        session,
        rtc,
        disk: stack.range,
        first,
        crypt: stack.layers.into_iter().map(|layer| layer.crypt).collect(),
        init,
        hook: hook.into(),
        rtc_modules,
        modules,
        providers,
        noproviders,
        nobind,
    }
}

/// Write the entry's attempt to the journal on the volume at `root`. A
/// volume mounted read-only cannot take it, and the entry is refused there.
fn write_attempt(root: rustix::fd::BorrowedFd<'_>, key: &journal::Key) -> Result<(), Refusal> {
    journal::attempt(root, key).map_err(|e| {
        Refusal::new("unreadable", format!("cannot write the entry journal on the volume: {e}"))
    })
}

/// `activate` from the copy in RAM made from the file `origin`, with the
/// kernel release `wanted`.
pub fn activate(origin: &Path, wanted: Option<&str>) -> Ended {
    match enter(origin, wanted) {
        Ok(ended) => ended,
        Err(refusal) => Ended::Refused(refusal),
    }
}

fn enter(origin: &Path, wanted: Option<&str>) -> Result<Ended, Refusal> {
    let cancel = Cancel::install()?;
    say("Checking this system and the volume. This can take a while.");
    // A working directory on the volume would keep it from unmounting.
    std::env::set_current_dir("/").map_err(unreadable("/"))?;
    memfd::harden()
        .map_err(|e| Refusal::new("memory", format!("cannot lock this program's memory: {e}")))?;
    let quiet = quiet()?;
    let volume = volume::of_program(origin)?;
    on_a_disk(volume.dev)?;
    let init = volume::init_beside(origin)?;
    initrd::check_init(&init)?;
    check(&volume)?;
    // The first reading, to know now that the clock reads, since nails-init
    // powers off when it cannot read it, and to see it move by the time the
    // configuration forms.
    let before = clock::read(Path::new(clock::RTC)).map_err(|e| clock_unread(&e))?;
    let read_at = Instant::now();
    if let Some(note) = firmware::check(Path::new("/sys"))? {
        say(&note);
    }
    cancel.checkpoint()?;
    mute_crashes()?;
    cancel.checkpoint()?;
    let sys = Sysfs { root: PathBuf::from("/sys") };
    let ctl = sys::open_control().map_err(unreadable("the device-mapper control"))?;
    let table = |dev| nails_fence::dm::table(&ctl, dev);
    stack::refresh(&stack::keyring_layers(&sys, table, volume.dev)?, refresh_keyring)?;
    let stack = stack::read(&sys, table, volume.dev)?;
    let root = File::from(kernel::open_root(&volume.root).map_err(unreadable("the volume"))?);
    let text = volume::settings(root.as_fd())?;
    // Read whole on every disk, so a line this version does not read refuses.
    let settings = settings::read(&text)?;
    let (mut nobind, accepts) = to_accept(&sys, (stack.disk, stack.range.partition), &root)?;
    accepts.refuse(&volume.root, say)?;
    attached::check(&sys, stack.disk)?;
    iommu::check(&sys.root, &sys.dir(stack.disk).map_err(unreadable("the disk's devices"))?)?;
    gpu::check(&sys.root)?;
    nobind.extend(nvidia(&sys.root)?);
    let lockdown = read_opt("/sys/kernel/security/lockdown")?;
    let locked = kernel::lockdown_on(lockdown.as_deref(), securityfs())?;
    let (past, skipped) = journal::read(root.as_fd()).map_err(unreadable("the entry journal"))?;
    let picked = pick(&root, locked, wanted, running_kernel)?;
    let ((k, start, view), told) =
        offer::kernel(&root, (locked, wanted), &past, picked, running_kernel)?;
    clone_lockdown(root.as_fd(), &k, &start, locked)?;
    iommu::check_volume(&sys.root, &k.release)?;
    if settings.network != settings::Network::None {
        network::fits(settings.network, network::marker_of(root.as_fd(), &start)?.as_deref())?;
    }
    let hook = kernel::hook_of(&start);
    check_hook(root.as_fd(), &init, hook)?;
    crate::installed::check_program(root.as_fd(), Path::new(memfd::SELF_EXE))?;
    let clock = clock_for(&start, decoy_clock)?;
    let mut found = resolve(view.as_ref().unwrap_or(&root), &sys, &k, &stack.layers, stack.disk)?;
    // The view holds every mount of the decoy, the volume's too: closed
    // here, or the volume's file system could not go away at the close.
    drop(view);
    if let Some(line) = clock {
        found.files.push((CLOCK_FILE.into(), line.into_bytes()));
    }
    let mut ram_disk =
        Wiped(initrd::first(&init, &found.files).map_err(unreadable("the RAM disk"))?);
    drop(found.files);
    let decoy = read("/proc/cmdline")?;
    let modules = words::module_names(&found.modules);
    let cmdline = nails_fence::cmdline::compose(&decoy, storage(&modules), &start);
    cancel.checkpoint()?;
    load::dry_run(&k.image, &ram_disk, &cmdline)?;
    let busctl = tools::find(None, "busctl").ok_or_else(|| Refusal::new("tools", "no busctl"))?;
    let systemctl = tools::find(None, "systemctl");
    close::check_alignment(&sys, stack.disk, stack.range.start)?;
    let node = sys
        .devices()
        .map_err(unreadable("the disks"))?
        .into_iter()
        .find(|(dev, _)| *dev == stack.disk);
    let node = Path::new("/dev")
        .join(node.ok_or_else(|| Refusal::new("unreadable", "the disk has no name"))?.1);
    let key = journal::Key {
        running: read("/proc/sys/kernel/osrelease")?,
        entered: k.release.clone(),
        firmware: read_opt("/sys/class/dmi/id/bios_version")?.unwrap_or_default(),
    };
    // The picked kernel's own sentence or offer already said how the last
    // start went.
    report::notices(root.as_fd(), &past, skipped, &key, told)?.iter().for_each(|line| say(line));
    platform::check_posture(root.as_fd(), Path::new("/sys/class/rtc/rtc0/wakealarm"))?;
    // The clock's modules load first on lines of their own; their modprobe
    // options are dropped like every other module's.
    let listed: Vec<String> = found.rtc.iter().chain(&found.modules).cloned().collect();
    let update = update_waiting(root.as_fd())?;
    if let Some(note) = battery::note(&sys.root) {
        say(note);
    }
    confirm(&decoy, &listed, &MODPROBE_DIRS, update)?;
    cancel.checkpoint()?;
    // The operator may have taken a while to answer: ask logind again while
    // the volume is still open.
    ready(&busctl, systemctl.as_deref())?;
    // A disk plugged in, or a window opened on the volume, while the
    // operator read the question.
    attached::check(&sys, stack.disk)?;
    let target = pre_entry::target(&volume.root, volume.dev)?;
    if let Some(mark) = pre_entry::marks(target)?.into_iter().next() {
        return Err(mark);
    }
    let names: Vec<String> = stack.layers.iter().rev().map(|layer| layer.name.clone()).collect();
    // The last write to the volume: the entry's attempt, which the session
    // completes with its arrival. A volume mounted read-only refuses here.
    write_attempt(root.as_fd(), &key)?;
    drop(root);
    // The copy of the mounts holds the volume's too.
    drop(quiet);
    close::close(&ctl, &volume.root, &names)?;
    let handed = (|| -> Result<Secret, Refusal> {
        let first = close::read_first(&node, stack.range.start)
            .map_err(closed("the volume's first bytes did not read"))?;
        // Asked again with the volume closed. The keys stay in this process's
        // own memory until the load, so each refusal here leaves the decoy
        // running.
        ready(&busctl, systemctl.as_deref()).map_err(|refusal| {
            let text =
                format!("{}; the volume is closed, so mount it again to try again", refusal.text);
            Refusal::new(refusal.id, text)
        })?;
        // The hardware clock's reading as the image forms, which nails-init
        // compares with its own before it loads anything else.
        let rtc =
            formed(before, read_at.elapsed(), clock::read(Path::new(clock::RTC))).map_err(|r| {
                let text =
                    format!("{}; the volume is closed, so mount it again to try again", r.text);
                Refusal::new(r.id, text)
            })?;
        let session = session_id().map_err(closed("no random session id"))?;
        let lists = [found.rtc, found.modules, found.providers, found.noproviders, nobind];
        let conf = configuration((session, rtc), stack, first, (start, hook), lists);
        let bytes: Secret = conf::write(&conf).map_err(closed("the configuration did not form"))?;
        sys::clear_kernel_log().map_err(closed("the kernel log did not empty"))?;
        Ok(bytes)
    })();
    let conf = handed?;
    let mut machine = Real {
        cancel: &cancel,
        kernel: &k.image,
        initrd: &mut ram_disk,
        conf: Some(conf),
        cmdline: &cmdline,
        busctl: &busctl,
        systemctl: systemctl.as_deref(),
        guard: None,
    };
    Ok(finish::finish(&mut machine))
}

#[cfg(test)]
#[path = "activate_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "entry_faults_tests.rs"]
mod entry_faults_tests;
