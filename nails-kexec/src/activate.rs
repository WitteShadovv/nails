// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `activate` from the copy in RAM, in the order of the crate's docs: every
//! step that can refuse comes while the volume is still open, then the
//! close, the configuration and the end ([`crate::finish`]).

use crate::checks::{self, Facts};
use crate::finish::{self, Ended, Machine};
use crate::words::{self, MODPROBE_DIRS, SYSCTL_DIRS, SYSTEM_CONF_DIRS};
use crate::{Cancel, Refusal, guard, volume};
use nails_core::preflight::InspectedShell;
use nails_core::{RealFilesystem, RuntimeEnv, TargetUser};
use nails_enter::guard::Seen;
use nails_enter::modules::{self, Found, Index};
use nails_enter::{
    close, crashlog, drive, initrd, iommu, kernel, load, logind, memfd, netdma, stack,
};
use nails_fence::conf::{self, Conf};
use nails_fence::providers::{self, Provider};
use nails_fence::sys::{self, Secret};
use nails_fence::sysfs::Sysfs;
use nails_teardown::whole_root::tools::{self, Outcome};
use rustix::fd::AsFd;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Child;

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
fn running_kernel(wanted: Option<&str>) -> Result<(kernel::Kernel, File), Refusal> {
    let view = nails_teardown::noatime::quiet_copy(Path::new("/")).ok_or_else(|| {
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

/// The decoy's clock convention, from the text of its `/etc/adjtime` and the
/// target of its `/etc/localtime` (each `None` where there is none): the
/// hardware clock in local time when adjtime's third line says `LOCAL`, and
/// the zone the link names below a `zoneinfo` directory.
pub fn clock_from(adjtime: Option<&str>, localtime: Option<&str>) -> nails_fence::conf::Clock {
    let local =
        adjtime.and_then(|text| text.lines().nth(2)).is_some_and(|mode| mode.trim() == "LOCAL");
    let zone = localtime
        .and_then(|target| target.rsplit_once("zoneinfo/").map(|(_, zone)| zone.to_string()))
        .filter(|zone| nails_fence::conf::zone_name(zone));
    nails_fence::conf::Clock { local, zone }
}

/// The decoy's clock convention, read through a detached `noatime` copy of
/// its `/etc`, so that reading the link and the file changes no access
/// time.
fn decoy_clock() -> Result<nails_fence::conf::Clock, Refusal> {
    let view = nails_teardown::noatime::quiet_copy(Path::new("/etc")).ok_or_else(|| {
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
pub fn clock_in(etc: rustix::fd::BorrowedFd<'_>) -> io::Result<nails_fence::conf::Clock> {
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

/// The clock lines for a system started with `start`: none for a NixOS
/// system, whose configuration sets the clock mode and the zone itself;
/// the decoy's (`read`) for any other.
pub fn clock_for(
    start: &str,
    read: impl FnOnce() -> Result<nails_fence::conf::Clock, Refusal>,
) -> Result<Option<nails_fence::conf::Clock>, Refusal> {
    if start == kernel::PROFILE_INIT { Ok(None) } else { read().map(Some) }
}

/// Whether securityfs is mounted at `/sys/kernel/security`.
fn securityfs() -> bool {
    securityfs_at(Path::new("/sys/kernel/security"))
}

/// Whether securityfs is mounted at `path`, by the file system's type.
pub fn securityfs_at(path: &Path) -> bool {
    #[allow(clippy::useless_conversion)]
    let magic = |f_type| i64::from(f_type) == i64::from(libc::SECURITYFS_MAGIC as u32);
    matches!(rustix::fs::statfs(path), Ok(fs) if magic(fs.f_type))
}

/// A file's text, `None` when it does not exist.
fn read_opt(path: &str) -> Result<Option<String>, Refusal> {
    match std::fs::read_to_string(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Refusal::new("unreadable", format!("cannot read {path}: {e}"))),
        Ok(text) => Ok(Some(text)),
    }
}

fn read(path: &str) -> Result<String, Refusal> {
    let missing = || Refusal::new("unreadable", format!("cannot read {path}: it does not exist"));
    read_opt(path)?.ok_or_else(missing)
}

fn unreadable(what: &str) -> impl Fn(io::Error) -> Refusal + '_ {
    move |e| Refusal::new("unreadable", format!("cannot read {what}: {e}"))
}

/// The target of the link `path`, as text.
fn read_link(path: &str) -> Result<String, Refusal> {
    let link = std::fs::read_link(path).map_err(unreadable(path))?;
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

/// The kept checks, the kexec facts and where the entry runs.
fn check(root: &Path) -> Result<(), Refusal> {
    let platform = nails_core::platform::detect_platform(&RealFilesystem);
    let platform =
        platform.map_err(|e| Refusal::new("platform", format!("cannot tell this system: {e}")))?;
    let operator = TargetUser::resolve_with(&RuntimeEnv::from_process_env()).ok();
    let shell = InspectedShell::typed(operator.as_ref())
        .or_else(|| operator.as_ref().map(InspectedShell::login));
    let registry = checks::registry(root, platform.config_layer().is_some(), shell);
    checks::report(&registry.run_all_detailed(&RealFilesystem).0)?;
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
    let mut refused = checks::judge(&facts);
    let cgroup = read("/proc/self/cgroup")?;
    let login = login_of(&cgroup, tools::find(None, "busctl").as_deref());
    refused.extend(checks::judge_unit(&cgroup, login.as_ref()));
    refused.iter().for_each(|refusal| say(&refusal.to_string()));
    refused.into_iter().next().map_or(Ok(()), Err)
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
fn ready(busctl: &Path, systemctl: Option<&Path>) -> Result<(), Refusal> {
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
    let facts = crashlog::mute(Path::new("/sys"), Path::new("/proc")).map_err(|e| {
        Refusal::new("crash-collector", format!("the crash store did not take the mute: {e}"))
    })?;
    crashlog::judge(&facts)?;
    let systemctl = tools::find(None, "systemctl")
        .ok_or_else(|| Refusal::new("crash-reporter", "no systemctl"))?;
    reporters(&systemctl, "/proc/sys/kernel/dmesg_restrict")
}

/// The crash reporters, by `systemctl`: apport refuses, kerneloops refuses
/// unless the file `dmesg_restrict` keeps the kernel log from other users,
/// and abrt is stopped or refuses.
fn reporters(systemctl: &Path, dmesg_restrict: &str) -> Result<(), Refusal> {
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
            let stopped =
                tools::run(systemctl, &["stop", unit], tools::TOOL_BUDGET) == Outcome::Done;
            if !stopped || checks::active(systemctl, unit) {
                return Err(refused("abrt keeps crash reports on the disk, and did not stop"));
            }
        }
    }
    Ok(())
}

/// Refuse a drive that keeps the event log unless the volume's settings
/// accept it, and an NVMe drive beside another.
fn check_drive(sys: &Sysfs, disk: nails_fence::sysfs::DevNum, root: &File) -> Result<(), Refusal> {
    let refused = |text: String| Refusal::new("drive", text);
    let controller = drive::controller(sys, disk)
        .map_err(|e| refused(format!("cannot tell the disk's drive: {e}")))?;
    let Some((node, _)) = controller else { return Ok(()) };
    let count = match std::fs::read_dir("/sys/class/nvme") {
        Ok(entries) => entries.count(),
        Err(e) => return Err(refused(format!("cannot list the NVMe drives: {e}"))),
    };
    if count != 1 {
        return Err(Refusal::new(
            "nvme-other",
            "the volume's disk is an NVMe drive beside another one, which this version cannot keep unused",
        ));
    }
    let open = File::open(&node).map_err(|e| refused(format!("cannot open the drive: {e}")))?;
    let page = sys::nvme_identify_controller(open.as_fd())
        .map_err(|e| refused(format!("the drive did not answer: {e}")))?;
    let found = drive::parse_identify(&page)
        .ok_or_else(|| refused("the drive's answer does not read".into()))?;
    let accepted = drive::accepted(&volume::settings(root.as_fd())?)?;
    drive::check(Some(&found), &accepted)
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

/// The modules: the configuration's `module` and `provider` paths in the RAM
/// disk, the denied names without a provider, and the files with their
/// places in the RAM disk.
struct Modules {
    modules: Vec<String>,
    providers: Vec<String>,
    noproviders: Vec<String>,
    files: Vec<(String, Vec<u8>)>,
}

/// Resolve the modules the session needs in the kernel's tree.
fn resolve(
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
    let (dep, builtin) = (text("modules.dep")?, text("modules.builtin")?);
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
    let dir = sys.dir(disk).map_err(unreadable("the disk's devices"))?;
    let chain = modules::disk_chain(Path::new("/sys/devices"), &dir)
        .map_err(unreadable("the disk's drivers"))?;
    index.disk_drivers(&chain)?;
    let mut needs = chain;
    needs.push(("zram".into(), false));
    for layer in layers {
        needs.extend(modules::crypto_needs(&layer.cipher)?);
    }
    needs.extend(["dm_mod", "dm_crypt", "ext4"].map(|name| (name.to_string(), true)));
    let paths = index.closure(&needs)?;
    let resolved = providers::resolve(&builtin, &dep);
    let (provider_paths, noproviders) =
        provider_lines(resolved.map_err(unreadable("the kernel's module index"))?);
    let names = words::module_names(&paths);
    if vmd_bound(Path::new(VMD_DRIVER))? && !names.iter().any(|name| name == "vmd") {
        return Err(Refusal::new(
            "vmd",
            "a VMD controller drives disks here, and the volume's disk is not behind it",
        ));
    }
    let mut all = paths.clone();
    all.extend(provider_paths.iter().filter(|path| !paths.contains(path)).cloned());
    let ram = |list: &[String]| {
        list.iter()
            .map(|path| initrd::ram_path(path).map_err(unreadable(path)))
            .collect::<Result<Vec<_>, _>>()
    };
    Ok(Modules {
        modules: ram(&paths)?,
        providers: ram(&provider_paths)?,
        noproviders,
        files: initrd::read_modules(root.as_fd(), &k.modules, &all)?,
    })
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

/// List what the next start does not carry, and ask the operator.
fn confirm(cmdline: &str, modules: &[String]) -> Result<(), Refusal> {
    let options = words::options_in(&MODPROBE_DIRS, &words::module_names(modules))
        .map_err(unreadable("the modprobe settings"))?;
    let dropped = words::dropped_words(cmdline);
    if !dropped.is_empty() || !options.is_empty() {
        say("The next start does not carry these start settings of this system:");
        dropped.iter().chain(&options).for_each(|setting| say(&format!("  {setting}")));
    }
    say("This system shuts down now and the volume closes. Type yes to go on:");
    let mut answer = String::new();
    io::stdin()
        .read_line(&mut answer)
        .map_err(|e| Refusal::new("not-confirmed", format!("no answer: {e}")))?;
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

/// The RAM disk's memory file, overwritten with zeros when it goes out of
/// scope, since the configuration appended to it holds the keys. The end
/// ([`finish`]) and the steps between the close and the end zero it on each
/// of their ways out already; this covers any way out of `enter` they do not
/// reach, the unwinding of a panic among them (the binary unwinds). A second
/// overwrite of an emptied file writes nothing.
struct Wiped(File);

impl Drop for Wiped {
    fn drop(&mut self) {
        match initrd::zero(&self.0) {
            Ok(()) | Err(_) => {}
        }
    }
}

impl std::ops::Deref for Wiped {
    type Target = File;
    fn deref(&self) -> &File {
        &self.0
    }
}

impl std::ops::DerefMut for Wiped {
    fn deref_mut(&mut self) -> &mut File {
        &mut self.0
    }
}

/// The running system's side of the end, with the guard once it started.
struct Real<'a> {
    cancel: &'a Cancel,
    kernel: &'a File,
    initrd: &'a File,
    cmdline: &'a str,
    busctl: &'a Path,
    guard: Option<Child>,
}

impl Machine for Real<'_> {
    fn cancelled(&self) -> bool {
        self.cancel.is_set()
    }
    fn kill_shells(&mut self) {
        drop(nails_teardown::shells::kill_interactive_shells_newest_first());
    }
    fn start_guard(&mut self) -> io::Result<()> {
        self.guard = Some(guard::spawn()?);
        Ok(())
    }
    fn guard_alive(&mut self) -> bool {
        self.guard.as_mut().is_some_and(guard::alive)
    }
    fn load(&mut self) -> io::Result<()> {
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
    // A working directory on the volume would keep it from unmounting.
    std::env::set_current_dir("/").map_err(unreadable("/"))?;
    memfd::harden()
        .map_err(|e| Refusal::new("memory", format!("cannot lock this program's memory: {e}")))?;
    let volume = volume::of_program(origin)?;
    let init = volume::init_beside(origin)?;
    initrd::check_init(&init)?;
    check(&volume.root)?;
    cancel.checkpoint()?;
    mute_crashes()?;
    cancel.checkpoint()?;
    let sys = Sysfs { root: PathBuf::from("/sys") };
    let ctl = sys::open_control().map_err(unreadable("the device-mapper control"))?;
    let stack = stack::read(&sys, |dev| nails_fence::dm::table(&ctl, dev), volume.dev)?;
    let root = File::from(kernel::open_root(&volume.root).map_err(unreadable("the volume"))?);
    check_drive(&sys, stack.disk, &root)?;
    iommu::check(&sys.root, &sys.dir(stack.disk).map_err(unreadable("the disk's devices"))?)?;
    let lockdown = read_opt("/sys/kernel/security/lockdown")?;
    let locked = kernel::lockdown_on(lockdown.as_deref(), securityfs())?;
    let (k, start, view) = pick(&root, locked, wanted, running_kernel)?;
    let hook = kernel::hook_of(&start);
    check_hook(root.as_fd(), &init, hook)?;
    let clock = clock_for(&start, decoy_clock)?;
    let found = resolve(view.as_ref().unwrap_or(&root), &sys, &k, &stack.layers, stack.disk)?;
    // The view holds every mount of the decoy, the volume's too: closed
    // here, or the volume's file system could not go away at the close.
    drop(view);
    let mut ram_disk =
        Wiped(initrd::first(&init, &found.files).map_err(unreadable("the RAM disk"))?);
    drop(found.files);
    let cmdline = nails_fence::cmdline::compose(
        &read("/proc/cmdline")?,
        storage(&words::module_names(&found.modules)),
    );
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
    confirm(&cmdline, &found.modules)?;
    cancel.checkpoint()?;
    // The operator may have taken a while to answer: ask logind again while
    // the volume is still open.
    ready(&busctl, systemctl.as_deref())?;
    let names: Vec<String> = stack.layers.iter().rev().map(|layer| layer.name.clone()).collect();
    drop(root);
    close::close(&ctl, &volume.root, &names)?;
    let handed = (|| -> Result<(), Refusal> {
        let first = close::read_first(&node, stack.range.start)
            .map_err(closed("the volume's first bytes did not read"))?;
        // The last refusal before the keys leave this process's own memory.
        ready(&busctl, systemctl.as_deref()).map_err(|refusal| {
            let text =
                format!("{}; the volume is closed, so mount it again to try again", refusal.text);
            Refusal::new(refusal.id, text)
        })?;
        let conf = Conf {
            session: session_id().map_err(closed("no random session id"))?,
            disk: stack.range,
            first,
            crypt: stack.layers.into_iter().map(|layer| layer.crypt).collect(),
            init: start,
            hook: hook.into(),
            clock,
            modules: found.modules,
            providers: found.providers,
            noproviders: found.noproviders,
        };
        let bytes: Secret = conf::write(&conf).map_err(closed("the configuration did not form"))?;
        initrd::append_conf(&mut ram_disk, bytes.expose())
            .map_err(closed("the RAM disk did not take the configuration"))?;
        sys::clear_kernel_log().map_err(closed("the kernel log did not empty"))
    })();
    if let Err(refusal) = handed {
        match initrd::zero(&ram_disk) {
            Ok(()) | Err(_) => {}
        }
        return Err(refusal);
    }
    let mut machine = Real {
        cancel: &cancel,
        kernel: &k.image,
        initrd: &ram_disk,
        cmdline: &cmdline,
        busctl: &busctl,
        guard: None,
    };
    Ok(finish::finish(&mut machine))
}

#[cfg(test)]
#[path = "activate_tests.rs"]
mod tests;
