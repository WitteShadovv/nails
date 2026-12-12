// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `init <flake directory>#<configuration>`: install the system of a NixOS
//! configuration onto the volume, once, before the first `activate`.
//!
//! The volume must be dm-crypt over a partition or a whole disk, as for
//! `activate`. The operator unlocks and mounts the empty volume, puts this program and
//! `nails-init` on it, and runs the program from there, as root, as for
//! `activate` ([`crate::volume`]). Before anything is written, the drive
//! check `activate` makes: a drive that keeps the persistent event log
//! refuses unless the volume's settings accept it, and an NVMe drive beside
//! another refuses. Then, in this order:
//! 1. a wrapper flake in the volume ([`WRAPPER`]) takes the configuration
//!    from the flake directory (always as a `path:` input, so no other tool
//!    reads the directory) and adds the module the volume's system needs
//!    ([`MODULE`]): no boot loader, no initrd, no file system or swap but
//!    the volume's root, the power-off hook;
//! 2. the evaluation of the operator's own configuration lists the jobs that
//!    would run on their own in the session: every timer, the system's and
//!    the users', and cron, fcron and at. `init` names each with its reason
//!    and the module `init-jobs.nix` turns them all off;
//! 3. the evaluation lists the accounts that log in (root, every normal user
//!    and every user with a password set), and `init` asks for each one's
//!    own password ([`crate::password`]): twice, refused when it opens an
//!    account of the decoy's, and only its hash written to the volume, which
//!    the module `init-passwords.nix` names as each account's password;
//! 4. the evaluation lists the settings that differ from the module's
//!    ([`CHECK`]): every boot loader the configuration knows, the initrd,
//!    the etc overlay and nixos-init on, the file systems other than the
//!    volume's root alone, a swap, a specialisation, a boot loader program,
//!    the hook or the timers' mask changed, a password not `init`'s, a
//!    job turned back on, or UPower's critical action or levels changed. Any
//!    one refuses;
//! 5. the build, into the volume's own store, with the profile set
//!    (`nix/var/nix/profiles/system`, the layout `nixos-install` makes);
//! 6. this program, `nails-init` and the links a first boot needs.
//!
//! Every path Nix writes lies in the volume. Nix's evaluation copies sources
//! into its eval store, which is the `--store` unless set: it is set to the
//! same store here, so a changed default cannot move it. Its caches and
//! temporary files follow `HOME`, the XDG directories and `TMPDIR`, which
//! all point into the volume, and the environment is otherwise empty but
//! for `PATH`. Nix runs in a mount namespace whose mounts keep no access
//! times, so reading the configuration dates nothing.

use crate::Refusal;
use crate::activate::say;
use nails_enter::kernel::PROFILE;
use nails_fence::sysfs::DevNum;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The module the volume's system gets, shared with the test harness.
pub const MODULE: &str = include_str!("hidden-module.nix");

/// The check of the evaluated configuration, beside the wrapper flake.
pub const CHECK: &str = include_str!("init-check.nix");

/// The module of the accounts' passwords, beside the wrapper flake.
pub const PASSWORDS: &str = include_str!("init-passwords.nix");

/// The module that turns the configuration's jobs off, beside the wrapper.
pub const JOBS: &str = include_str!("init-jobs.nix");

/// The wrapper flake, with `@DIR@` and `@NAME@` to fill in.
pub const FLAKE: &str = include_str!("init-flake.nix");

/// The wrapper flake's directory in the volume.
pub const WRAPPER: &str = "etc/nails/init";

/// Nix's home, caches and temporary files in the volume.
pub const STATE: &str = "etc/nails/init-state";

/// Where both programs lie in the volume.
pub const SBIN: &str = "usr/local/sbin";

/// The flake directory and the configuration's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// An absolute directory.
    pub dir: PathBuf,
    /// The name under `nixosConfigurations`.
    pub name: String,
}

fn safe_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"/._+-".contains(&byte)
}

/// An absolute path with only plain components of safe bytes: it goes into
/// a Nix string and a store URL as it is.
fn safe_path(path: &str) -> bool {
    match path.strip_prefix('/') {
        Some(rest) => {
            path.bytes().all(safe_byte)
                && rest.split('/').all(|segment| !matches!(segment, "" | "." | ".."))
        }
        None => false,
    }
}

impl Source {
    /// The source `arg` names, `<absolute directory>#<name>`.
    pub fn parse(arg: &str) -> Result<Self, Refusal> {
        let refused = || {
            Refusal::new(
                "init-source",
                "name a flake directory and a configuration in it: /etc/nixos#<name>",
            )
        };
        let (dir, name) = arg.split_once('#').ok_or_else(refused)?;
        let dir = dir.strip_suffix('/').filter(|d| !d.is_empty()).unwrap_or(dir);
        let name_ok = !name.is_empty()
            && !name.starts_with('-')
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        if !safe_path(dir) || !name_ok {
            return Err(refused());
        }
        Ok(Self { dir: PathBuf::from(dir), name: name.to_string() })
    }
}

/// The wrapper flake's text for `source`.
pub fn flake(source: &Source) -> String {
    FLAKE.replace("@DIR@", &source.dir.to_string_lossy()).replace("@NAME@", &source.name)
}

/// The check's output: the settings that are on, one per line, and a last
/// line `end`. Anything else refuses.
pub fn options_on(output: &str) -> Result<(), Refusal> {
    let mut lines: Vec<&str> = output.lines().collect();
    if lines.pop() != Some("end") || lines.contains(&"end") {
        return Err(Refusal::new("init-option", "the settings check gave no full answer"));
    }
    if !lines.is_empty() {
        return Err(Refusal::new(
            "init-option",
            format!(
                "the configuration sets these against the volume's system, change them: {}",
                lines.join(", ")
            ),
        ));
    }
    Ok(())
}

/// The jobs of the operator's configuration that would run on their own in
/// the session, which the module `init-jobs.nix` turns off.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Jobs {
    /// The system manager's timers, by unit name without `.timer`.
    pub timers: Vec<String>,
    /// The user managers' timers.
    pub user_timers: Vec<String>,
    /// cron, fcron and at, those enabled.
    pub daemons: Vec<String>,
}

/// Why each kind of job is turned off.
const TIMER_REASON: &str = "a timer starts its job on its own in the session; a backup or sync job would copy its files to other machines";
const DAEMON_REASON: &str = "it runs its jobs on its own in the session";

impl Jobs {
    /// The jobs the check's `jobs` output lists, one per line.
    pub fn parse(listed: &str) -> Result<Self, Refusal> {
        let refused = |line: &str| {
            Refusal::new(
                "init-jobs",
                format!("a job of the configuration this program cannot name: {line:?}"),
            )
        };
        let unit = |name: &str| {
            !name.is_empty()
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._@:-".contains(&b))
        };
        let mut jobs = Self::default();
        for line in listed.lines() {
            match line.split(' ').collect::<Vec<_>>()[..] {
                ["timer", name] if unit(name) => jobs.timers.push(name.to_string()),
                ["user-timer", name] if unit(name) => jobs.user_timers.push(name.to_string()),
                ["daemon", name @ ("cron" | "fcron" | "atd")] => {
                    jobs.daemons.push(name.to_string());
                }
                _ => return Err(refused(line)),
            }
        }
        Ok(jobs)
    }

    /// The Nix value `init-jobs.nix` takes.
    pub fn nix(&self) -> String {
        let list = |names: &[String]| {
            let quoted: Vec<String> = names.iter().map(|name| format!("\"{name}\" ")).collect();
            format!("[ {}]", quoted.concat())
        };
        format!(
            "{{ timers = {}; userTimers = {}; }}\n",
            list(&self.timers),
            list(&self.user_timers)
        )
    }

    /// One line per job turned off, with its reason.
    pub fn said(&self) -> Vec<String> {
        let timers = self.timers.iter().map(|name| format!("the timer {name}.timer"));
        let users = self.user_timers.iter().map(|name| format!("the user timer {name}.timer"));
        let daemons = self.daemons.iter().map(|name| (name.clone(), DAEMON_REASON));
        timers
            .chain(users)
            .map(|what| (what, TIMER_REASON))
            .chain(daemons)
            .map(|(what, why)| format!("turned off: {what} ({why})"))
            .collect()
    }
}

/// The store path the build printed last.
pub fn toplevel(stdout: &str) -> Result<String, Refusal> {
    let last = stdout.lines().rfind(|line| !line.is_empty()).unwrap_or_default();
    let name = last.strip_prefix("/nix/store/").unwrap_or_default();
    if name.is_empty() || name.contains('/') || !safe_path(last) {
        return Err(Refusal::new("init-build", "the build named no system"));
    }
    Ok(last.to_string())
}

/// How Nix runs for the volume at `root`.
#[derive(Debug, Clone)]
pub struct Nix {
    root: PathBuf,
    isolate: fn(&mut Command),
}

impl Nix {
    /// Nix for the volume at `root`, refused unless its path is safe to put
    /// into a store URL.
    pub fn new(root: &Path) -> Result<Self, Refusal> {
        let text = root.to_string_lossy();
        if !safe_path(&text) {
            return Err(Refusal::new(
                "init-source",
                "mount the volume at a path of letters, digits and / . _ + - only",
            ));
        }
        Ok(Self {
            root: root.to_path_buf(),
            isolate: nails_teardown::noatime::spawn_without_access_times,
        })
    }

    /// The volume's own store, for building and for evaluating.
    pub fn store(&self) -> String {
        format!("local?root={}", self.root.display())
    }

    /// The variables that place Nix's home, caches, temporary files, state
    /// and settings. As root Nix locks its build users in its own state
    /// directory, which `--store` does not move, and reads its settings from
    /// `NIX_CONF_DIR`: the decoy's settings could run a hook, add sandbox
    /// paths, move the build directory or send the build to other machines.
    /// Here the state is the volume's and the settings directory is empty.
    pub fn env(&self) -> Vec<(&'static str, PathBuf)> {
        let state = self.root.join(STATE);
        let names =
            ["HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"];
        let dirs = ["home", "cache", "config", "data", "state"];
        let mut env: Vec<(&'static str, PathBuf)> =
            names.into_iter().zip(dirs).map(|(name, dir)| (name, state.join(dir))).collect();
        env.push(("TMPDIR", state.join("tmp")));
        env.push(("NIX_CONF_DIR", state.join("conf")));
        env.push(("NIX_STATE_DIR", self.root.join("nix/var/nix")));
        env
    }

    fn common(&self, verb: &str) -> Vec<String> {
        let store = self.store();
        // Build users from Nix's own range, locked in the volume's state:
        // the nixbld users' locks would be the volume's too, and a build of
        // the decoy's daemon as the same user would be killed.
        let features = "nix-command flakes auto-allocate-uids";
        ["--extra-experimental-features", features, verb, "--store", &store]
            .into_iter()
            .chain(["--eval-store", &store, "--option", "auto-allocate-uids", "true"])
            .map(str::to_string)
            .collect()
    }

    fn attr(&self, attr: &str) -> String {
        format!("path:{}#{attr}", self.root.join(WRAPPER).display())
    }

    /// The arguments of the settings check.
    pub fn eval_args(&self) -> Vec<String> {
        let mut args = self.common("eval");
        args.extend(["--raw".to_string(), self.attr("optionsOn")]);
        args
    }

    /// The arguments of the evaluation that lists the operator's own jobs.
    pub fn jobs_args(&self) -> Vec<String> {
        let mut args = self.common("eval");
        args.extend(["--raw".to_string(), self.attr("jobs")]);
        args
    }

    /// The arguments of the evaluation that lists the accounts.
    pub fn accounts_args(&self) -> Vec<String> {
        let mut args = self.common("eval");
        args.extend(["--raw".to_string(), self.attr("accounts")]);
        args
    }

    /// The arguments of the build.
    pub fn build_args(&self) -> Vec<String> {
        let mut args = self.common("build");
        let profile = self.root.join(PROFILE).to_string_lossy().into_owned();
        // No `result` link in the working directory.
        args.extend(["--no-link", "--profile", &profile, "--print-out-paths"].map(str::to_string));
        args.push(self.attr("nixosConfigurations.volume.config.system.build.toplevel"));
        args
    }

    /// `nix` with `args`, an empty environment but for `path` and
    /// [`Nix::env`], in the volume's root as its working directory, in a
    /// mount namespace that keeps no access times.
    pub fn command(&self, args: &[String], path: Option<OsString>) -> Command {
        let mut command = Command::new("nix");
        command.args(args).current_dir(&self.root).env_clear().envs(self.env());
        if let Some(path) = path {
            command.env("PATH", path);
        }
        (self.isolate)(&mut command);
        command
    }
}

fn write_failed(e: io::Error) -> Refusal {
    Refusal::new("init-write", format!("cannot write to the volume: {e}"))
}

fn install_failed(e: io::Error) -> Refusal {
    Refusal::new("init-install", format!("cannot install the programs: {e}"))
}

/// Write the wrapper flake and its module, drop an earlier run's lock, and
/// make Nix's directories.
pub fn write_wrapper(root: &Path, source: &Source, nix: &Nix) -> Result<(), Refusal> {
    let write = write_failed;
    let wrapper = root.join(WRAPPER);
    std::fs::create_dir_all(&wrapper).map_err(write)?;
    std::fs::write(wrapper.join("flake.nix"), flake(source)).map_err(write)?;
    std::fs::write(wrapper.join("module.nix"), MODULE).map_err(write)?;
    std::fs::write(wrapper.join("check.nix"), CHECK).map_err(write)?;
    std::fs::write(wrapper.join("passwords.nix"), PASSWORDS).map_err(write)?;
    std::fs::write(wrapper.join("jobs.nix"), JOBS).map_err(write)?;
    // No account and no job yet: the first evaluations list them.
    std::fs::write(wrapper.join("accounts.nix"), "[ ]\n").map_err(write)?;
    std::fs::write(wrapper.join("jobs-list.nix"), Jobs::default().nix()).map_err(write)?;
    // The lock of an earlier run pins the configuration as it was then. The
    // check writes a new one, which the build then reads: both see the same.
    match std::fs::remove_file(wrapper.join("flake.lock")) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(write(e)),
        Ok(()) | Err(_) => {}
    }
    for (_, dir) in nix.env() {
        std::fs::create_dir_all(dir).map_err(write)?;
    }
    Ok(())
}

/// Write `bytes` to `path` with mode 0755, through a new file renamed over it.
fn put_program(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let new = path.with_extension("new");
    std::fs::write(&new, bytes)?;
    std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755))?;
    std::fs::rename(&new, path)
}

/// Make `path` a link to `target`, replacing what is there.
fn put_link(path: &Path, target: &str) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        Ok(()) | Err(_) => {}
    }
    std::os::unix::fs::symlink(target, path)
}

/// Put this program (at `origin`) and the `nails-init` beside it into the
/// volume at `root` (`init` is that file's bytes), and the links of the system `top`'s first boot.
pub fn install(root: &Path, origin: &Path, init: &[u8], top: &str) -> Result<(), Refusal> {
    let write = install_failed;
    let program = std::fs::read(origin).map_err(write)?;
    let sbin = root.join(SBIN);
    std::fs::create_dir_all(&sbin).map_err(write)?;
    std::fs::create_dir_all(root.join("etc/systemd")).map_err(write)?;
    put_program(&sbin.join("nails-kexec"), &program).map_err(write)?;
    put_program(&sbin.join("nails-init"), init).map_err(write)?;
    put_link(&root.join("nails"), "usr/local/sbin/nails-kexec").map_err(write)?;
    put_link(&root.join("etc/static"), &format!("{top}/etc")).map_err(write)?;
    let hooks = "/etc/static/systemd/system-shutdown";
    put_link(&root.join("etc/systemd/system-shutdown"), hooks).map_err(write)?;
    std::fs::write(root.join("etc/NIXOS"), b"").map_err(write)?;
    Ok(())
}

/// Run `command`, its messages to the operator, and return what it printed
/// on its standard output, or why it failed.
fn run(mut command: Command) -> Result<String, String> {
    let output = command
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("cannot start nix: {e}"))?;
    if !output.status.success() {
        return Err(format!("nix ended with {}", output.status));
    }
    String::from_utf8(output.stdout).map_err(|_| "nix printed no text".to_string())
}

/// `init`, for this program at `origin`, from the source `arg` names.
pub fn init(origin: &Path, arg: &str) -> Result<(), Refusal> {
    init_with(&System::real(), origin, arg)
}

/// How `init` finds the volume that holds the program at a path.
pub type FindVolume = dyn Fn(&Path) -> Result<crate::volume::Volume, Refusal>;

/// How `init` reads the volume's crypt stack and names its disk.
pub type CryptOnly = dyn Fn(DevNum) -> Result<DevNum, Refusal>;

/// How `init` checks the disk's drive for the volume at a path.
pub type Drive = dyn Fn(DevNum, &Path) -> Result<(), Refusal>;

/// What `init` asks of the running system, which the tests replace.
pub struct System {
    /// Keep this process's memory, and every child's, out of every dump.
    pub harden: Box<dyn Fn() -> io::Result<()>>,
    /// Whether Nix can run without access times.
    pub may_isolate: Box<dyn Fn() -> bool>,
    /// The volume that holds the program at a path.
    pub volume: Box<FindVolume>,
    /// Refuse unless a device is dm-crypt over a partition or a whole disk,
    /// and name that disk.
    pub crypt_only: Box<CryptOnly>,
    /// Refuse the disk's drive as `activate` does, by the settings of the
    /// volume mounted at a path.
    pub drive: Box<Drive>,
    /// Start a command without access times.
    pub isolate: fn(&mut Command),
    /// Where `nix` is looked up.
    pub path: Option<OsString>,
    /// Read a password after a prompt.
    pub ask: Box<crate::password::Ask>,
    /// The decoy's `/etc/shadow`.
    pub shadow: PathBuf,
}

impl System {
    /// The running system.
    pub fn real() -> Self {
        Self {
            harden: Box::new(harden),
            may_isolate: Box::new(nails_teardown::noatime::may_spawn_without_access_times),
            volume: Box::new(crate::volume::of_program),
            crypt_only: Box::new(crypt_only),
            drive: Box::new(drive),
            isolate: nails_teardown::noatime::spawn_without_access_times,
            path: std::env::var_os("PATH"),
            ask: Box::new(crate::password::ask),
            shadow: PathBuf::from("/etc/shadow"),
        }
    }
}

/// No core file of this process or any child (Nix inherits the limit), no
/// reading of its memory by another process, its pages locked: the crypt
/// table `init` reads holds the volume's key. The dump settings come first,
/// so that they hold even where the memory cannot be locked.
fn harden() -> io::Result<()> {
    use rustix::process::{DumpableBehavior, Resource, Rlimit};
    rustix::process::set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    let none = Rlimit { current: Some(0), maximum: Some(0) };
    rustix::process::setrlimit(Resource::Core, none)?;
    nails_enter::memfd::harden()
}

/// `init` on the system `sys`.
pub fn init_with(sys: &System, origin: &Path, arg: &str) -> Result<(), Refusal> {
    (sys.harden)()
        .map_err(|e| Refusal::new("memory", format!("cannot lock this program's memory: {e}")))?;
    let source = Source::parse(arg)?;
    if !(sys.may_isolate)() {
        return Err(Refusal::new(
            "init-namespace",
            "run this as root in the system's own user namespace",
        ));
    }
    let volume = (sys.volume)(origin)?;
    let disk = (sys.crypt_only)(volume.dev)?;
    (sys.drive)(disk, &volume.root)?;
    init_on(&volume.root, origin, &source, sys)
}

/// Refuse unless the volume's device `dev` is dm-crypt over a partition or
/// a whole disk, read as `activate` reads it: the system would otherwise go
/// onto the disk in plain text.
fn crypt_only(dev: DevNum) -> Result<DevNum, Refusal> {
    let sys = nails_fence::sysfs::Sysfs { root: PathBuf::from("/sys") };
    let ctl = nails_fence::sys::open_control().map_err(|e| {
        Refusal::new("unreadable", format!("cannot read the device-mapper control: {e}"))
    })?;
    nails_enter::stack::read(&sys, |d| nails_fence::dm::table(&ctl, d), dev).map(|s| s.disk)
}

/// The check of the hidden disk's drive `activate` makes, at setup: a drive
/// that keeps the persistent event log refuses unless the volume's settings
/// accept it, and an NVMe drive beside another refuses. Asked with Identify
/// alone, as `activate` asks.
fn drive(disk: DevNum, root: &Path) -> Result<(), Refusal> {
    let sys = nails_fence::sysfs::Sysfs { root: PathBuf::from("/sys") };
    let root = nails_enter::kernel::open_root(root)
        .map_err(|e| Refusal::new("unreadable", format!("cannot read the volume: {e}")))?;
    crate::activate::check_drive(&sys, disk, &std::fs::File::from(root))
}

/// How often a refused password is asked again.
const TRIES: u32 = 3;

/// Ask for each account's own password, refuse one that opens an account of
/// the decoy's, and write each hash and the accounts' list into the volume.
fn passwords(root: &Path, accounts: &[String], sys: &System) -> Result<(), Refusal> {
    use crate::password;
    let shadow = password::read_shadow(&sys.shadow)?;
    password::comparable(&shadow)?;
    let unread = |e: io::Error| Refusal::new("init-password", format!("no password read: {e}"));
    let mut hashes = Vec::new();
    for name in accounts {
        let mut tries = 0;
        let hash = loop {
            let first = (sys.ask)(&format!("the new system's own password for {name}: "))
                .map_err(unread)?;
            let second =
                (sys.ask)(&format!("the same password for {name} again: ")).map_err(unread)?;
            tries += 1;
            match password::accept(name, &first, &second, &shadow) {
                Ok(()) => break password::hash(&first)?,
                Err(refusal) if tries < TRIES => say(&refusal.text),
                Err(refusal) => return Err(refusal),
            }
        };
        hashes.push((name, hash));
    }
    // Nothing is written before every account has its password.
    for (name, hash) in hashes {
        password::write_hash(root, name, &hash)?;
    }
    let list = root.join(WRAPPER).join("accounts.nix");
    std::fs::write(list, password::nix_list(accounts)).map_err(write_failed)
}

/// `init`'s steps on the volume at `root`.
fn init_on(root: &Path, origin: &Path, source: &Source, sys: &System) -> Result<(), Refusal> {
    let mut nix = Nix::new(root)?;
    nix.isolate = sys.isolate;
    let path = sys.path.clone();
    let init = crate::volume::init_beside(origin)?;
    write_wrapper(root, source, &nix)?;
    say("reading the configuration's jobs");
    let listed = run(nix.command(&nix.jobs_args(), path.clone()))
        .map_err(|e| Refusal::new("init-jobs", format!("cannot evaluate: {e}")))?;
    let jobs = Jobs::parse(&listed)?;
    for line in jobs.said() {
        say(&line);
    }
    std::fs::write(root.join(WRAPPER).join("jobs-list.nix"), jobs.nix()).map_err(write_failed)?;
    say("reading the configuration's accounts");
    let listed = run(nix.command(&nix.accounts_args(), path.clone()))
        .map_err(|e| Refusal::new("init-password", format!("cannot evaluate: {e}")))?;
    let accounts = crate::password::accounts(&listed)?;
    passwords(root, &accounts, sys)?;
    say("evaluating the configuration");
    let check = nix.command(&nix.eval_args(), path.clone());
    let listed =
        run(check).map_err(|e| Refusal::new("init-option", format!("cannot evaluate: {e}")))?;
    options_on(&listed)?;
    say("building the system into the volume's store");
    let build = nix.command(&nix.build_args(), path);
    let built = run(build).map_err(|e| Refusal::new("init-build", format!("cannot build: {e}")))?;
    let top = toplevel(&built)?;
    install(root, origin, &init, &top)?;
    say(&format!("done: {top}"));
    Ok(())
}

#[cfg(test)]
#[path = "init_nixos_tests.rs"]
mod tests;
