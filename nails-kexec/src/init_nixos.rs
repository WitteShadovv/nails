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
//! refuses unless the volume's settings accept it. Then, in this order:
//! 1. a wrapper flake in the volume ([`WRAPPER`]) takes the configuration
//!    from the flake directory (always as a `path:` input, so no other tool
//!    reads the directory) and adds the module the volume's system needs
//!    ([`MODULE`]): no boot loader, no initrd, no file system or swap but
//!    the volume's root, the power-off hook; and the network mode's module
//!    ([`TOR_MODULE`]), set by `settings.nix` to the mode the volume's
//!    settings ask for ([`crate::settings`]), and no host name or
//!    machine-id of the configuration's own, since every entry hands over the
//!    decoy's ([`crate::identity`]), unless those settings say otherwise;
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
//!    job turned back on, UPower's critical action or levels changed, a
//!    host name or machine-id the configuration still makes, a
//!    network mode other than the settings', and with the mode on every
//!    setting it makes. Any one refuses;
//! 5. the build, into the volume's own store, with the profile set
//!    (`nix/var/nix/profiles/system`, the layout `nixos-install` makes);
//! 6. this program, `nails-init` and the links a first boot needs.
//!
//! Every path Nix is given lies in the volume. (Nix follows a link it meets
//! below them, which a prepared volume could plant; `init`'s own writes are
//! resolved below the volume's top, [`crate::volume_files`].) Nix's
//! evaluation copies sources
//! into its eval store, which is the `--store` unless set: it is set to the
//! same store here, so a changed default cannot move it. Its caches and
//! temporary files follow `HOME`, the XDG directories and `TMPDIR`, which
//! all point into the volume, and the environment is otherwise empty but
//! for `PATH`. Its settings are the [`NIX_CONF`] this program writes in the
//! volume, never the decoy's `/etc/nix`, `/etc/xdg` or `NIX_CONFIG`. Nix runs in a mount namespace whose mounts keep no access
//! times, so reading the configuration dates nothing.

use crate::Refusal;
use crate::accepts::Accepts;
use crate::activate::say;
use crate::nix_run::{self, Ended, Stop};
use crate::password::TRIES;
use crate::settings::{self, Identity, Network};
use crate::volume_files::{Found, Lock, Top, store_etc};
use nails_enter::kernel::PROFILE;
use nails_fence::sysfs::DevNum;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The module the volume's system gets, shared with the test harness.
pub const MODULE: &str = include_str!("hidden-module.nix");

/// The check of the evaluated configuration, beside the wrapper flake.
pub const CHECK: &str = include_str!("init-check.nix");

/// The module of the accounts' passwords, beside the wrapper flake.
pub const PASSWORDS: &str = include_str!("init-passwords.nix");

/// The module that turns the configuration's jobs off, beside the wrapper.
pub const JOBS: &str = include_str!("init-jobs.nix");

/// The network mode's module, imported always and inert unless the
/// settings turn it on, and the packet filter's rules it loads.
pub const TOR_MODULE: &str = include_str!("tor-module.nix");

/// The packet filter's rules [`TOR_MODULE`] reads beside itself.
pub const TOR_FERM: &str = include_str!("tor-ferm.conf");

/// The mode's polkit rule for NetworkManager, which [`TOR_MODULE`] installs
/// and [`CHECK`] compares, both reading it beside themselves.
pub const TOR_POLKIT: &str = include_str!("tor-polkit.rules");

/// The wrapper flake, with `@DIR@` and `@NAME@` to fill in.
pub const FLAKE: &str = include_str!("init-flake.nix");

/// The wrapper flake's directory in the volume.
pub const WRAPPER: &str = "etc/nails/init";

/// Nix's home, caches and temporary files in the volume.
pub const STATE: &str = "etc/nails/init-state";

/// The settings Nix reads, written into its settings directory in the volume
/// before every run: Nix's defaults but for no remote builders, no global
/// flake registry (fetched from channels.nixos.org) and as many jobs as cores.
pub const NIX_CONF: &str =
    "builders =\nextra-experimental-features = flakes\nflake-registry =\nmax-jobs = auto\n";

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
                "name a flake directory on the volume and a configuration in it, as /mnt/data/nixos#<name>",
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

/// The `settings.nix` beside the wrapper flake: what the volume's settings
/// ask of the system, which the flake sets and the check compares.
pub fn settings_nix(network: Network, identity: Identity) -> String {
    format!("{{ network = \"{}\"; identity = \"{}\"; }}\n", network.name(), identity.name())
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

/// Make `command`'s child fail with `ESTALE` before its program runs unless
/// `root` and the working directory both are the directory `held` (device,
/// inode). Added after [`Nix::command`]'s isolation, so it looks in the
/// child's own mount namespace, which a later unmount outside cannot change.
#[allow(unsafe_code)]
fn still_held(command: &mut Command, root: &Path, held: (u64, u64)) {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    // A path with a NUL never names the top: Nix::new refuses such a path.
    let root = std::ffi::CString::new(root.as_os_str().as_bytes()).unwrap_or_default();
    // SAFETY: the closure runs in the child between fork and exec. It calls
    // only stat(2) on a path made before the fork and a constant one, into
    // stack buffers: async-signal-safe, with no allocation.
    unsafe {
        command.pre_exec(move || {
            for path in [root.as_c_str(), c"."] {
                let mut stat: libc::stat = std::mem::zeroed();
                if libc::stat(path.as_ptr(), &raw mut stat) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if (stat.st_dev, stat.st_ino) != held {
                    return Err(io::Error::from_raw_os_error(libc::ESTALE));
                }
            }
            Ok(())
        });
    }
}

/// How Nix runs for the volume at `root`.
#[derive(Debug, Clone)]
pub struct Nix {
    root: PathBuf,
    isolate: fn(&mut Command),
    /// The device and inode of the volume's top `init` holds open: each run
    /// refuses unless `root` and its working directory still are that top.
    held: Option<(u64, u64)>,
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
            isolate: nails_sys::noatime::spawn_without_access_times,
            held: None,
        })
    }

    /// Run Nix only where `root` still is `volume`, the top `init` holds.
    pub fn hold(&mut self, volume: &Top) -> io::Result<()> {
        let stat = rustix::fs::fstat(volume.fd())?;
        self.held = Some((stat.st_dev, stat.st_ino));
        Ok(())
    }

    /// The volume's own store, for building and for evaluating.
    pub fn store(&self) -> String {
        format!("local?root={}", self.root.display())
    }

    /// The variables that place Nix's home, caches, temporary files, state
    /// and settings. As root Nix locks its build users in its own state
    /// directory, which `--store` does not move, and reads its settings from
    /// `NIX_CONF_DIR`, and then from `NIX_USER_CONF_FILES`, or when that is
    /// unset from `nix/nix.conf` under every `XDG_CONFIG_DIRS` entry, which is
    /// the decoy's `/etc/xdg` when unset. The decoy's settings could run a
    /// hook that sees every built path, add sandbox paths, move the build
    /// directory or send the build to other machines. Here the state is the
    /// volume's, and both name only the [`NIX_CONF`] in the volume's settings
    /// directory. The store is local, with no daemon, whose settings would be
    /// the decoy's.
    pub fn env(&self) -> Vec<(&'static str, PathBuf)> {
        let state = self.root.join(STATE);
        let names =
            ["HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"];
        let dirs = ["home", "cache", "config", "data", "state"];
        let mut env: Vec<(&'static str, PathBuf)> =
            names.into_iter().zip(dirs).map(|(name, dir)| (name, state.join(dir))).collect();
        env.push(("TMPDIR", state.join("tmp")));
        env.push(("NIX_CONF_DIR", state.join("conf")));
        env.push(("NIX_USER_CONF_FILES", state.join("conf/nix.conf")));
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
    /// `nix` is `program`, found in the system's own directories: root runs
    /// nothing the caller's `path` leads to, which only Nix's own fetchers read.
    ///
    /// Nix reaches the volume by path only: its working directory, its store
    /// and every directory of [`Nix::env`]. Once the volume is held
    /// ([`Nix::hold`]), the child, its mounts already its own and private,
    /// fails to start unless `root` and its working directory are the held
    /// top: a volume unmounted meanwhile (`umount -l`) runs no Nix on what
    /// lies under its mount point.
    pub fn command(&self, program: &Path, args: &[String], path: Option<OsString>) -> Command {
        let mut command = Command::new(program);
        command.args(args).current_dir(&self.root).env_clear().envs(self.env());
        if let Some(path) = path {
            command.env("PATH", path);
        }
        (self.isolate)(&mut command);
        if let Some(held) = self.held {
            still_held(&mut command, &self.root, held);
        }
        command
    }
}

fn write_failed(e: io::Error) -> Refusal {
    Refusal::new("init-write", format!("cannot write to the volume: {e}"))
}

/// Take the volume for this run ([`Top::lock`]), or refuse: a second run would
/// change the files the first one builds or copies from.
pub(crate) fn only_run(volume: &Top) -> Result<Lock, Refusal> {
    volume.lock().map_err(write_failed)?.ok_or_else(|| {
        let text = "another `init` is at work on this volume: wait until it is done, or stop it";
        Refusal::new("init-write", text)
    })
}

fn install_failed(e: io::Error) -> Refusal {
    Refusal::new("init-install", format!("cannot install the programs: {e}"))
}

/// Write the wrapper flake, its modules (set to `network` and
/// `identity`), drop an earlier run's lock, and make Nix's directories, in
/// `volume`, held open at its mount point `root`.
pub fn write_wrapper(
    volume: &Top,
    root: &Path,
    source: &Source,
    nix: &Nix,
    (network, identity): (Network, Identity),
) -> Result<(), Refusal> {
    let write = write_failed;
    volume.write(WRAPPER, "flake.nix", flake(source).as_bytes(), 0o644).map_err(write)?;
    volume.write(WRAPPER, "module.nix", MODULE.as_bytes(), 0o644).map_err(write)?;
    volume.write(WRAPPER, "check.nix", CHECK.as_bytes(), 0o644).map_err(write)?;
    volume.write(WRAPPER, "tor-module.nix", TOR_MODULE.as_bytes(), 0o644).map_err(write)?;
    volume.write(WRAPPER, "tor-ferm.conf", TOR_FERM.as_bytes(), 0o644).map_err(write)?;
    volume.write(WRAPPER, "tor-polkit.rules", TOR_POLKIT.as_bytes(), 0o644).map_err(write)?;
    let settings = settings_nix(network, identity);
    volume.write(WRAPPER, "settings.nix", settings.as_bytes(), 0o644).map_err(write)?;
    volume.write(WRAPPER, "passwords.nix", PASSWORDS.as_bytes(), 0o644).map_err(write)?;
    volume.write(WRAPPER, "jobs.nix", JOBS.as_bytes(), 0o644).map_err(write)?;
    // No account and no job yet: the first evaluations list them.
    volume.write(WRAPPER, "accounts.nix", b"[ ]\n", 0o644).map_err(write)?;
    let jobs = Jobs::default().nix();
    volume.write(WRAPPER, "jobs-list.nix", jobs.as_bytes(), 0o644).map_err(write)?;
    // The lock of an earlier run pins the configuration as it was then. The
    // check writes a new one, which the build then reads: both see the same.
    volume.remove(WRAPPER, "flake.lock").map_err(write)?;
    for (name, dir) in nix.env() {
        if name == "NIX_USER_CONF_FILES" {
            continue;
        }
        let rel = dir
            .strip_prefix(root)
            .map_err(|_| write(io::Error::other("a directory of Nix lies outside the volume")))?;
        volume.dir(&rel.to_string_lossy()).map_err(write)?;
    }
    // The settings, whole, replacing whatever an earlier run or anyone else
    // left there.
    let conf = format!("{STATE}/conf");
    volume.write(&conf, "nix.conf", NIX_CONF.as_bytes(), 0o644).map_err(write)
}

/// The link at the volume's top that runs this program: `<volume>/nails`.
pub const LINK: &str = "nails";

/// The line that runs `check` from the volume mounted at `root`: what comes
/// after a set-up.
pub(crate) fn check_line(root: &Path) -> String {
    use nails_core::next_step::{NextStep, sudo_line_with};
    sudo_line_with(&root.join(LINK), NextStep::Check)
}

/// This program's file name in [`SBIN`].
pub const PROGRAM: &str = "nails";

/// Where [`LINK`] points, relative to the volume's top.
pub const LINK_TARGET: &str = "usr/local/sbin/nails";

/// This program's file name in [`SBIN`] on a volume that an earlier preview
/// set up: read, and replaced by [`PROGRAM`].
const OLD_PROGRAM: &str = "nails-kexec";
/// Where that preview's link pointed.
pub(crate) const OLD_TARGET: &str = "usr/local/sbin/nails-kexec";

/// What [`link_slot`] found at the link's name and accepts there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// Nothing.
    Free,
    /// The link.
    Ours,
    /// The link an earlier preview made.
    Old,
    /// The file of the program that runs, put there by the operator: the
    /// link to its installed copy takes its place.
    Program,
}

/// A file's device and inode.
pub type FileId = (u64, u64);

/// The [`FileId`] of the running program's file at `origin`.
pub fn program_id(origin: &Path) -> Result<FileId, Refusal> {
    let stat = rustix::fs::stat(origin).map_err(|e| install_failed(e.into()))?;
    Ok((stat.st_dev, stat.st_ino))
}

/// What `<volume>/nails` holds, when `init` may put its link there: nothing,
/// a link of its own, or the running program itself (`program`), which the
/// operator copied there. Anything else refuses (`init-link-taken`): another
/// file, a directory, a FIFO, a device or a link to somewhere else. Looked at
/// through O_PATH|O_NOFOLLOW, so nothing is opened for reading or followed;
/// reading a link's target dates that link, which lies on the volume.
pub fn link_slot(volume: &Top, program: FileId) -> Result<Slot, Refusal> {
    use rustix::fs::{FileType, Mode, OFlags};
    let unreadable = |e: rustix::io::Errno| install_failed(io::Error::from(e));
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match rustix::fs::openat(volume.fd(), LINK, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(Slot::Free),
        Err(e) => return Err(unreadable(e)),
    };
    let stat = rustix::fs::fstat(&fd).map_err(unreadable)?;
    match FileType::from_raw_mode(stat.st_mode) {
        FileType::Symlink => {
            let target = rustix::fs::readlinkat(&fd, "", Vec::new()).map_err(unreadable)?;
            if target.as_bytes() == LINK_TARGET.as_bytes() {
                return Ok(Slot::Ours);
            }
            if target.as_bytes() == OLD_TARGET.as_bytes() {
                return Ok(Slot::Old);
            }
        }
        FileType::RegularFile if (stat.st_dev, stat.st_ino) == program => {
            return Ok(Slot::Program);
        }
        _ => {}
    }
    // The text names neither the link nor what may sit there: refusals reach
    // the decoy's terminal. docs/kexec-preview.md names both under this id.
    Err(Refusal::new(
        "init-link-taken",
        "the volume's top already holds something else under the name of this program's link: \
         another program, a directory, a FIFO or another link.\n\
         Move it aside, or copy this program over it, then run init from there again",
    ))
}

/// Make `<volume>/nails` the link to the installed program, once that lies in
/// [`SBIN`]. A free name is taken with RENAME_NOREPLACE, which never
/// replaces. A link of an earlier preview, or the running program's own file,
/// is swapped out and removed only when it is still what [`link_slot`]
/// accepted ([`Top::swap_in`]). What is left at the top of both programs, or
/// of an `init` killed in its swap, goes after it ([`crate::installed::tidy`]).
/// The volume is set up by then, so a failure there is only a warning.
///
/// The link says that the volume is set up
/// ([`crate::installed::check_finished`]), so `label` runs on it, under the
/// name it is given, before it takes its own. And everything written so far is
/// on the disk before the link is made: the file system could otherwise keep
/// the link through a power cut and lose the files.
pub(crate) fn put_nails_link(
    volume: &Top,
    program: FileId,
    label: impl FnOnce(&str) -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    volume.sync().map_err(install_failed)?;
    let slot = link_slot(volume, program)?;
    if slot != Slot::Ours {
        let new = volume.new_link("", LINK, LINK_TARGET).map_err(install_failed)?;
        if let Err(refusal) = label(&new) {
            volume.drop_link("", &new, LINK_TARGET).map_err(install_failed)?;
            return Err(refusal);
        }
        if slot == Slot::Free {
            take_free_name(volume, &new, program)?;
        } else {
            let accepted = |found: &Found| match found {
                Found::Link(text) => text == OLD_TARGET.as_bytes(),
                Found::File(id) => *id == program,
                Found::Absent | Found::Other => false,
            };
            volume.swap_in("", &new, LINK, LINK_TARGET, &accepted).map_err(install_failed)?;
        }
    }
    if let Err(e) = crate::installed::tidy(volume) {
        say(&format!("warning: could not clean up the volume's top, which harms nothing: {e}"));
    }
    Ok(())
}

/// Give the new link its name, which [`put_nails_link`]'s look found free.
fn take_free_name(volume: &Top, new: &str, program: FileId) -> Result<(), Refusal> {
    match volume.name_link("", new, LINK, LINK_TARGET) {
        Ok(()) => Ok(()),
        // Something appeared between the look and the write: only the link
        // itself passes.
        Err(e)
            if e.kind() == io::ErrorKind::AlreadyExists
                && link_slot(volume, program)? == Slot::Ours =>
        {
            Ok(())
        }
        Err(e) => Err(install_failed(e)),
    }
}

/// Take a link of `init`'s own away from `<volume>/nails` before a copy
/// starts: it would say that the volume is set up while the copy is not.
pub(crate) fn forget_link(volume: &Top, program: FileId) -> Result<(), Refusal> {
    match link_slot(volume, program)? {
        Slot::Free | Slot::Program => Ok(()),
        Slot::Ours => volume.drop_link("", LINK, LINK_TARGET).map_err(install_failed),
        Slot::Old => volume.drop_link("", LINK, OLD_TARGET).map_err(install_failed),
    }
}

/// Put this program (at `origin`) and the `nails-init` beside it into the
/// volume held open as `volume` (`init` is that file's bytes), and the links
/// of the system `top`'s first boot. The link at the volume's top comes last,
/// since it says that the volume is set up ([`put_nails_link`]). An earlier
/// preview's link says so too and goes first. A link of this version stays
/// through a second `init`.
pub fn install(volume: &Top, origin: &Path, init: &[u8], top: &str) -> Result<(), Refusal> {
    let write = install_failed;
    let id = program_id(origin)?;
    let slot = link_slot(volume, id)?;
    let program = std::fs::read(origin).map_err(write)?;
    if slot == Slot::Old {
        forget_link(volume, id)?;
    }
    volume.write(SBIN, PROGRAM, &program, 0o755).map_err(write)?;
    volume.write(SBIN, "nails-init", init, 0o755).map_err(write)?;
    volume.put_link("etc", "static", &format!("{top}/etc"), store_etc).map_err(write)?;
    // Always this one text, whatever the system.
    let hooks = "/etc/static/systemd/system-shutdown";
    let only_hooks: fn(&[u8]) -> bool = |text| text == b"/etc/static/systemd/system-shutdown";
    volume.put_link("etc/systemd", "system-shutdown", hooks, only_hooks).map_err(write)?;
    volume.touch("etc", "NIXOS").map_err(write)?;
    // An earlier preview's copy, which nothing runs any more: one name is left.
    volume.remove(SBIN, OLD_PROGRAM).map_err(write)?;
    put_nails_link(volume, id, |_| Ok(()))
}

/// What a run of Nix printed, or the refusal `id` saying `what` failed.
fn finished(ended: Ended, id: &'static str, what: &str) -> Result<String, Refusal> {
    match ended {
        Ended::Done(out) => Ok(out),
        Ended::Failed(why) => {
            let text = format!("{what}: {why}");
            Err(Refusal::new(id, text))
        }
        Ended::Stopped => Err(stopped()),
    }
}

fn stopped() -> Refusal {
    Refusal::new("cancelled", "stopped by a signal; nix's process group was ended")
}

/// `init`, for this program at `origin`, from the source `arg` names.
pub fn init(origin: &Path, arg: &str) -> Result<(), Refusal> {
    init_with(&System::real(), origin, arg)
}

/// The volume's space: what is free for this program, and its size, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Space {
    /// Free for root.
    pub free: u64,
    /// The file system's size.
    pub total: u64,
}

/// How `init` reads the space of the volume at a path.
pub type ReadSpace = dyn Fn(&Path) -> io::Result<Space> + Send + Sync;

/// The least free space `init` starts a build with: a NixOS system with a
/// desktop takes several gigabytes, and a build that fills the volume
/// halfway is a bad first hour (U4).
pub const FLOOR: u64 = 8_000_000_000;

/// Below this much free space, or 1% of the volume, a failed build is read
/// as a full volume.
pub const FULL: u64 = 256 << 20;

/// How often the build's progress line comes.
pub const EVERY: std::time::Duration = std::time::Duration::from_secs(10);

/// `bytes` for a person: megabytes below a gigabyte, else gigabytes with
/// one decimal (decimal units, as disks are sold).
pub fn size(bytes: u64) -> String {
    if bytes < 1_000_000_000 {
        format!("{} MB", bytes / 1_000_000)
    } else {
        let tenths = bytes / 100_000_000;
        format!("{}.{} GB", tenths / 10, tenths % 10)
    }
}

/// Refuse a volume with less than [`FLOOR`] free.
pub fn enough(space: Space) -> Result<(), Refusal> {
    if space.free < FLOOR {
        return Err(Refusal::new(
            "init-space",
            format!(
                "the volume has {} free; a system needs at least {}",
                size(space.free),
                size(FLOOR)
            ),
        ));
    }
    Ok(())
}

/// Whether the volume at `root` holds a Nix store already, looked at
/// without following a link. Any error but its absence refuses.
pub fn has_store(root: &Path) -> Result<bool, Refusal> {
    let flags = rustix::fs::AtFlags::SYMLINK_NOFOLLOW;
    match rustix::fs::statat(rustix::fs::CWD, root.join("nix/store"), flags) {
        Ok(_) => Ok(true),
        Err(rustix::io::Errno::NOENT) => Ok(false),
        Err(e) => {
            Err(Refusal::new("init-space", format!("cannot look for the volume's store: {e}")))
        }
    }
}

/// Whether `space` reads as a full volume.
pub fn full(space: Space) -> bool {
    space.free < FULL || space.free < space.total / 100
}

/// Until `stop` ends, every `every` say how much the free space read by
/// `read` fell below `start`. A reading that fails skips that line only:
/// the line is progress, it decides nothing.
pub fn progress(
    stop: &std::sync::mpsc::Receiver<()>,
    every: std::time::Duration,
    start: u64,
    read: impl Fn() -> io::Result<u64>,
    say: impl Fn(&str),
) {
    use std::sync::mpsc::RecvTimeoutError;
    while let Err(RecvTimeoutError::Timeout) = stop.recv_timeout(every) {
        if let Ok(now) = read() {
            say(&format!("  {} so far", size(start.saturating_sub(now))));
        }
    }
}

/// How `init` finds the volume that holds the program at a path.
pub type FindVolume = dyn Fn(&Path) -> Result<crate::volume::Volume, Refusal>;

/// How `init` reads the volume's crypt stack and names its disk.
pub type CryptOnly = dyn Fn(DevNum) -> Result<(DevNum, u32), Refusal>;

/// How `init` checks the disk's drive for the volume at a path.
pub type Drive = dyn Fn((DevNum, u32), &Path) -> Result<(), Refusal>;

/// What `init` asks of the running system, which the tests replace.
pub struct System {
    /// Keep this process's memory, and every child's, out of every dump.
    pub harden: Box<dyn Fn() -> io::Result<()>>,
    /// Whether Nix can run without access times.
    pub may_isolate: Box<dyn Fn() -> bool>,
    /// The volume that holds the program at a path.
    pub volume: Box<FindVolume>,
    /// Refuse unless a device is dm-crypt over a partition or a whole disk,
    /// and name that disk and the partition's number (0 for the whole disk).
    pub crypt_only: Box<CryptOnly>,
    /// Warn of what `activate` refuses until the settings of the volume
    /// mounted at a path accept it.
    pub drive: Box<Drive>,
    /// Start a command without access times.
    pub isolate: fn(&mut Command),
    /// The system's own `nix`.
    pub nix: Option<PathBuf>,
    /// Where Nix looks up the programs it runs.
    pub path: Option<OsString>,
    /// The space of the volume at a path.
    pub space: Box<ReadSpace>,
    /// How often the build's progress line comes.
    pub every: std::time::Duration,
    /// Read a password after a prompt.
    pub ask: Box<crate::password::Ask>,
    /// The decoy's `/etc/shadow`.
    pub shadow: PathBuf,
    /// Read SIGINT, SIGTERM and SIGHUP into a flag ([`Stop::install`]).
    pub signals: Box<dyn Fn() -> io::Result<Stop>>,
}

impl System {
    /// The running system.
    pub fn real() -> Self {
        Self {
            harden: Box::new(harden),
            may_isolate: Box::new(nails_sys::noatime::may_spawn_without_access_times),
            volume: Box::new(crate::volume::to_set_up),
            crypt_only: Box::new(crypt_only),
            drive: Box::new(drive),
            isolate: nails_sys::noatime::spawn_without_access_times,
            nix: nails_sys::tools::find(None, "nix"),
            path: std::env::var_os("PATH"),
            space: Box::new(space),
            every: EVERY,
            ask: Box::new(crate::password::ask),
            shadow: PathBuf::from("/etc/shadow"),
            signals: Box::new(Stop::install),
        }
    }
}

/// The space of the file system at `path`, read by statvfs(2).
pub(crate) fn space(path: &Path) -> io::Result<Space> {
    let stat = rustix::fs::statvfs(path)?;
    let free = stat.f_bfree.saturating_mul(stat.f_frsize);
    Ok(Space { free, total: stat.f_blocks.saturating_mul(stat.f_frsize) })
}

/// No core file of this process or any child (Nix inherits the limit), no
/// reading of its memory by another process, its pages locked: the crypt
/// table `init` reads holds the volume's key. The dump settings come first,
/// so that they hold even where the memory cannot be locked.
pub(crate) fn harden() -> io::Result<()> {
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
    let stop = (sys.signals)()
        .map_err(|e| Refusal::new("signals", format!("cannot handle signals: {e}")))?;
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
    init_on(&volume.root, origin, &source, sys, &stop)
}

/// Refuse unless the volume's device `dev` is dm-crypt over a partition or
/// a whole disk, read as `activate` reads it: the system would otherwise go
/// onto the disk in plain text.
pub(crate) fn crypt_only(dev: DevNum) -> Result<(DevNum, u32), Refusal> {
    let sys = nails_fence::sysfs::Sysfs { root: PathBuf::from("/sys") };
    let ctl = nails_fence::sys::open_control().map_err(|e| {
        Refusal::new("unreadable", format!("cannot read the device-mapper control: {e}"))
    })?;
    nails_enter::stack::read(&sys, |d| nails_fence::dm::table(&ctl, d), dev)
        .map(|s| (s.disk, s.range.partition))
}

/// The volume's drives and header at setup, once it is known to be none of
/// this system's own file systems and systemd is recent enough:
/// [`warn_to_accept`].
fn drive(disk: (DevNum, u32), root: &Path) -> Result<(), Refusal> {
    crate::checks::not_this_systems(&nails_core::RealFilesystem, root)?;
    crate::checks::systemd_here()?;
    warn_to_accept(disk, root, |all| all)
}

/// Say, before anything is built or copied, all that `activate` will refuse
/// until the settings of the volume at `root` accept it
/// ([`crate::activate::to_accept`]), with the lines to add; `told` takes out
/// what the caller asks about itself. What could not be read refuses.
pub(crate) fn warn_to_accept(
    disk: (DevNum, u32),
    root: &Path,
    told: impl FnOnce(Accepts) -> Accepts,
) -> Result<(), Refusal> {
    let sys = nails_fence::sysfs::Sysfs { root: PathBuf::from("/sys") };
    let top = nails_enter::kernel::open_root(root)
        .map_err(|e| Refusal::new("unreadable", format!("cannot read the volume: {e}")))?;
    let (_, accepts) = crate::activate::to_accept(&sys, disk, &std::fs::File::from(top))?;
    told(accepts).warn(root, say);
    Ok(())
}

/// Ask for each account's own password, refuse one that opens an account of
/// the decoy's, and write the accounts' list into `volume`. Each account's
/// hash is answered, not written: a system that is there already opens with
/// the old ones until the new one is built.
fn passwords(
    volume: &Top,
    accounts: &[String],
    sys: &System,
    stop: &Stop,
) -> Result<Vec<(String, String)>, Refusal> {
    use crate::password;
    let shadow = password::read_shadow(&sys.shadow)?;
    password::comparable(&shadow)?;
    let ask = |prompt: String| {
        let read = (sys.ask)(&prompt, stop);
        if stop.is_set() {
            return Err(Refusal::new("cancelled", "stopped by a signal; nothing was built"));
        }
        read.map_err(|e| Refusal::new("init-password", format!("no password read: {e}")))
    };
    let mut hashes = Vec::new();
    for name in accounts {
        let mut tries = 0;
        let hash = loop {
            let first = ask(format!("the new system's own password for {name}: "))?;
            let second = ask(format!("the same password for {name} again: "))?;
            tries += 1;
            match password::accept(name, &first, &second, &shadow) {
                Ok(()) => break password::hash(&first)?,
                Err(refusal) if tries < TRIES => say(&refusal.text),
                Err(refusal) => return Err(refusal),
            }
        };
        hashes.push((name.clone(), hash));
    }
    let list = password::nix_list(accounts);
    volume.write(WRAPPER, "accounts.nix", list.as_bytes(), 0o644).map_err(write_failed)?;
    Ok(hashes)
}

/// `init`'s steps on the volume at `root`.
fn init_on(
    root: &Path,
    origin: &Path,
    source: &Source,
    sys: &System,
    stop: &Stop,
) -> Result<(), Refusal> {
    let mut nix = Nix::new(root)?;
    nix.isolate = sys.isolate;
    let path = sys.path.clone();
    // Before anything is written: a system without Nix is one to copy, and
    // `init --clone` takes only an empty volume.
    let program = sys.nix.as_deref().ok_or_else(|| {
        Refusal::new(
            "init-source",
            "no nix among this system's programs: a NixOS configuration needs it; to copy this Debian, Ubuntu, Fedora or Arch system instead, run `init --clone`",
        )
    })?;
    let init = crate::volume::init_beside(origin)?;
    // The volume's top, held open from here on. Every write of init goes
    // through it, and every Nix run refuses unless the mount point still
    // is it: a volume unmounted meanwhile (`umount -l`) takes none of them
    // onto what lies under its mount point.
    let volume = Top::open(root).map_err(|e| {
        Refusal::new("settings-unreadable", format!("cannot read the volume's settings: {e}"))
    })?;
    nix.hold(&volume).map_err(write_failed)?;
    let _only = only_run(&volume)?;
    // Before anything is written or built: init never replaces another program.
    link_slot(&volume, program_id(origin)?)?;
    let unread = |e: io::Error| {
        Refusal::new("init-space", format!("cannot read the volume's free space: {e}"))
    };
    let start = (sys.space)(root).map_err(unread)?;
    // The floor is for a first build: a volume that holds a store already
    // needs only what a rebuild adds.
    if !has_store(root)? {
        enough(start)?;
    }
    let asked = settings::read(&crate::volume::settings(volume.fd())?)?;
    write_wrapper(&volume, root, source, &nix, (asked.network, asked.identity))?;
    say("reading the configuration's jobs");
    let listing = nix.command(program, &nix.jobs_args(), path.clone());
    let listed = finished(nix_run::run(listing, stop), "init-evaluate", "cannot evaluate")?;
    let jobs = Jobs::parse(&listed)?;
    for line in jobs.said() {
        say(&line);
    }
    volume.write(WRAPPER, "jobs-list.nix", jobs.nix().as_bytes(), 0o644).map_err(write_failed)?;
    say("reading the configuration's accounts");
    let listing = nix.command(program, &nix.accounts_args(), path.clone());
    let listed = finished(nix_run::run(listing, stop), "init-evaluate", "cannot evaluate")?;
    let accounts = crate::password::accounts(&listed)?;
    let hashes = passwords(&volume, &accounts, sys, stop)?;
    say("1/3 Checking the configuration");
    let check = nix.command(program, &nix.eval_args(), path.clone());
    let listed = finished(nix_run::run(check, stop), "init-evaluate", "cannot evaluate")?;
    options_on(&listed)?;
    say(&format!("2/3 Building the system on the volume ({} free)", size(start.free)));
    let build = nix.command(program, &nix.build_args(), path);
    let built = std::thread::scope(|scope| {
        let (done, stopped) = std::sync::mpsc::channel::<()>();
        let (space, every) = (&sys.space, sys.every);
        let read = move || space(root).map(|now| now.free);
        scope.spawn(move || progress(&stopped, every, start.free, read, say));
        let built = nix_run::run(build, stop);
        drop(done);
        built
    });
    let built = match built {
        Ended::Done(out) => out,
        Ended::Stopped => return Err(stopped()),
        Ended::Failed(e) => {
            return Err(match (sys.space)(root) {
                Ok(now) if full(now) => Refusal::new(
                    "init-space",
                    format!(
                        "the volume ran out of space; it had {} free at the start",
                        size(start.free)
                    ),
                ),
                Ok(_) | Err(_) => {
                    let text = format!("cannot build: {e}");
                    Refusal::new("init-build", text)
                }
            });
        }
    };
    let top = toplevel(&built)?;
    if stop.is_set() {
        return Err(stopped());
    }
    say("3/3 Installing the start files");
    for (name, hash) in &hashes {
        crate::password::write_hash(&volume, name, hash)?;
    }
    install(&volume, origin, &init, &top)?;
    say("Done.");
    say(&format!("Next: run {}", check_line(root)));
    Ok(())
}

#[cfg(test)]
#[path = "init_nixos_tests.rs"]
mod tests;
