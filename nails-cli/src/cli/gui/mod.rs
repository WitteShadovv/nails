// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `nails gui`: open the window, with the engine's root helper behind it.
//!
//! The launcher is the one root step of the window: `sudo <root>/nails gui`
//! from a terminal on the decoy, or the same line in a terminal of the hidden
//! session. It runs as root only long enough to:
//!
//! 1. resolve the operator ([`TargetUser`], `PKEXEC_UID` before `SUDO_UID`)
//!    and refuse root as the window's account;
//! 2. pass the gate ([`gate`]): in the hidden session the window always opens;
//!    on the decoy only where the decoy keeps no persistent record and the
//!    desktop's trace test has passed. The gate runs before anything starts a
//!    toolkit or connects to a session bus, so a refusal leaves no more than
//!    the line the privilege tool logged;
//! 3. find the operator's runtime directory in RAM ([`runtime_dir`]) and make
//!    the window a directory of its own in it, for its home and every XDG
//!    base directory;
//! 4. start both ends of one socket pair ([`spawn`]): `<root>/nails helper
//!    --stdio`, still root, on one end, and the window's program
//!    (`<root>/gui/bin/session`, started as `session` alone) on the other,
//!    dropped to the operator with the environment of
//!    [`nails_api::window_env`] and nothing else.
//!
//! Both start a session of their own, so the terminal the line was typed in
//! can close, and its shell be killed (activation kills it last, before the
//! switch), without a hangup or a group signal reaching either. The helper
//! catches SIGHUP besides. The launcher does not wait for them: its prompt
//! comes back at once, and the window and its helper talk over the pair from
//! the hello handshake on, which refuses a window of another release.
//!
//! The command is built only with the `gui` cargo feature, like the helper.

mod admission;
mod gate;
mod invoker;
mod runtime_dir;
mod spawn;

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use nails_core::filesystem::Filesystem as _;
use nails_core::target_user::TargetUser;
use nails_core::{RealFilesystem, RuntimeEnv};
use serde::Serialize;

use crate::cli::output::envelope::{Envelope, EnvelopePrint, ErrorBody, report_error};
use crate::cli::output::{ExitStatus, OutputSettings};

/// What the launcher says once the window runs. The window opens without the
/// keyboard focus, since no desktop hands it to a window a terminal's command
/// started, and the keys typed before a click go to the desktop: its search
/// (GNOME's overview, KRunner) may keep them.
pub(crate) const OPENED_LINE: &str = "The window is opening. Click it before you type: \
     until you do, your keys go to the desktop, whose search may keep what you type.";

/// The `command` of this command's envelopes.
pub(crate) const COMMAND: &str = "gui";

/// Where the window's program lies, relative to the directory of the engine.
/// Its file name is the window's neutral app id, which a process list and an
/// accessibility tool show.
const WINDOW_PROGRAM: &str = "gui/bin/session";

/// In a bundle, the window's program, relative to its `gui/` directory: the
/// entry `gui/bin/session` starts it with the bundle's loader
/// (`nix/gui-bundle/entry.c`).
const BUNDLE_PROGRAM: &str = "libexec/session";

/// In a bundle, the directory of the loader and the libraries, relative to
/// its `gui/` directory.
const BUNDLE_LIBRARIES: &str = "lib";

/// The group the window runs in: `nogroup`, which no program of the operator
/// is in. The kernel lets a process attach to another, or take a descriptor
/// from it, only where all their user and group ids match, and it asks that
/// before anything else. An unreadable program alone is not enough: a process
/// that ends has given up its memory, and with it the mark that it may not be
/// attached to, a moment before its descriptors close, and kernels before the
/// fix of CVE-2026-46333 then let its account take the root helper's pipe.
/// The window needs no group: what it opens is the operator's by uid.
const WINDOW_GID: u32 = 65534;

/// Why the window did not open: the exit status and the error to report.
#[derive(Debug)]
pub(crate) struct Refusal {
    status: ExitStatus,
    body: ErrorBody,
}

impl Refusal {
    fn new(status: ExitStatus, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            body: ErrorBody::new(code, message),
        }
    }
}

/// What `--json` reports once both processes run.
#[derive(Debug, Serialize)]
struct Opened {
    /// The root helper's process id.
    helper_pid: u32,
    /// The window's process id.
    window_pid: u32,
}

/// The launcher's global options that the helper takes too.
#[derive(Debug, Clone, Copy)]
pub struct HelperOptions<'a> {
    /// `--config`.
    pub config: Option<&'a Path>,
    /// `--no-log-file`.
    pub no_log_file: bool,
}

/// Open the window, or say why it does not open.
pub fn execute(
    settings: &OutputSettings,
    env: &RuntimeEnv,
    options: HelperOptions<'_>,
) -> ExitStatus {
    match open(env, options) {
        Ok(opened) => {
            if settings.is_json() {
                Envelope::success(COMMAND, opened).print();
            } else {
                println!("{OPENED_LINE}");
            }
            ExitStatus::Ok
        }
        Err(refusal) => report_error(settings.is_json(), COMMAND, refusal.status, refusal.body),
    }
}

fn open(env: &RuntimeEnv, options: HelperOptions<'_>) -> Result<Opened, Refusal> {
    let engine = nails_core::own_program::path().map_err(|error| {
        Refusal::new(
            ExitStatus::Failed,
            "launch_failed",
            format!("the engine cannot find its own file: {error}"),
        )
    })?;
    let config = absolute_config(options.config)?;
    let options = HelperOptions {
        config: config.as_deref(),
        ..options
    };
    // Every read of the decoy until the window starts goes through one copy of
    // the mounts, each `noatime`: neither a file nor a link takes the minute.
    let quiet = nails_sys::decoy::quiet()
        .map_err(|error| Refusal::new(ExitStatus::Unsupported, "unreadable", error.to_string()))?;
    let operator = operator(env, &engine)?;
    let (place, desktop) = gate::admit(
        env,
        &engine,
        operator.uid,
        &runtime_dir::path(env, operator.uid),
    )?;
    // The copy holds every mount, the volume's too.
    drop(quiet);
    let program = window_program(&engine)?;
    let files = trusted_files(&engine, &program, trust_waived(env))?;
    let program = files.window_program(program);
    let (helper, home) = match (place, files) {
        // The entry closes the volume while both still run, so neither may
        // hold any of it.
        (gate::Place::Decoy, Files::Judged { engine, window }) => apart(engine, &window)?,
        (gate::Place::Decoy, Files::Waived(command)) => (Helper::Path(command), spawn::Home::Quiet),
        // The volume is this system's own disk and stays open, and a private
        // copy of the mounts would keep a stick or a card mounted that the
        // operator takes away.
        (gate::Place::HiddenSession, Files::Judged { engine, .. }) => {
            (Helper::Judged(engine.into_command()), spawn::Home::Shared)
        }
        (gate::Place::HiddenSession, Files::Waived(command)) => {
            (Helper::Path(command), spawn::Home::Shared)
        }
    };
    let runtime = runtime_dir::find(env, &operator)?;
    let own_dir = runtime_dir::make_own_dir(&runtime, &operator)?;
    let window = spawn::Window {
        program,
        account: nails_core::process::run::Account {
            uid: operator.uid,
            // A test's readable window has to stay open to its account, as
            // the control of the attach test.
            gid: if trust_waived(env) {
                operator.gid
            } else {
                WINDOW_GID
            },
        },
        // The desktop the gate judged comes first: sudo may have dropped it
        // (Fedora), and the window's app id depends on it.
        vars: nails_api::window_env::vars(
            desktop
                .iter()
                .map(|desktop| (OsStr::new("XDG_CURRENT_DESKTOP"), OsStr::new(desktop)))
                .chain(
                    env.inherited
                        .iter()
                        .filter(|(name, _)| gate::passes(place, name)),
                ),
            &runtime,
            &own_dir.path,
        ),
        home,
    };
    let (helper_pid, mut window) =
        spawn::start(helper, &helper_args(options), window).map_err(|error| {
            own_dir.remove();
            Refusal::new(
                ExitStatus::Failed,
                "launch_failed",
                format!("the window could not be started: {error}"),
            )
        })?;
    if let Some(status) = failed_at_start(&mut window, START_WATCH) {
        own_dir.remove();
        return Err(Refusal::new(
            ExitStatus::Failed,
            "launch_failed",
            format!(
                "The window ended as it started ({status}): its files may be missing or \
                 damaged. Install the window's folder gui/ from the same release beside the \
                 engine again."
            ),
        ));
    }
    let window_pid = window.id();
    tracing::info!(helper_pid, window_pid, "the window and its helper run");
    Ok(Opened {
        helper_pid,
        window_pid,
    })
}

/// How long the launcher watches the window's start before its prompt comes
/// back: an entry that cannot run the window exits 127 at once, and a window
/// that panics before its toolkit starts ends within this.
const START_WATCH: std::time::Duration = std::time::Duration::from_millis(300);

/// The status of `window` when it ended with a failure within `watch`;
/// `None` while it runs, or when it ended cleanly (a window that was
/// refused by its helper, say, and closed).
fn failed_at_start(
    window: &mut std::process::Child,
    watch: std::time::Duration,
) -> Option<std::process::ExitStatus> {
    let until = std::time::Instant::now() + watch;
    loop {
        match window.try_wait() {
            Ok(Some(status)) => return (!status.success()).then_some(status),
            Ok(None) if std::time::Instant::now() < until => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            _ => return None,
        }
    }
}

/// The operator the window runs as: never root.
fn operator(env: &RuntimeEnv, engine: &Path) -> Result<TargetUser, Refusal> {
    let operator = TargetUser::resolve_with(env)
        .map_err(|error| Refusal::new(ExitStatus::Config, "no_operator", error.to_string()))?;
    refuse_window_group(
        refuse_root(operator, engine)?,
        RealFilesystem.read_file_bytes(Path::new(GROUPS)),
    )
}

/// The list of groups and their members.
const GROUPS: &str = "/etc/group";

/// `operator`, unless their account is in the window's group, as its main one
/// or as a member by `groups` ([`GROUPS`]): the group keeps the operator's
/// other programs from the window. A member can start one in it with
/// `newgrp` and no password.
fn refuse_window_group(
    operator: TargetUser,
    groups: nails_core::Result<Vec<u8>>,
) -> Result<TargetUser, Refusal> {
    let name = &operator.name;
    let why = if operator.gid == WINDOW_GID {
        format!(
            "the main group of {name} is {WINDOW_GID}, the group the window runs in to keep \
             your other programs from it. Give the account a main group of its own \
             (usermod -g) and log in again."
        )
    } else {
        match groups {
            Ok(groups) if !lists_member(&String::from_utf8_lossy(&groups), name, WINDOW_GID) => {
                return Ok(operator);
            }
            Ok(_) => format!(
                "{name} is a member of the group {WINDOW_GID}, which the window runs in to keep \
                 your other programs from it. Take the account out of that group and log in \
                 again."
            ),
            Err(error) => format!("your groups are not known. {error}"),
        }
    };
    Err(Refusal::new(
        ExitStatus::Config,
        "operator_group",
        format!("The window does not open: {why}"),
    ))
}

/// Whether `groups`, the text of [`GROUPS`], names `account` as a member of a
/// group with the id `gid`.
fn lists_member(groups: &str, account: &str, gid: u32) -> bool {
    groups.lines().any(|line| {
        let mut fields = line.split(':').skip(2);
        let id = fields.next().and_then(|id| id.trim().parse::<u32>().ok());
        let members = fields.next().unwrap_or_default();
        id == Some(gid) && members.split(',').any(|member| member.trim() == account)
    })
}

/// `operator`, unless it is root: the window runs as the account that asked
/// for it, and a root login has none to drop to.
fn refuse_root(operator: TargetUser, engine: &Path) -> Result<TargetUser, Refusal> {
    if operator.uid == 0 {
        return Err(Refusal::new(
            ExitStatus::Config,
            "operator_is_root",
            format!(
                "The window never runs as root, and it was asked for from the root account.\n\
                 Start it from your own account: {}",
                gui_line(engine)
            ),
        ));
    }
    Ok(operator)
}

/// The line that opens the window with `engine`.
pub(crate) fn gui_line(engine: &Path) -> String {
    format!(
        "sudo {} {COMMAND}",
        nails_core::next_step::shell_word(engine.as_os_str())
    )
}

/// What starts on the decoy, holding nothing of the volume: the helper from a
/// copy of the judged `engine` in RAM, and the window from a copy of its
/// `files` (its entry first), which takes the volume's place in the
/// window's own mount namespace. Swap on a disk is refused by the gate
/// before, so neither copy can reach one.
fn apart(
    engine: crate::cli::trust::Trusted,
    files: &[crate::cli::trust::Trusted],
) -> Result<(Helper, spawn::Home), Refusal> {
    use nails_sys::ram_tree::{RamTree, held};
    let failed = |why: String| {
        Refusal::new(
            ExitStatus::Failed,
            "launch_failed",
            format!("The window does not open: {why}."),
        )
    };
    let uncopied = |e: std::io::Error| failed(format!("its files cannot be copied to memory: {e}"));
    let helper = Helper::Judged(engine.into_ram_command().map_err(failed)?);
    let mounts = nails_sys::mountinfo::read_mountinfo()
        .map_err(|e| failed(format!("the mount table cannot be read: {e}")))?;
    // On this system's own disk there is no volume to close.
    let Some(held) = files.first().and_then(|entry| held(&mounts, &entry.path)) else {
        return Ok((helper, spawn::Home::Quiet));
    };
    let mut tree = RamTree::new().map_err(uncopied)?;
    for file in files {
        let at = file.path.strip_prefix(&held.at).map_err(|_| {
            failed(format!(
                "{} is not on the volume the window is on",
                file.path.display()
            ))
        })?;
        tree.add(at, file.file(), file.permissions())
            .map_err(uncopied)?;
    }
    Ok((helper, spawn::Home::InRam(held, tree)))
}

/// The files that start, once `engine` and the
/// window's `program` are judged ([`crate::cli::trust`]): root owns each of
/// them and every directory above them, and nobody else can write any of
/// them. The helper runs as root, and the window holds its pipe, so a file
/// the desktop session could swap would hand that session root. The helper
/// runs from the engine's open file; the window drops to the operator before
/// its exec and starts by its path. The operator may run the window's programs
/// but not read them, so that no other program of theirs can attach to the
/// window at any moment of its start
/// ([`crate::cli::trust::Trusted::unreadable_by_others`]). `waived` (a test build's hook alone)
/// skips both judgements, as the test files are no root's.
fn trusted_files(engine: &Path, program: &Path, waived: bool) -> Result<Files, Refusal> {
    if waived {
        return Ok(Files::Waived(std::process::Command::new(engine)));
    }
    let open = |path: &Path| crate::cli::trust::Trusted::open(path, 0);
    judged_files(
        engine,
        program,
        open,
        &std::fs::read_to_string(SUID_DUMPABLE),
    )
}

/// [`trusted_files`] with `open` to judge and open one file, and `dumpable`,
/// what [`SUID_DUMPABLE`] holds.
fn judged_files(
    engine: &Path,
    program: &Path,
    open: impl Fn(&Path) -> Result<crate::cli::trust::Trusted, String>,
    dumpable: &std::io::Result<String>,
) -> Result<Files, Refusal> {
    let untrusted = |why: String| {
        Refusal::new(
            ExitStatus::Failed,
            "untrusted_file",
            format!("The window does not open: {why}."),
        )
    };
    let engine = std::fs::canonicalize(engine)
        .map_err(|e| untrusted(format!("{} cannot be read: {e}", engine.display())))?;
    let program = std::fs::canonicalize(program)
        .map_err(|e| untrusted(format!("{} cannot be read: {e}", program.display())))?;
    let engine = open(&engine).map_err(untrusted)?;
    let entry = open(&program).map_err(untrusted)?;
    entry.unreadable_by_others().map_err(untrusted)?;
    let mut window = vec![entry];
    for file in bundle_files(&program).map_err(untrusted)? {
        let judged = open(&file).map_err(untrusted)?;
        // The libraries are mapped, not run: only a program's own exec sets
        // whether its process can be attached to.
        if file.ends_with(BUNDLE_PROGRAM) {
            judged.unreadable_by_others().map_err(untrusted)?;
        }
        window.push(judged);
    }
    no_dumpable_execs(dumpable).map_err(untrusted)?;
    Ok(Files::Judged { engine, window })
}

/// The files the launcher starts: judged and open, or by path in a test
/// build that waived the judgement.
#[derive(Debug)]
enum Files {
    Judged {
        /// The engine, which runs as the helper.
        engine: crate::cli::trust::Trusted,
        /// The window's files, its entry first.
        window: Vec<crate::cli::trust::Trusted>,
    },
    Waived(std::process::Command),
}

impl Files {
    /// The path the window starts by: the judged entry's own, with every link
    /// resolved. A link in `named`, the path the entry was found at, could be
    /// turned to another program after the judgement.
    fn window_program(&self, named: PathBuf) -> PathBuf {
        match self {
            Files::Judged { window, .. } => {
                window.first().map_or(named, |entry| entry.path.clone())
            }
            Files::Waived(_) => named,
        }
    }
}

/// What a process whose program its account cannot read gets as its dumpable
/// setting, at the exec and at a change of account.
const SUID_DUMPABLE: &str = "/proc/sys/fs/suid_dumpable";

/// Refuse where the kernel leaves such a process open to its own account:
/// `fs.suid_dumpable` 1, a debugging setting. 0, the kernel's default, and 2,
/// which systemd sets, both close it; anything else is not known to.
fn no_dumpable_execs(setting: &std::io::Result<String>) -> Result<(), String> {
    match setting.as_deref().map(str::trim) {
        Ok("0" | "2") => Ok(()),
        Ok(other) => Err(format!(
            "fs.suid_dumpable is {other}, so another program of yours could attach to the \
             window as it starts and use its root helper. Run: sudo sysctl fs.suid_dumpable=2"
        )),
        Err(error) => Err(format!("{SUID_DUMPABLE} cannot be read: {error}")),
    }
}

/// The other files of the window's bundle, given its entry `program`
/// (`<gui>/bin/session`, every link resolved): the window's program
/// (`<gui>/libexec/session`) and every entry of `<gui>/lib`, its loader and
/// the libraries the loader maps. Each runs in the window, which holds the
/// helper's pipe, so each is judged as the entry is. A window installed as
/// one file has none of them.
fn bundle_files(program: &Path) -> Result<Vec<PathBuf>, String> {
    let Some(gui) = program.parent().and_then(Path::parent) else {
        return Ok(Vec::new());
    };
    let mut files = Vec::new();
    let window = gui.join(BUNDLE_PROGRAM);
    if std::fs::symlink_metadata(&window).is_ok() {
        files.push(window);
    }
    let lib = gui.join(BUNDLE_LIBRARIES);
    match std::fs::read_dir(&lib) {
        Ok(entries) => {
            for entry in entries {
                let entry =
                    entry.map_err(|e| format!("{} cannot be listed: {e}", lib.display()))?;
                files.push(entry.path());
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("{} cannot be listed: {error}", lib.display())),
    }
    files.sort();
    Ok(files)
}

/// How the helper starts: from the engine's judged open file or its copy, which the
/// [`crate::cli::trust::Launch`] keeps open until it started, or by path
/// in a test build that waived the judgement.
#[derive(Debug)]
pub(super) enum Helper {
    Judged(crate::cli::trust::Launch),
    Path(std::process::Command),
}

/// A test build may waive the judgement of the files, which no test's are
/// root's. Its own hook: the waiver of the gate leaves the judgement on.
#[cfg(feature = "test-hooks")]
fn trust_waived(env: &RuntimeEnv) -> bool {
    env.test_hooks.unjudged_files.is_some()
}

#[cfg(not(feature = "test-hooks"))]
#[inline]
fn trust_waived(_env: &RuntimeEnv) -> bool {
    false
}

/// Where `init` puts the engine, relative to the volume's top, whose `nails`
/// it makes a link to it.
const INSTALLED: &str = "usr/local/sbin";

/// The directory the window's `gui/` lies in: the engine's own, or the
/// volume's top for an engine that `init` installed below it.
fn window_root(engine: &Path) -> &Path {
    let dir = engine.parent().unwrap_or(Path::new("/"));
    if dir.ends_with(INSTALLED) && !dir.join(WINDOW_PROGRAM).exists() {
        dir.ancestors().nth(3).unwrap_or(dir)
    } else {
        dir
    }
}

/// The window's program beside `engine`, which must be a file.
fn window_program(engine: &Path) -> Result<PathBuf, Refusal> {
    let program = window_root(engine).join(WINDOW_PROGRAM);
    match std::fs::metadata(&program) {
        Ok(meta) if meta.is_file() => Ok(program),
        Ok(_) => Err(window_missing(&program, "it is not a file")),
        Err(error) => Err(window_missing(&program, &error.to_string())),
    }
}

fn window_missing(program: &Path, why: &str) -> Refusal {
    Refusal::new(
        ExitStatus::Failed,
        "window_missing",
        format!(
            "The window is not installed beside the engine: {} ({why}).",
            program.display()
        ),
    )
}

/// `config`, the launcher's `--config`, made absolute against the launcher's
/// working directory. The helper starts in `/`, so a relative path would name
/// another file there than the one the gate reads here.
fn absolute_config(config: Option<&Path>) -> Result<Option<PathBuf>, Refusal> {
    config
        .map(|path| {
            std::path::absolute(path).map_err(|error| {
                Refusal::new(
                    ExitStatus::Config,
                    "config",
                    format!(
                        "the configuration path {} cannot be made absolute: {error}",
                        path.display()
                    ),
                )
            })
        })
        .transpose()
}

/// The helper's command line: the launcher's own `--config` (absolute, see
/// [`absolute_config`]) and `--no-log-file`, so both ends read the same
/// configuration.
fn helper_args(options: HelperOptions<'_>) -> Vec<OsString> {
    let mut args = Vec::new();
    if options.no_log_file {
        args.push(OsString::from("--no-log-file"));
    }
    if let Some(config) = options.config {
        args.push(OsString::from("--config"));
        args.push(config.as_os_str().to_owned());
    }
    args.extend(["helper", "--stdio"].map(OsString::from));
    args
}

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;
