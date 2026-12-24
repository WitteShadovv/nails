// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Starting the helper and the window on the two ends of one socket pair.
//!
//! The helper is the engine itself (`<root>/nails helper --stdio`), still
//! root, with its end of the pair as its standard input and output; the
//! window gets the other end as its standard input, which it reads and
//! writes. The helper inherits the launcher's environment, as a command the
//! launcher's privilege tool started would, with two changes: it learns the
//! operator from the launcher (`NAILS_TARGET_UID`), and it does not get
//! `PKEXEC_UID`, the sign of a helper that pkexec started itself, which takes
//! no argument but `--stdio`, while this one carries the launcher's
//! `--config`. The window gets only the environment `window_env` builds.
//! The other standard streams of both lead to `/dev/null`, so nothing either
//! prints can reach a terminal or a log a desktop keeps, and both start in
//! `/`.
//!
//! Each leads a session of its own from before its `exec`: no controlling
//! terminal, and no process group the launching terminal or shell can
//! signal. The window is besides dropped to the operator's account, with no
//! supplementary groups, `no_new_privs`, no inherited descriptor above the
//! standard three, and the zero core-dump limit the launcher set for itself
//! at start (`main`). It starts in a mount namespace of its own whose every
//! mount is `noatime` ([`nails_sys::noatime::spawn_without_access_times`]),
//! as every program the engine starts does: its loader, its libraries, its
//! fonts and every link on the way to them are read without moving an
//! access time on the decoy disk. Its command line is its name alone, `session`: every
//! log that quotes it (dbus-daemon's line for a service the window's bus
//! traffic starts, say) names no place.

use std::ffi::OsString;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use nails_core::process::run::{Account, drop_before_exec, leave_session_before_exec};

/// The window to start.
#[derive(Debug, Clone)]
pub(super) struct Window {
    /// Its program.
    pub(super) program: PathBuf,
    /// The account it runs as.
    pub(super) account: Account,
    /// Its whole environment.
    pub(super) vars: Vec<(OsString, OsString)>,
}

/// The helper's command: `engine` with `helper_args`, in `/`, naming the
/// operator `operator_uid` with `NAILS_TARGET_UID`, without `PKEXEC_UID`.
/// sudo's and doas's variables stay, so a `verify` through the helper knows
/// the account that ran sudo as the CLI's does.
/// Start the helper from `engine` with `streams` as its input and output.
/// A judged engine's descriptor stays open until the helper started, since
/// the helper runs from it.
fn spawn_helper(
    engine: super::Helper,
    helper_args: &[OsString],
    operator_uid: u32,
    streams: (Stdio, Stdio),
) -> std::io::Result<std::process::Child> {
    let (engine, _running_from) = match engine {
        super::Helper::Judged(launch) => {
            let (command, fd) = launch.into_parts();
            (command, Some(fd))
        }
        super::Helper::Path(command) => (command, None),
    };
    let mut command = helper_command(engine, helper_args, operator_uid);
    command
        .stdin(streams.0)
        .stdout(streams.1)
        .stderr(Stdio::null());
    leave_session_before_exec(&mut command);
    let helper = command.spawn();
    // The launcher's copies of the helper's end go with the command.
    drop(command);
    helper
}

fn helper_command(mut command: Command, helper_args: &[OsString], operator_uid: u32) -> Command {
    command
        .env_remove(nails_core::target_user::ENV_PKEXEC_UID)
        .env(
            nails_core::constants::ENV_TARGET_UID,
            operator_uid.to_string(),
        )
        .args(helper_args)
        .current_dir("/");
    command
}

/// Start the helper (`engine` with `helper_args`) and then `window`, and
/// return the helper's process id and the window's child, which the
/// launcher watches through its start. The launcher keeps neither end of the pair, so
/// when one of them ends the other reads the end of its pipe: a window that
/// fails to start leaves a helper that ends at once.
pub(super) fn start(
    engine: super::Helper,
    helper_args: &[OsString],
    window: Window,
) -> std::io::Result<(u32, std::process::Child)> {
    let (helper_end, window_end) = UnixStream::pair()?;
    let stdin = Stdio::from(OwnedFd::from(helper_end.try_clone()?));
    let stdout = Stdio::from(OwnedFd::from(helper_end));
    let helper = spawn_helper(engine, helper_args, window.account.uid, (stdin, stdout))?;

    let mut child = Command::new(&window.program);
    child
        .arg0(nails_api::window_env::APP_ID)
        .env_clear()
        .envs(window.vars)
        .current_dir("/")
        .stdin(Stdio::from(OwnedFd::from(window_end)))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Before the drop: making the namespace needs root. Nothing the window
    // reads moves an access time.
    nails_sys::noatime::spawn_without_access_times(&mut child);
    drop_before_exec(&mut child, window.account);
    // The command holds the window's end until it is dropped here, whether
    // the start succeeded or not.
    let started = child.spawn();
    drop(child);
    let window = started?;
    Ok((helper.id(), window))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::Path;

    /// The launcher's helper starts from the judged engine's open file, which
    /// stays open until it started: here a shell stands in for the engine.
    #[test]
    fn the_helper_starts_from_the_judged_engines_open_file() {
        let launch = crate::cli::trust::Trusted::unjudged(Path::new("/bin/sh")).into_command();
        let args = ["-c", "exit 7"].map(OsString::from);
        let mut helper = spawn_helper(
            crate::cli::gui::Helper::Judged(launch),
            &args,
            1000,
            (Stdio::null(), Stdio::null()),
        )
        .expect("the helper started");
        assert_eq!(helper.wait().expect("it ended").code(), Some(7));
    }
    use std::ffi::OsStr;

    /// The helper names the operator the launcher resolved, and does not get
    /// `PKEXEC_UID`: a helper with the launcher's options must not look like
    /// one that pkexec started itself.
    #[test]
    fn the_helper_learns_the_operator_from_the_launcher_alone() {
        let args = ["--config", "/mnt/config/nails.toml", "helper", "--stdio"].map(OsString::from);
        let command = helper_command(Command::new("/mnt/nails"), &args, 1000);
        let envs: Vec<(&OsStr, Option<&OsStr>)> = command.get_envs().collect();
        assert!(
            envs.contains(&(OsStr::new("NAILS_TARGET_UID"), Some(OsStr::new("1000")))),
            "{envs:?}"
        );
        assert!(
            envs.contains(&(OsStr::new("PKEXEC_UID"), None)),
            "PKEXEC_UID not removed: {envs:?}"
        );
        // sudo's and doas's stay as the privilege tool set them: verify reads
        // the account that ran sudo from SUDO_USER.
        for var in ["SUDO_UID", "SUDO_USER", "DOAS_UID", "DOAS_USER"] {
            assert!(
                !envs.iter().any(|(key, _)| *key == OsStr::new(var)),
                "{var} was changed: {envs:?}"
            );
        }
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            args.iter().map(OsString::as_os_str).collect::<Vec<_>>()
        );
        assert_eq!(command.get_current_dir(), Some(std::path::Path::new("/")));
    }
}
