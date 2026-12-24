// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The child processes the entry runs, each bounded by a deadline.
//!
//! Every tool runs by absolute path (one of a fixed list of system
//! locations), with a cleared environment, so a wedged PID 1 costs at most
//! the deadline, and in a mount namespace whose every mount is `noatime`, so
//! nothing it reads changes an access time
//! ([`crate::noatime::spawn_without_access_times`]).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How long one call that waits for no queued job and not for udev may take.
pub const TOOL_BUDGET: Duration = Duration::from_secs(3);

/// System locations searched for a tool.
const SYSTEM_BIN_DIRS: &[&str] = &[
    "/run/current-system/sw/bin",
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
];

/// `recorded` when it exists, else `name` in the first system directory that
/// has it. The links on the way (on NixOS each tool is one into the store)
/// take no access time: the lookup keeps one copy of the mounts for itself
/// ([`crate::decoy::quiet`]), and finds nothing for root where the kernel
/// refuses one.
pub fn find(recorded: Option<&Path>, name: &str) -> Option<PathBuf> {
    let _quiet = crate::decoy::quiet().ok()?;
    if let Some(path) = recorded
        && crate::nomount::is_file(path)
    {
        return Some(path.to_path_buf());
    }
    SYSTEM_BIN_DIRS
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|p| crate::nomount::is_file(p))
}

/// How a bounded tool call ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// It exited 0 in time.
    Done,
    /// It could not start, or it exited non-zero: the work was not done.
    Refused,
    /// It died by a signal or overran its deadline: whether the work was done
    /// is unknown.
    Unknown,
}

/// Run `program args…` and wait at most `budget`; a child that overruns is
/// killed. The child ignores SIGTERM, SIGINT and SIGHUP: enqueueing a
/// shutdown stops the unit it runs in, and the call must outlive that stop.
pub fn run(program: &Path, args: &[&str], budget: Duration) -> Outcome {
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("PATH", SYSTEM_BIN_DIRS.join(":"))
        .env("LC_ALL", "C")
        .env("SYSTEMD_PAGER", "")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .current_dir("/");
    ignore_stop_signals(&mut command);
    crate::noatime::spawn_without_access_times(&mut command);
    let Ok(mut child) = command.spawn() else {
        return Outcome::Refused;
    };
    let deadline = Instant::now() + budget;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Outcome::Done,
            Ok(Some(status)) if status.code().is_some() => return Outcome::Refused,
            Ok(Some(_)) => return Outcome::Unknown,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Outcome::Unknown;
            }
        }
    }
}

/// Set SIGTERM, SIGINT and SIGHUP to ignored in the child. An ignored
/// disposition survives `exec`.
#[allow(unsafe_code)]
pub fn ignore_stop_signals(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the closure only calls `signal(2)`, which is async-signal-safe,
    // with constant arguments. It allocates nothing and touches no shared
    // state, so it is safe to run between fork and exec.
    unsafe {
        command.pre_exec(|| {
            for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
                libc::signal(sig, libc::SIG_IGN);
            }
            Ok(())
        });
    }
}

/// Run `program args…` like [`run`] and return its standard output when it
/// exited 0 in time.
pub fn run_output(program: &Path, args: &[&str], budget: Duration) -> Option<String> {
    run_output_within(program, args, budget).ok()
}

/// Why [`run_output_within`] has no output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoOutput {
    /// The program overran its budget and was killed.
    Overran,
    /// It could not be started, or did not exit 0.
    Failed,
}

/// [`run_output`], telling a program that overran its budget from one that
/// failed.
pub fn run_output_within(
    program: &Path,
    args: &[&str],
    budget: Duration,
) -> Result<String, NoOutput> {
    match run_reading(program, args, budget) {
        (Ran::Exited(status), text) if status.success() => Ok(text),
        (Ran::Overran, _) => Err(NoOutput::Overran),
        _ => Err(NoOutput::Failed),
    }
}

/// Run `program args…` like [`run`] and return its standard output when it
/// exited in time, whatever its status: for a call such as `systemctl
/// is-active`, whose status says something other than whether it answered.
pub fn run_output_any_status(program: &Path, args: &[&str], budget: Duration) -> Option<String> {
    match run_reading(program, args, budget) {
        (Ran::Exited(_), text) => Some(text),
        _ => None,
    }
}

/// How a run of [`run_reading`] ended.
enum Ran {
    /// The program could not be started.
    NotStarted,
    /// It overran its budget and was killed.
    Overran,
    /// It exited, with this status.
    Exited(std::process::ExitStatus),
}

/// Run `program args…` bounded by `budget`, keeping its standard output.
fn run_reading(program: &Path, args: &[&str], budget: Duration) -> (Ran, String) {
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("PATH", SYSTEM_BIN_DIRS.join(":"))
        .env("LC_ALL", "C")
        .env("SYSTEMD_PAGER", "")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .current_dir("/");
    ignore_stop_signals(&mut command);
    crate::noatime::spawn_without_access_times(&mut command);
    let Ok(mut child) = command.spawn() else {
        return (Ran::NotStarted, String::new());
    };
    let pipe = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        if let Some(mut pipe) = pipe {
            let _ = std::io::Read::read_to_string(&mut pipe, &mut text);
        }
        text
    });
    let deadline = Instant::now() + budget;
    let ran = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ran::Exited(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break Ran::Overran;
            }
        }
    };
    (ran, reader.join().unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tool_that_exits_zero_in_time_succeeds_and_a_slow_one_is_killed() {
        let sh = find(None, "sh").expect("a shell");
        assert_eq!(run(&sh, &["-c", "exit 0"], TOOL_BUDGET), Outcome::Done);
        assert_eq!(run(&sh, &["-c", "exit 3"], TOOL_BUDGET), Outcome::Refused);
        let start = Instant::now();
        assert_eq!(
            run(&sh, &["-c", "sleep 5"], Duration::from_millis(100)),
            Outcome::Unknown
        );
        assert!(start.elapsed() < Duration::from_secs(3));
        assert_eq!(
            run(Path::new("/nonexistent/tool"), &[], TOOL_BUDGET),
            Outcome::Refused
        );
    }

    #[test]
    fn a_tool_killed_by_a_signal_has_an_unknown_outcome_and_ignores_sigterm() {
        let sh = find(None, "sh").expect("a shell");
        assert_eq!(run(&sh, &["-c", "exit 1"], TOOL_BUDGET), Outcome::Refused);
        assert_eq!(
            run(&sh, &["-c", "kill -KILL $$"], TOOL_BUDGET),
            Outcome::Unknown
        );
        assert_eq!(
            run(
                &sh,
                &["-c", "kill -TERM $$; kill -HUP $$; kill -INT $$; exit 0"],
                TOOL_BUDGET
            ),
            Outcome::Done
        );
        assert_eq!(
            run(&sh, &["-c", "sleep 5"], Duration::from_millis(100)),
            Outcome::Unknown
        );
    }

    #[test]
    fn a_recorded_tool_wins_and_a_missing_one_falls_back_to_the_system() {
        let dir = tempfile::tempdir().unwrap();
        let recorded = dir.path().join("systemctl");
        std::fs::write(&recorded, "").unwrap();
        assert_eq!(find(Some(&recorded), "systemctl"), Some(recorded.clone()));
        std::fs::remove_file(&recorded).unwrap();
        assert_ne!(find(Some(&recorded), "sh"), Some(recorded));
        assert_eq!(find(None, "no-such-tool-anywhere"), None);
    }
}
