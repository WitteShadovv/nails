// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The child processes the entry runs, each bounded by a deadline.
//!
//! Every tool runs by absolute path (one of a fixed list of system
//! locations), with a cleared environment, so a wedged PID 1 costs at most
//! the deadline, and in a mount namespace whose every mount is `noatime`, so
//! nothing it reads changes an access time
//! ([`crate::noatime::spawn_without_access_times`]).

use std::io::{ErrorKind, Read};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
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
/// killed, and left behind if it does not end then ([`reap`]). The child
/// ignores SIGTERM, SIGINT and SIGHUP: enqueueing a shutdown stops the unit
/// it runs in, and the call must outlive that stop.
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
                reap(&mut child);
                return Outcome::Unknown;
            }
        }
    }
}

/// Set SIGTERM, SIGINT and SIGHUP to ignored in the child. An ignored
/// disposition survives `exec`.
#[allow(unsafe_code)]
pub fn ignore_stop_signals(command: &mut Command) {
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
    /// It could not be started, did not exit 0, or its output may not be
    /// whole.
    Failed,
}

/// [`run_output`], telling a program that overran its budget from one that
/// failed.
pub fn run_output_within(
    program: &Path,
    args: &[&str],
    budget: Duration,
) -> Result<String, NoOutput> {
    match run_reading(program, args, budget)? {
        (status, text) if status.success() => Ok(text),
        _ => Err(NoOutput::Failed),
    }
}

/// Run `program args…` like [`run`] and return its standard output when it
/// exited in time, whatever its status: for a call such as `systemctl
/// is-active`, whose status says something other than whether it answered.
pub fn run_output_any_status(program: &Path, args: &[&str], budget: Duration) -> Option<String> {
    run_reading(program, args, budget)
        .ok()
        .map(|(_, text)| text)
}

/// How long the end of the output of a program that exited, and the end of
/// one that was killed, are waited for.
const GRACE: Duration = Duration::from_millis(100);
/// The pause between two looks at a running program.
const STEP: Duration = Duration::from_millis(5);
/// The most output a program may write: many times the longest list of units.
const OUTPUT_LIMIT: usize = 16 << 20;

/// Run `program args…` bounded by `budget`, and give its status and all of
/// its standard output. The output is whole or an error: a line that is
/// missing could turn a refusal into a pass. A program that overruns, or
/// writes more than [`OUTPUT_LIMIT`], is killed with every process it started
/// in its group.
fn run_reading(
    program: &Path,
    args: &[&str],
    budget: Duration,
) -> Result<(ExitStatus, String), NoOutput> {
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
        .current_dir("/")
        .process_group(0);
    ignore_stop_signals(&mut command);
    crate::noatime::spawn_without_access_times(&mut command);
    let deadline = Instant::now() + budget;
    let mut child = command.spawn().map_err(|_| NoOutput::Failed)?;
    let read = read_until(&mut child, deadline);
    // Never after its exit was seen: the group is no longer its own then.
    if matches!(child.try_wait(), Ok(None)) {
        kill_group(&mut child);
    }
    let (status, bytes) = read?;
    let text = String::from_utf8(bytes).map_err(|_| NoOutput::Failed)?;
    Ok((status, text))
}

/// Read what `child` writes until it has exited and its output has ended, by
/// `deadline`. A process it left behind can hold the output open for as long
/// as it likes, so that end is waited for [`GRACE`] only. No thread reads:
/// one that blocks could not be ended.
fn read_until(child: &mut Child, deadline: Instant) -> Result<(ExitStatus, Vec<u8>), NoOutput> {
    let failed = |_: std::io::Error| NoOutput::Failed;
    let mut pipe = child.stdout.take();
    if let Some(pipe) = &pipe {
        rustix::fs::fcntl_setfl(pipe, rustix::fs::OFlags::NONBLOCK)
            .map_err(|e| failed(e.into()))?;
    }
    let (mut bytes, mut chunk) = (Vec::new(), vec![0; 1 << 16]);
    let mut exited = None;
    loop {
        // Before the read, which then sees all that the program wrote.
        if exited.is_none() {
            let status = child.try_wait().map_err(failed)?;
            exited = status.map(|status| (status, Instant::now() + GRACE));
        }
        let mut more = false;
        if let Some(open) = &mut pipe {
            match open.read(&mut chunk) {
                Ok(0) => pipe = None,
                Ok(n) if n > OUTPUT_LIMIT - bytes.len() => return Err(NoOutput::Failed),
                Ok(n) => {
                    bytes.extend_from_slice(&chunk[..n]);
                    more = true;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => more = true,
                Err(e) => return Err(failed(e)),
            }
        }
        match exited {
            Some((status, _)) if pipe.is_none() => return Ok((status, bytes)),
            // Not while there is more to read, up to the deadline: a stall of
            // this process alone is no output held open.
            Some((_, end)) if Instant::now() >= if more { end.max(deadline) } else { end } => {
                return Err(NoOutput::Failed);
            }
            None if Instant::now() >= deadline => return Err(NoOutput::Overran),
            _ if more => {}
            _ => std::thread::sleep(STEP),
        }
    }
}

/// Kill `child`, which still runs, with its process group, and [`reap`] it.
fn kill_group(child: &mut Child) {
    use rustix::process::{Pid, Signal, kill_process_group};
    let _ = kill_process_group(Pid::from_child(child), Signal::KILL);
    reap(child);
}

/// Wait [`GRACE`] for the end of `child`, which was killed. One stuck in the
/// kernel is left behind: a wait without an end would hang with it.
fn reap(child: &mut Child) {
    let end = Instant::now() + GRACE;
    while matches!(child.try_wait(), Ok(None)) && Instant::now() < end {
        std::thread::sleep(STEP);
    }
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

    /// A failed run's text is never taken for an answer, and an overrun is
    /// told from a failure; only the run of any status keeps the text.
    #[test]
    fn a_tools_output_is_kept_with_how_its_run_ended() {
        let sh = find(None, "sh").expect("a shell");
        let short = Duration::from_millis(100);
        let within = |script, budget| run_output_within(&sh, &["-c", script], budget);
        assert_eq!(within("echo yes", TOOL_BUDGET), Ok("yes\n".to_string()));
        assert_eq!(
            within("echo no; exit 3", TOOL_BUDGET),
            Err(NoOutput::Failed)
        );
        assert_eq!(within("exec sleep 5", short), Err(NoOutput::Overran));
        let any = |script, budget| run_output_any_status(&sh, &["-c", script], budget);
        let degraded = any("echo degraded; exit 3", TOOL_BUDGET);
        assert_eq!(degraded.as_deref(), Some("degraded\n"));
        assert_eq!(any("exec sleep 5", short), None);
        let missing = Path::new("/nonexistent/tool");
        assert_eq!(run_output_any_status(missing, &[], short), None);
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

    /// A child that does not end, as one stuck in the kernel after the kill,
    /// is given up after the wait. This one was not killed.
    #[test]
    fn the_wait_for_a_killed_child_ends_when_the_child_does_not() {
        let sh = find(None, "sh").expect("a shell");
        let script = ["-c", "exec sleep 6"];
        let mut child = Command::new(sh).args(script).spawn().expect("a child");
        let start = Instant::now();
        reap(&mut child);
        assert!(start.elapsed() >= GRACE);
        assert!(start.elapsed() < Duration::from_secs(3));
        assert!(matches!(child.try_wait(), Ok(None)));
        child.kill().and_then(|()| child.wait()).expect("its end");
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

    /// Run `script` with `budget`: its answer, which must come long before
    /// the six seconds its leftovers take, and the process id it wrote to `$0`.
    fn timed(script: &str, budget: Duration) -> (Result<String, NoOutput>, Option<String>) {
        let sh = find(None, "sh").expect("a shell");
        let dir = tempfile::tempdir().expect("a directory");
        let left = dir.path().join("pid");
        let start = Instant::now();
        let name = left.to_str().expect("text");
        let answer = run_output_within(&sh, &["-c", script, name], budget);
        assert!(start.elapsed() < Duration::from_secs(3), "{script}");
        (answer, std::fs::read_to_string(&left).ok())
    }

    /// Whether the process `pid` still runs: not one that is gone or dead.
    fn runs(pid: &str) -> bool {
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid.trim()));
        stat.is_ok_and(|stat| !stat.contains(") Z"))
    }

    const SHORT: Duration = Duration::from_millis(300);

    /// A process the program started holds the output open: the budget holds
    /// all the same, and that process is killed too.
    #[test]
    fn a_tool_that_overruns_is_killed_with_what_it_started() {
        let (answer, left) = timed("sleep 6 & echo $! > \"$0\"; sleep 6", SHORT);
        assert_eq!(answer, Err(NoOutput::Overran));
        let left = left.expect("a process id");
        let end = Instant::now() + Duration::from_secs(2);
        while runs(&left) && Instant::now() < end {
            std::thread::sleep(STEP);
        }
        assert!(!runs(&left));
        // Output without an end, and one that ended long before the program.
        for script in ["while :; do echo x; done", "exec >&-; sleep 6"] {
            assert_eq!(timed(script, SHORT).0, Err(NoOutput::Overran), "{script}");
        }
    }

    /// After a normal exit, too, the output is not waited for without end.
    /// What was read is no answer, since more could follow, and the process
    /// that holds the output, a service perhaps, lives on.
    #[test]
    fn an_output_held_open_after_the_exit_is_no_answer() {
        let script = "echo part; sleep 6 & echo $! > \"$0\"; exit 0";
        let (answer, left) = timed(script, TOOL_BUDGET);
        assert_eq!(answer, Err(NoOutput::Failed));
        let left = left.expect("a process id");
        assert!(runs(&left));
        let pid = rustix::process::Pid::from_raw(left.trim().parse().expect("a number"));
        let _ = rustix::process::kill_process(pid.expect("a pid"), rustix::process::Signal::KILL);
        // One that keeps writing holds it no longer than the budget, and ends
        // once nobody reads.
        let (answer, _) = timed("while :; do echo x; done & exit 0", SHORT);
        assert_eq!(answer, Err(NoOutput::Failed));
    }

    /// What ends shortly after the exit is still waited for. A busy computer
    /// may miss the time, so one of a few tries is enough.
    #[test]
    fn an_output_that_ends_right_after_the_exit_is_whole() {
        let late = || timed("(sleep 0.05; echo late) & exit 0", TOOL_BUDGET).0;
        assert!((0..20).any(|_| late() == Ok("late\n".to_string())));
    }

    /// The killed program's end is collected as soon as it comes: no dead
    /// process stays behind, and the wait for one is not used up. One of a
    /// few tries is enough, as above.
    #[test]
    fn a_tool_that_overruns_leaves_no_dead_process() {
        let collected = || {
            let start = Instant::now();
            let (answer, pid) = timed("echo $$ > \"$0\"; exec sleep 6", SHORT);
            let soon = start.elapsed() < SHORT + GRACE;
            assert_eq!(answer, Err(NoOutput::Overran));
            soon && pid.is_some_and(|pid| !Path::new("/proc").join(pid.trim()).exists())
        };
        assert!((0..10).any(|_| collected()));
    }

    #[test]
    fn an_output_beyond_the_limit_is_no_answer() {
        let zeros = |len| timed(&format!("head -c {len} /dev/zero"), TOOL_BUDGET).0;
        assert_eq!(zeros(OUTPUT_LIMIT).map(|text| text.len()), Ok(OUTPUT_LIMIT));
        assert_eq!(zeros(OUTPUT_LIMIT + 1), Err(NoOutput::Failed));
        // One without an end is not read up to the budget.
        let endless = timed("exec cat /dev/zero", Duration::from_secs(60)).0;
        assert_eq!(endless, Err(NoOutput::Failed));
    }

    #[test]
    fn a_large_output_is_whole_and_one_that_is_no_text_is_no_answer() {
        let line = "0123456789".repeat(10);
        let script =
            format!("i=0; while [ $i -lt 20000 ]; do echo {line}; i=$((i+1)); done; echo end");
        let text = timed(&script, TOOL_BUDGET).0.expect("the output");
        assert_eq!(text.len(), 20_000 * 101 + 4);
        assert!(text.ends_with("\nend\n"));
        let no_text = timed("printf 'a.service\\n\\377'", TOOL_BUDGET).0;
        assert_eq!(no_text, Err(NoOutput::Failed));
    }
}
