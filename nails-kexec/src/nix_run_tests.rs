// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::path::{Path, PathBuf};

/// Where the child test finds its fake Nix.
const DIR: &str = "NAILS_KEXEC_TEST_NIX_DIR";

/// How many seconds a fake Nix and its grandchild live by themselves: a
/// test whose stop does not work fails then instead of hanging.
const LIFE: u32 = 20;

/// How long a test waits for a run, or for its child, to end. A mutant that
/// never ends the run fails the test in this time, well inside
/// cargo-mutants' own timeout, instead of hanging every test that runs Nix.
const BOUND: Duration = Duration::from_secs(40);

/// Whether a run of this test program waited longer than [`BOUND`].
static OVERRUN: AtomicBool = AtomicBool::new(false);

/// Fail the test whose run has waited since `begun` for longer than
/// [`BOUND`], and from then on every run at once, so that a test which runs
/// Nix again after a failed run does not wait out the bound once more:
/// [`started`]'s wait calls it under test alone.
pub(super) fn within_bound(begun: Instant) {
    if begun.elapsed() >= BOUND {
        OVERRUN.store(true, Ordering::SeqCst);
    }
    assert!(!OVERRUN.load(Ordering::SeqCst), "a run of nix did not end in time");
}

/// A fake Nix in `dir` that starts a grandchild in its group, which would
/// outlive it, writes both pids, and ends by itself after [`LIFE`]. `trap`
/// is a line run first, `grandchild` the grandchild's command.
fn fake_with(dir: &Path, trap: &str, grandchild: &str) -> PathBuf {
    let body = format!(
        "{trap}\n{grandchild} &\necho $! > {d}/grandchild\necho $$ > {d}/nix\nsleep {LIFE}\n",
        d = dir.display()
    );
    crate::tests_child::tool(dir, "nix", &body)
}

/// [`fake_with`] with a grandchild that keeps no output open.
fn fake(dir: &Path, trap: &str) -> PathBuf {
    fake_with(dir, trap, &format!("sleep {LIFE} > /dev/null"))
}

/// The pid written to `name` in `dir`, once it is there.
fn pid(dir: &Path, name: &str) -> i32 {
    let path = dir.join(name);
    for _ in 0..500 {
        if let Ok(text) = std::fs::read_to_string(&path)
            && let Ok(pid) = text.trim().parse()
        {
            return pid;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("no {name} pid");
}

/// Whether `pid` is gone, or a zombie no one reaps yet, within five seconds.
fn gone(pid: i32) -> bool {
    for _ in 0..500 {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => return true,
            Ok(stat)
                if stat
                    .rsplit(')')
                    .next()
                    .is_some_and(|rest| rest.trim_start().starts_with('Z')) =>
            {
                return true;
            }
            Ok(_) => std::thread::sleep(Duration::from_millis(10)),
        }
    }
    false
}

fn end(pid: i32) {
    if let Some(pid) = rustix::process::Pid::from_raw(pid) {
        let _ended = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
    }
}

#[test]
fn nix_runs_to_its_output_and_a_failure_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let ok = crate::tests_child::tool(dir.path(), "ok", "echo /nix/store/x");
    assert_eq!(run(Command::new(ok), &Stop::default()), Ended::Done("/nix/store/x\n".into()));
    let bad = crate::tests_child::tool(dir.path(), "bad", "exit 3");
    let Ended::Failed(why) = run(Command::new(bad), &Stop::default()) else { panic!() };
    assert!(why.contains("exit status: 3"), "{why}");
    let missing = Command::new(dir.path().join("missing"));
    let Ended::Failed(why) = run(missing, &Stop::default()) else { panic!() };
    assert!(why.contains("cannot start nix"), "{why}");
}

#[test]
fn a_stop_ends_nix_and_its_whole_group() {
    let dir = tempfile::tempdir().unwrap();
    let nix = fake(dir.path(), "");
    let stop = Stop::default();
    let setter = stop.clone();
    let path = dir.path().to_path_buf();
    let thread = std::thread::spawn(move || {
        let pids = (pid(&path, "nix"), pid(&path, "grandchild"));
        setter.set();
        pids
    });
    assert_eq!(run_with(Command::new(nix), &stop, GRACE), Ended::Stopped);
    let (nix, grandchild) = thread.join().unwrap();
    assert!(gone(nix), "nix outlived the stop");
    let left = !gone(grandchild);
    end(grandchild);
    assert!(!left, "the grandchild outlived the stop");
}

#[test]
fn a_group_that_ignores_sigterm_gets_sigkill_after_the_grace() {
    let dir = tempfile::tempdir().unwrap();
    let nix = fake(dir.path(), "trap '' TERM");
    let stop = Stop::default();
    let setter = stop.clone();
    let path = dir.path().to_path_buf();
    // Set once the trap is in place, which the pid files follow.
    let thread = std::thread::spawn(move || {
        let grandchild = pid(&path, "grandchild");
        pid(&path, "nix");
        setter.set();
        (Instant::now(), grandchild)
    });
    assert_eq!(run_with(Command::new(nix), &stop, Duration::from_millis(300)), Ended::Stopped);
    let (set, grandchild) = thread.join().unwrap();
    assert!(set.elapsed() >= Duration::from_millis(300), "ended before the grace");
    // The fake ends by itself after LIFE: well before that, SIGKILL ended it.
    assert!(set.elapsed() < Duration::from_secs(10), "no SIGKILL after the grace");
    let left = !gone(grandchild);
    end(grandchild);
    assert!(!left, "the grandchild outlived SIGKILL");
}

/// The output of `init` once it ended, killed if it outlives [`BOUND`].
fn output(mut init: std::process::Child) -> std::process::Output {
    let started = Instant::now();
    while init.try_wait().unwrap().is_none() {
        if started.elapsed() > BOUND {
            let _killed = init.kill();
            let output = init.wait_with_output();
            panic!("the child did not end in time: {output:?}");
        }
        std::thread::sleep(TICK);
    }
    init.wait_with_output().unwrap()
}

/// This test program, started again to run the ignored test `name` alone,
/// with its fake Nix in `dir`.
fn child(name: &str, dir: &Path) -> std::process::Child {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--ignored", "--test-threads=1", "--nocapture"])
        .env("NAILS_KEXEC_TEST_CHILD", "1")
        .env(DIR, dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

#[test]
fn a_sigterm_to_init_alone_ends_nix_and_its_grandchild() {
    let dir = tempfile::tempdir().unwrap();
    fake(dir.path(), "");
    let init = child("nix_run::tests::child_runs_nix", dir.path());
    let (nix, grandchild) = (pid(dir.path(), "nix"), pid(dir.path(), "grandchild"));
    let init_pid = rustix::process::Pid::from_child(&init);
    rustix::process::kill_process(init_pid, rustix::process::Signal::TERM).unwrap();
    let output = output(init);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ended: Stopped"), "{output:?}");
    assert!(gone(nix), "nix outlived init");
    let left = !gone(grandchild);
    end(grandchild);
    assert!(!left, "the grandchild outlived init");
}

#[test]
fn nix_gets_sigterm_when_init_is_killed() {
    let dir = tempfile::tempdir().unwrap();
    fake(dir.path(), "");
    let mut init = child("nix_run::tests::child_runs_nix", dir.path());
    let (nix, grandchild) = (pid(dir.path(), "nix"), pid(dir.path(), "grandchild"));
    init.kill().unwrap();
    init.wait().unwrap();
    let left = !gone(nix);
    // Only Nix gets the parent's death signal; its own children are Nix's.
    end(grandchild);
    end(nix);
    assert!(!left, "nix outlived a killed init");
}

#[test]
#[ignore = "the signal tests run it in a child"]
fn child_runs_nix() {
    if crate::tests_child::is_child() {
        let dir = PathBuf::from(std::env::var_os(DIR).unwrap());
        let stop = Stop::install().unwrap();
        let ended = run(Command::new(dir.join("nix")), &stop);
        println!("ended: {ended:?}");
    }
}

#[test]
fn a_group_member_that_ignores_sigterm_ends_when_nix_ends_first() {
    let dir = tempfile::tempdir().unwrap();
    let nix = fake_with(dir.path(), "", &format!("(trap '' TERM; sleep {LIFE}) > /dev/null"));
    let stop = Stop::default();
    let setter = stop.clone();
    let path = dir.path().to_path_buf();
    let thread = std::thread::spawn(move || {
        let pids = (pid(&path, "nix"), pid(&path, "grandchild"));
        setter.set();
        pids
    });
    assert_eq!(run_with(Command::new(nix), &stop, GRACE), Ended::Stopped);
    let (nix, grandchild) = thread.join().unwrap();
    assert!(gone(nix));
    let left = !gone(grandchild);
    end(grandchild);
    assert!(!left, "a member that ignores SIGTERM outlived the stop");
}

#[test]
fn a_member_holding_the_output_after_nix_ended_does_not_keep_the_stop_out() {
    let dir = tempfile::tempdir().unwrap();
    let body = format!(
        "sleep {LIFE} &\necho $! > {d}/grandchild\necho /nix/store/x\nexit 0\n",
        d = dir.path().display()
    );
    let nix = crate::tests_child::tool(dir.path(), "nix", &body);
    let stop = Stop::default();
    let setter = stop.clone();
    let path = dir.path().to_path_buf();
    let thread = std::thread::spawn(move || {
        let grandchild = pid(&path, "grandchild");
        std::thread::sleep(Duration::from_millis(300));
        setter.set();
        grandchild
    });
    let started = Instant::now();
    assert_eq!(run_with(Command::new(nix), &stop, GRACE), Ended::Stopped);
    assert!(started.elapsed() < Duration::from_secs(5));
    let grandchild = thread.join().unwrap();
    let left = !gone(grandchild);
    end(grandchild);
    assert!(!left, "the member holding the output outlived the stop");
}

#[test]
fn a_stop_before_nix_starts_starts_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let nix = fake(dir.path(), "");
    let stop = Stop::default();
    stop.set();
    assert_eq!(run(Command::new(nix), &stop), Ended::Stopped);
    assert!(std::fs::read_to_string(dir.path().join("grandchild")).is_err());
}

#[test]
fn outside_a_run_a_signal_ends_init_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let init = child("nix_run::tests::child_waits_outside_a_run", dir.path());
    pid(dir.path(), "ready");
    let init_pid = rustix::process::Pid::from_child(&init);
    rustix::process::kill_process(init_pid, rustix::process::Signal::TERM).unwrap();
    let output = output(init);
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(output.status.signal(), Some(15), "{output:?}");
}

#[test]
#[ignore = "outside_a_run_a_signal_ends_init_at_once runs it in a child"]
fn child_waits_outside_a_run() {
    if crate::tests_child::is_child() {
        let dir = PathBuf::from(std::env::var_os(DIR).unwrap());
        let _stop = Stop::install().unwrap();
        std::fs::write(dir.join("ready"), std::process::id().to_string()).unwrap();
        std::thread::sleep(Duration::from_secs(LIFE.into()));
        println!("still running");
    }
}

/// A SIGTERM after the death signal is set and before exec ends the child,
/// though it still holds the parent's handlers there.
#[test]
fn a_sigterm_between_the_death_signal_and_exec_ends_nix() {
    let dir = tempfile::tempdir().unwrap();
    let output = output(child("nix_run::tests::child_raises_before_exec", dir.path()));
    assert!(String::from_utf8_lossy(&output.stdout).contains("signal: Some(15)"), "{output:?}");
}

#[test]
#[ignore = "a_sigterm_between_the_death_signal_and_exec_ends_nix runs it in a child"]
fn child_raises_before_exec() {
    if crate::tests_child::is_child() {
        use std::os::unix::process::{CommandExt, ExitStatusExt};
        let _stop = Stop::install().unwrap();
        let mut command = Command::new("true");
        own_group(&mut command);
        // SAFETY: raise(3) is async-signal-safe.
        unsafe {
            command.pre_exec(|| {
                libc::raise(libc::SIGTERM);
                Ok(())
            });
        }
        let status = command.status();
        println!("signal: {:?}", status.ok().and_then(|status| status.signal()));
    }
}
