// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::path::{Path, PathBuf};

/// Where the child test finds its fake Nix.
const DIR: &str = "NAILS_KEXEC_TEST_NIX_DIR";

/// A fake Nix in `dir` that starts a grandchild, which would outlive it,
/// writes both pids, and waits; `trap` is a line run first.
fn fake(dir: &Path, trap: &str) -> PathBuf {
    let body = format!(
        "{trap}\nsleep 1000 &\necho $! > {d}/grandchild\necho $$ > {d}/nix\nwait\n",
        d = dir.display()
    );
    crate::tests_child::tool(dir, "nix", &body)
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
    let left = !gone(grandchild);
    end(grandchild);
    assert!(!left, "the grandchild outlived SIGKILL");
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
    let output = init.wait_with_output().unwrap();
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
