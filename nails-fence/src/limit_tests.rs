// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! No test here calls [`start`]: as root it opens the real trigger.

use super::*;
use crate::sys::ignore_signals;
use rustix::process::{Signal, getpid, kill_process};
use std::time::Instant;

const SHORT: Duration = Duration::from_millis(50);
const LONG: Duration = Duration::from_secs(3600);

#[test]
fn the_restart_comes_once_the_limit_has_passed() {
    let (restarted, restarts) = mpsc::channel();
    let started = Instant::now();
    let _limited = after(SHORT, Box::new(move || restarted.send(()).unwrap()));
    restarts.recv_timeout(Duration::from_secs(20)).expect("no restart");
    assert!(started.elapsed() >= SHORT);
}

/// The thread ends without the restart, which drops the job unrun.
#[test]
fn a_power_off_that_returned_restarts_nothing() {
    let (restarted, restarts) = mpsc::channel::<()>();
    drop(after(LONG, Box::new(move || restarted.send(()).unwrap())));
    let ended = restarts.recv_timeout(Duration::from_secs(20));
    assert_eq!(ended, Err(mpsc::RecvTimeoutError::Disconnected));
}

#[test]
fn jobs_are_waited_for_together_and_no_longer_than_they_take() {
    let (ran, runs) = mpsc::channel();
    let job = |ran: mpsc::Sender<()>| -> Job { Box::new(move || ran.send(()).unwrap()) };
    let started = Instant::now();
    at_most(LONG, vec![job(ran.clone()), job(ran)]);
    assert_eq!(runs.iter().count(), 2);
    at_most(LONG, Vec::new());
    assert!(started.elapsed() < Duration::from_secs(20));
}

#[test]
fn a_job_that_never_returns_is_left_after_the_wait() {
    let stuck = || -> Job { Box::new(|| thread::sleep(LONG)) };
    let started = Instant::now();
    at_most(SHORT, vec![stuck(), stuck()]);
    let took = started.elapsed();
    assert!(took >= SHORT && took < Duration::from_secs(20), "{took:?}");
}

/// The waits of a common computer fit: the ten seconds of the hook's sync,
/// the kernel's five for its helper programs (`RUNNING_HELPERS_TIMEOUT`) and
/// the ten that an NVMe drive often asks for. A drive that asks for 60, or
/// many hard disks that stop in turn, do not ([`LIMIT`]).
#[test]
fn the_limit_leaves_room_for_the_waits_of_a_common_power_off() {
    assert!(LIMIT > Duration::from_secs(10 + 5 + 10));
}

/// What makes the ignored test below do its part, in a child of this one.
const CHILD: &str = "NAILS_FENCE_TEST_CHILD";
const SURVIVED: &str = "no signal ended it";

#[test]
fn no_signal_that_can_be_ignored_ends_the_process() {
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "limit::tests::a_child_takes_every_signal"])
        .args(["--ignored", "--nocapture"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&child.stdout);
    assert!(child.status.success() && said.contains(SURVIVED), "{child:?}");
}

/// Two more threads run, as the limit's does: a signal goes to any of them.
#[test]
#[ignore = "run in a child by the test above"]
fn a_child_takes_every_signal() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let _limited = after(LONG, Box::new(|| {}));
    ignore_signals();
    let kept = [Signal::KILL, Signal::STOP];
    for signal in (1..=31).filter_map(Signal::from_named_raw) {
        if !kept.contains(&signal) {
            kill_process(getpid(), signal).unwrap();
        }
    }
    thread::sleep(SHORT);
    println!("{SURVIVED}");
}
