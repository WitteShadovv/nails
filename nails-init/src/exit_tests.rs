// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::tests_fake::{Fake, halts};
use std::time::Instant;

/// One of each reason, in the order of their numbers.
const ALL: [Why; 26] = [
    Why::Mount,
    Why::Cmdline,
    Why::Conf,
    Why::Module(7),
    Why::Names,
    Why::NoDisk,
    Why::TwoDisks,
    Why::Stray,
    Why::Claim,
    Why::ReadOnly,
    Why::Map,
    Why::Program,
    Why::Probe(3),
    Why::Baseline,
    Why::Root,
    Why::Binary,
    Why::Posture,
    Why::Switch,
    Why::Panic,
    Why::Storage,
    Why::Mismatch,
    Why::Clock,
    Why::Stale,
    Why::Kernel,
    Why::Zone,
    Why::Iommu,
];

/// Where `why` stands in [`ALL`]. The match lists every reason, so a new
/// one does not compile until it is listed here and in [`ALL`].
fn place(why: Why) -> usize {
    match why {
        Why::Mount => 0,
        Why::Cmdline => 1,
        Why::Conf => 2,
        Why::Module(_) => 3,
        Why::Names => 4,
        Why::NoDisk => 5,
        Why::TwoDisks => 6,
        Why::Stray => 7,
        Why::Claim => 8,
        Why::ReadOnly => 9,
        Why::Map => 10,
        Why::Program => 11,
        Why::Probe(_) => 12,
        Why::Baseline => 13,
        Why::Root => 14,
        Why::Binary => 15,
        Why::Posture => 16,
        Why::Switch => 17,
        Why::Panic => 18,
        Why::Storage => 19,
        Why::Mismatch => 20,
        Why::Clock => 21,
        Why::Stale => 22,
        Why::Kernel => 23,
        Why::Zone => 24,
        Why::Iommu => 25,
    }
}

#[test]
fn every_reason_is_listed_once_in_the_order_of_its_number() {
    assert_eq!(ALL.first().map(|why| why.number()), Some(1));
    for (at, why) in ALL.iter().enumerate() {
        assert_eq!(place(*why), at, "{why:?}");
        // The numbers rise, without a repeat; a gap is a number another
        // branch holds until it lands.
        if let Some(before) = at.checked_sub(1).and_then(|before| ALL.get(before)) {
            assert!(why.number() > before.number(), "{why:?}");
        }
    }
}

#[test]
fn every_reason_says_its_own_line_and_powers_off() {
    let mut lines = Vec::new();
    for why in ALL {
        let fake = Fake::new();
        let log = halts(&fake, || power_off(&fake, why));
        let mut want = vec![format!("say nails-init: stop {why}"), "sync".into(), "halt".into()];
        // The stops of the module load and the disk search, and no other.
        if [4, 5, 6, 7, 21].contains(&why.number()) {
            want.insert(1, "sleep 10000ms".into());
        }
        assert_eq!(log, want);
        lines.push(log[0].clone());
    }
    lines.sort();
    lines.dedup();
    assert_eq!(lines.len(), ALL.len(), "two reasons share a line");
}

/// A line may stand only where the configuration is gone with its keys and
/// nothing is mapped. The steps before the module load and after the disk
/// search give none of the reasons whose line does.
#[test]
fn no_step_but_the_module_load_and_the_disk_search_gives_a_stop_whose_line_stands() {
    let others = [
        include_str!("clock.rs"),
        include_str!("fence.rs"),
        include_str!("hook.rs"),
        include_str!("lib.rs"),
        include_str!("main.rs"),
        include_str!("mounts.rs"),
        include_str!("posture.rs"),
        include_str!("steps.rs"),
        include_str!("switch.rs"),
        include_str!("zone.rs"),
    ];
    for reason in ["Module", "Names", "NoDisk", "TwoDisks", "Mismatch"] {
        let given = format!("Why::{reason}");
        assert!(others.iter().all(|source| !source.contains(&given)), "{given}");
    }
}

#[test]
fn a_sync_that_never_returns_holds_the_power_off_for_the_wait_only() {
    let fake = Fake::stuck();
    let started = Instant::now();
    let log = halts(&fake, || power_off(&fake, Why::NoDisk));
    let took = started.elapsed();
    assert_eq!(log, ["say nails-init: stop 6", "sleep 10000ms", "sync", "halt"]);
    assert!(took >= SYNC_WAIT, "{took:?}");
    assert!(took < SYNC_WAIT + Duration::from_secs(2), "{took:?}");
}

#[test]
fn a_sync_that_returns_is_not_waited_for_longer() {
    let fake = Fake::new();
    let started = Instant::now();
    halts(&fake, || halt(&fake, SYNC_WAIT));
    assert!(started.elapsed() < SYNC_WAIT, "{:?}", started.elapsed());
}

/// The hook's sync gets its own, longer wait, which leaves most of the limit
/// to the power-off.
#[test]
fn the_wait_for_the_sync_is_the_callers() {
    let (fake, wait) = (Fake::stuck(), Duration::from_millis(100));
    let started = Instant::now();
    assert_eq!(halts(&fake, || halt(&fake, wait)), ["sync", "halt"]);
    let took = started.elapsed();
    assert!(took >= wait && took < SYNC_WAIT, "{took:?}");
    assert!(HOOK_SYNC_WAIT * 2 < limit::LIMIT);
}

/// A driver that hangs in its shutdown holds the power-off up for good: the
/// restart comes at the limit, whatever stopped nails-init.
#[test]
fn a_power_off_that_hangs_restarts_the_computer_at_the_limit() {
    let fake = Fake::hung();
    let log = halts(&fake, || power_off(&fake, Why::NoDisk));
    assert_eq!(log, ["say nails-init: stop 6", "sleep 10000ms", "sync", "halt", "restart"]);
}

#[test]
fn module_lines_and_self_test_rows_carry_their_own_number() {
    assert_eq!(Why::Module(12).to_string(), "4.12");
    assert_eq!(Why::Probe(3).to_string(), "13.3");
    assert_eq!(Why::Mount.to_string(), "1");
    assert_eq!(Why::Panic.to_string(), "19");
    assert_eq!(Why::Storage.to_string(), "20");
}

/// The variable that makes [`panic_child`] panic, in the child process
/// [`a_panic_powers_off_through_the_seam`] starts.
const CHILD: &str = "NAILS_INIT_PANIC_CHILD";

/// A panic with the hook installed. It runs only in the child process of
/// the next test, since the hook it installs serves the whole process and
/// the fake's halt ends it.
#[test]
fn panic_child() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let stuck = std::env::var_os(CHILD).is_some_and(|value| value == "stuck");
    let fake: &'static Fake = Box::leak(Box::new(Fake::exiting(stuck)));
    install_panic_hook(fake);
    panic!("a bug");
}

#[test]
fn a_panic_powers_off_through_the_seam_even_when_its_sync_never_returns() {
    for value in ["1", "stuck"] {
        let started = Instant::now();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "exit::tests::panic_child", "--nocapture", "--test-threads=1"])
            .env(CHILD, value)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{out:?}");
        assert!(stdout.contains("say nails-init: stop 19\nsync\nhalt\n"), "{stdout}");
        assert!(started.elapsed() < SYNC_WAIT + Duration::from_secs(20), "{value}");
    }
}

#[test]
fn every_power_off_clears_a_wake_alarm_the_session_set() {
    let fake = Fake::new();
    fake.put(crate::hook::KEPT_ALARM, "\n");
    fake.put(crate::hook::WAKEALARM, "1900000000\n");
    halts(&fake, || halt(&fake, SYNC_WAIT));
    let alarm = std::fs::read_to_string(crate::at(&fake, crate::hook::WAKEALARM)).unwrap();
    assert_eq!(alarm, "0");
}
