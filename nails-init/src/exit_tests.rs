// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::tests_fake::{Fake, halts};

/// One of each reason, in the order of their numbers.
const ALL: [Why; 19] = [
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
    }
}

#[test]
fn every_reason_is_listed_once_in_the_order_of_its_number() {
    for (at, why) in ALL.iter().enumerate() {
        assert_eq!(place(*why), at, "{why:?}");
        assert_eq!(usize::from(why.number()), at + 1, "{why:?}");
    }
}

#[test]
fn every_reason_says_its_own_line_and_powers_off() {
    let mut lines = Vec::new();
    for why in ALL {
        let fake = Fake::new();
        let log = halts(&fake, || power_off(&fake, why));
        assert_eq!(log, [format!("say nails-init: stop {why}"), "halt".to_string()]);
        lines.push(log[0].clone());
    }
    lines.sort();
    lines.dedup();
    assert_eq!(lines.len(), ALL.len(), "two reasons share a line");
}

#[test]
fn module_lines_and_self_test_rows_carry_their_own_number() {
    assert_eq!(Why::Module(12).to_string(), "4.12");
    assert_eq!(Why::Probe(3).to_string(), "13.3");
    assert_eq!(Why::Mount.to_string(), "1");
    assert_eq!(Why::Panic.to_string(), "19");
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
    let fake: &'static Fake = Box::leak(Box::new(Fake::exiting()));
    install_panic_hook(fake);
    panic!("a bug");
}

#[test]
fn a_panic_powers_off_through_the_seam() {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "exit::tests::panic_child", "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{out:?}");
    assert!(stdout.contains("say nails-init: stop 19\nhalt\n"), "{stdout}");
}
