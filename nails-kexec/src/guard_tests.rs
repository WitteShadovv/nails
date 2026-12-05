// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use nails_enter::guard::{ARM_WITHIN, Act, decide};
use std::time::Duration;

fn never() -> Option<bool> {
    panic!("logind is asked only while systemd is not stopping and no SIGTERM came")
}

#[test]
fn a_stopping_system_is_a_shutdown_under_way_whatever_else_came() {
    for term in [false, true] {
        assert_eq!(seen(term, Some("stopping\n"), never), Seen::Preparing(true));
    }
}

#[test]
fn otherwise_a_sigterm_counts_then_logind() {
    assert_eq!(seen(true, Some("running\n"), never), Seen::Term);
    assert_eq!(seen(true, None, never), Seen::Term);
    assert_eq!(seen(false, Some("degraded"), || Some(true)), Seen::Preparing(true));
    assert_eq!(seen(false, Some("running"), || Some(false)), Seen::Preparing(false));
    assert_eq!(seen(false, None, || None), Seen::NoAnswer);
}

/// The race the flow cell met: the reboot asked, logind stopped before the
/// guard looked, then the session's SIGTERM. The guard arms on systemd's
/// state and never unloads, however late it looks.
#[test]
fn a_shutdown_that_stops_logind_before_the_first_look_keeps_the_image() {
    let early = Duration::from_millis(300);
    let (armed, act) = decide(false, early, seen(false, Some("stopping"), || None));
    assert_eq!((armed, act), (true, Act::Wait));
    let (armed, act) = decide(armed, early, seen(true, Some("stopping"), never));
    assert_eq!((armed, act), (true, Act::Wait));
    let late = ARM_WITHIN + Duration::from_secs(5);
    assert_eq!(decide(armed, late, seen(true, Some("stopping"), never)), (true, Act::Wait));
    // Read alone, logind's silence and the SIGTERM would have unloaded.
    assert_eq!(decide(false, late, Seen::NoAnswer), (false, Act::Unload));
    assert_eq!(decide(false, early, Seen::Term), (false, Act::Unload));
}

#[test]
fn before_the_shutdown_a_sigterm_or_no_arming_unloads() {
    assert_eq!(decide(false, Duration::ZERO, seen(true, Some("running"), never)).1, Act::Unload);
    let late = ARM_WITHIN;
    assert_eq!(decide(false, late, seen(false, Some("running"), || Some(false))).1, Act::Unload);
}
