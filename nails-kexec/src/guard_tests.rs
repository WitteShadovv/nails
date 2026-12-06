// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use nails_enter::guard::{ARM_WITHIN, Act, POLL, decide, watch};
use std::cell::Cell;
use std::time::Duration;

fn never() -> Option<bool> {
    panic!("logind is asked only while systemd is not stopping and no SIGTERM came")
}

#[test]
fn a_stopping_system_is_a_shutdown_under_way_whatever_logind_answers() {
    assert_eq!(seen(false, Some("stopping\n"), never), Seen::Preparing(true));
    assert_eq!(seen(true, Some("stopping\n"), never), Seen::TermWhileStopping);
    assert_eq!(seen(true, Some("  stopping  "), never), Seen::TermWhileStopping);
}

#[test]
fn otherwise_a_sigterm_counts_then_logind() {
    assert_eq!(seen(true, Some("running\n"), never), Seen::Term);
    assert_eq!(seen(true, Some("stoppingx"), never), Seen::Term);
    assert_eq!(seen(true, None, never), Seen::Term);
    assert_eq!(seen(false, Some("degraded"), || Some(true)), Seen::Preparing(true));
    assert_eq!(seen(false, Some("running"), || Some(false)), Seen::Preparing(false));
    assert_eq!(seen(false, None, || None), Seen::NoAnswer);
}

/// What one look finds: a SIGTERM so far, systemd's state, logind's answer.
type Look = (bool, Option<&'static str>, Option<bool>);

/// Run the guard over the looks of `script`, one per [`POLL`], through
/// [`seen`] and the guard's own [`watch`], with an unload that only records
/// that it was asked. Past the script, logind does not answer.
fn watched(
    script: &[Look],
    unload: io::Result<()>,
    loaded: io::Result<bool>,
) -> (End, usize, bool) {
    let at = Cell::new(0usize);
    let unloaded = Cell::new(false);
    let end = watch(
        || {
            let (term, state, logind) =
                script.get(at.get()).copied().unwrap_or((false, None, None));
            at.set(at.get() + 1);
            seen(term, state, || logind)
        },
        || {
            unloaded.set(true);
            unload
        },
        || loaded,
        || POLL * u32::try_from(at.get()).expect("a count"),
        || {},
    );
    (end, at.get(), unloaded.get())
}

const RUNNING: Look = (false, Some("running"), Some(false));
const STOPPING: Look = (false, Some("stopping"), None);
const STOPPING_TERM: Look = (true, Some("stopping"), None);

/// The race the flow cell met: the reboot asked, logind stopped before the
/// guard looked, then the session's SIGTERM. The guard arms on systemd's
/// state and leaves on the SIGTERM, however late it looks, and never
/// unloads.
#[test]
fn a_shutdown_that_stops_logind_before_the_first_look_keeps_the_image() {
    let early = Duration::from_millis(300);
    let (armed, act) = decide(false, early, seen(false, Some("stopping"), || None));
    assert_eq!((armed, act), (true, Act::Wait));
    assert_eq!(decide(armed, early, seen(true, Some("stopping"), never)), (true, Act::Leave));
    let late = ARM_WITHIN + Duration::from_secs(5);
    assert_eq!(decide(armed, late, seen(true, Some("stopping"), never)), (true, Act::Leave));
    // Read alone, logind's silence and the SIGTERM would have unloaded.
    assert_eq!(decide(false, late, Seen::NoAnswer), (false, Act::Unload));
    assert_eq!(decide(false, early, Seen::Term), (false, Act::Unload));
    assert_eq!(
        watched(&[RUNNING, STOPPING, STOPPING_TERM], Ok(()), Ok(false)),
        (End::Left, 3, false)
    );
}

/// The session's SIGTERM, and systemd stopping, both before the guard's
/// first look: it arms and leaves in that one look, early or late.
#[test]
fn the_sessions_sigterm_during_the_shutdown_leaves_at_once() {
    assert_eq!(watched(&[STOPPING_TERM], Ok(()), Ok(false)), (End::Left, 1, false));
    for elapsed in [Duration::ZERO, ARM_WITHIN, ARM_WITHIN * 3] {
        let decided = decide(false, elapsed, seen(true, Some("stopping"), never));
        assert_eq!(decided, (true, Act::Leave), "{elapsed:?}");
    }
    let waiting = vec![STOPPING; 150];
    let script = [waiting.as_slice(), &[STOPPING_TERM]].concat();
    assert_eq!(watched(&script, Ok(()), Ok(false)), (End::Left, 151, false));
}

/// A SIGTERM while systemd is not stopping and the guard is not armed
/// unloads, whatever logind would have said.
#[test]
fn before_the_shutdown_a_sigterm_or_no_arming_unloads() {
    assert_eq!(decide(false, Duration::ZERO, seen(true, Some("running"), never)).1, Act::Unload);
    let late = ARM_WITHIN;
    assert_eq!(decide(false, late, seen(false, Some("running"), || Some(false))).1, Act::Unload);
    for state in [Some("running"), Some("degraded"), Some("starting"), None] {
        let script = [RUNNING, (true, state, Some(true))];
        assert_eq!(watched(&script, Ok(()), Ok(false)), (End::Unloaded, 2, true), "{state:?}");
    }
    let script = vec![RUNNING; 200];
    assert_eq!(watched(&script, Ok(()), Ok(false)), (End::Unloaded, 101, true));
}

/// Armed by a stopping system, the guard unloads once systemd no longer
/// reports stopping and logind reports no shutdown: the shutdown was
/// cancelled or failed.
#[test]
fn an_armed_guard_unloads_when_logind_reports_the_shutdown_gone() {
    let script = [STOPPING, STOPPING, (false, Some("running"), Some(false))];
    assert_eq!(watched(&script, Ok(()), Ok(false)), (End::Unloaded, 3, true));
    let script = [(false, Some("running"), Some(true)), (false, Some("degraded"), Some(false))];
    assert_eq!(watched(&script, Ok(()), Ok(false)), (End::Unloaded, 2, true));
}

/// Every way to an unload powers off when the unload fails, or leaves an
/// image loaded, or its result cannot be read.
#[test]
fn every_failed_unload_powers_off() {
    let cancelled = vec![STOPPING, (false, Some("running"), Some(false))];
    let sigterm = vec![(true, Some("running"), None)];
    for script in [cancelled, sigterm, vec![RUNNING; 101]] {
        let busy = watched(&script, Err(io::Error::other("busy")), Ok(false));
        assert_eq!(busy, (End::PowerOff, script.len(), true), "{script:?}");
        assert_eq!(watched(&script, Ok(()), Ok(true)).0, End::PowerOff, "{script:?}");
        let unreadable = watched(&script, Ok(()), Err(io::Error::other("unreadable")));
        assert_eq!(unreadable.0, End::PowerOff, "{script:?}");
    }
}
