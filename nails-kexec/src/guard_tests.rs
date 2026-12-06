// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use nails_enter::guard::{ARM_WITHIN, Act, POLL, decide, watch};
use std::cell::{Cell, RefCell};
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

/// More looks than any test needs: a guard still looking then never ends.
const LOOKS: usize = 10_000;

/// What one look finds: a SIGTERM so far, systemd's state, logind's answer.
type Look = (bool, Option<&'static str>, Option<bool>);

/// Run the guard over the looks of `script`, one per [`POLL`], through
/// [`seen`] and the guard's own [`watch`], with an unload that only records
/// that it was asked. Past the script, logind does not answer; past
/// [`LOOKS`] looks, the test fails.
fn watched(
    script: &[Look],
    unload: io::Result<()>,
    loaded: io::Result<bool>,
) -> (End, usize, bool) {
    let at = Cell::new(0usize);
    let unloaded = Cell::new(false);
    let end = watch(
        || {
            assert!(at.get() < LOOKS, "the guard never ended");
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

#[test]
fn a_look_reads_the_flag_then_the_state_then_logind() {
    let order = RefCell::new(Vec::new());
    let step = |name: &'static str| order.borrow_mut().push(name);
    let looked = |term: bool, state: &str| {
        order.borrow_mut().clear();
        let seen = look(
            || {
                step("flag");
                term
            },
            || {
                step("state");
                Some(state.to_string())
            },
            || {
                step("logind");
                Some(false)
            },
        );
        (seen, order.borrow().clone())
    };
    assert_eq!(looked(false, "running"), (Seen::Preparing(false), vec!["flag", "state", "logind"]));
    assert_eq!(looked(true, "running"), (Seen::Term, vec!["flag", "state"]));
    assert_eq!(looked(false, "stopping\n"), (Seen::Preparing(true), vec!["flag", "state"]));
    assert_eq!(looked(true, "stopping\n"), (Seen::TermWhileStopping, vec!["flag", "state"]));
    assert_eq!(look(|| false, || None, || None), Seen::NoAnswer);
}

/// A guard whose first state query answers `first` and, while `systemctl`
/// is still running, gets the shutdown's SIGTERM; every later query answers
/// `stopping`. `state_first` reads the flag after the state, as the guard
/// once did. Returns how it ended, whether it unloaded, and how many state
/// queries it made.
fn sigterm_during_the_query(
    first: &str,
    logind: Option<bool>,
    state_first: bool,
) -> (End, bool, usize) {
    let term = Cell::new(false);
    let queries = Cell::new(0usize);
    let paused = Cell::new(0u32);
    let unloaded = Cell::new(false);
    let state = || {
        assert!(queries.get() < LOOKS, "the guard never ended");
        queries.set(queries.get() + 1);
        if queries.get() == 1 {
            term.set(true);
            return Some(first.to_string());
        }
        Some("stopping".to_string())
    };
    let end = watch(
        || {
            if state_first {
                let state = state();
                seen(term.get(), state.as_deref(), || logind)
            } else {
                look(|| term.get(), state, || logind)
            }
        },
        || {
            unloaded.set(true);
            Ok(())
        },
        || Ok(false),
        || POLL * paused.get(),
        || paused.set(paused.get() + 1),
    );
    (end, unloaded.get(), queries.get())
}

/// The shutdown begins during a look: PID 1 answers, and the session's
/// SIGTERM lands before `systemctl` has ended. The flag, read before the
/// query, is still clear: the guard waits (armed when the answer was
/// `stopping` or logind's `true`), sees the SIGTERM with `stopping` in the
/// next look, and leaves. Whatever PID 1 and logind answered, it never
/// unloads.
#[test]
fn a_sigterm_that_lands_during_the_state_query_never_unloads() {
    for first in ["stopping", "running", "degraded"] {
        for logind in [None, Some(true), Some(false)] {
            let ended = sigterm_during_the_query(first, logind, false);
            assert_eq!(ended, (End::Left, false, 2), "{first} {logind:?}");
        }
    }
}

/// Why the flag comes first: read after the state, the same SIGTERM meets
/// the `running` PID 1 answered before the shutdown began, and the guard
/// unloads the image the shutdown is about to boot.
#[test]
fn read_after_the_state_the_same_sigterm_would_have_unloaded() {
    for logind in [None, Some(true), Some(false)] {
        let ended = sigterm_during_the_query("running", logind, true);
        assert_eq!(ended, (End::Unloaded, true, 1), "{logind:?}");
    }
    assert_eq!(sigterm_during_the_query("stopping", None, true), (End::Left, false, 1));
}
