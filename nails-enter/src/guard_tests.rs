// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::cell::Cell;

const EARLY: Duration = Duration::from_secs(1);
const LATE: Duration = ARM_WITHIN;

#[test]
fn every_case_of_the_decision() {
    use Act::*;
    use Seen::*;
    for (armed, elapsed, seen, want) in [
        (false, EARLY, Preparing(true), (true, Wait)),
        (false, LATE, Preparing(true), (true, Wait)),
        (false, EARLY, Preparing(false), (false, Wait)),
        (false, LATE, Preparing(false), (false, Unload)),
        (false, EARLY, NoAnswer, (false, Wait)),
        (false, LATE, NoAnswer, (false, Unload)),
        (false, EARLY, Term, (false, Unload)),
        (false, LATE, Term, (false, Unload)),
        (true, EARLY, Preparing(true), (true, Wait)),
        (true, LATE, Preparing(true), (true, Wait)),
        (true, EARLY, Preparing(false), (true, Unload)),
        (true, LATE, Preparing(false), (true, Unload)),
        (true, EARLY, NoAnswer, (true, Leave)),
        (true, LATE, NoAnswer, (true, Leave)),
        (true, EARLY, Term, (true, Leave)),
        (true, LATE, Term, (true, Leave)),
        (false, EARLY, TermWhileStopping, (true, Leave)),
        (false, LATE, TermWhileStopping, (true, Leave)),
        (true, EARLY, TermWhileStopping, (true, Leave)),
        (true, LATE, TermWhileStopping, (true, Leave)),
    ] {
        assert_eq!(decide(armed, elapsed, seen), want, "{armed} {elapsed:?} {seen:?}");
    }
}

/// Run the guard over a list of looks, one per 100 ms.
fn run(looks: &[Seen], unload: io::Result<()>, loaded: io::Result<bool>) -> (End, usize, bool) {
    let at = Cell::new(0usize);
    let unloaded = Cell::new(false);
    let end = watch(
        || {
            let seen = looks.get(at.get()).copied().unwrap_or(Seen::NoAnswer);
            at.set(at.get() + 1);
            seen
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

#[test]
fn an_armed_shutdown_is_left_alone_when_logind_goes_away() {
    let looks =
        [Seen::Preparing(false), Seen::Preparing(true), Seen::Preparing(true), Seen::NoAnswer];
    assert_eq!(run(&looks, Ok(()), Ok(false)), (End::Left, 4, false));
}

/// The shutdown stops the guard's session: it leaves at once, on the first
/// look or after it armed, and never unloads.
#[test]
fn the_shutdown_stopping_the_session_leaves_the_image() {
    let cases: [&[Seen]; 3] = [
        &[Seen::TermWhileStopping],
        &[Seen::Preparing(true), Seen::TermWhileStopping],
        &[Seen::Preparing(false), Seen::Preparing(true), Seen::TermWhileStopping],
    ];
    for looks in cases {
        assert_eq!(run(looks, Ok(()), Ok(false)), (End::Left, looks.len(), false), "{looks:?}");
    }
    let late = vec![Seen::Preparing(true); 150];
    let looks = [late.as_slice(), &[Seen::TermWhileStopping]].concat();
    assert_eq!(run(&looks, Ok(()), Ok(false)), (End::Left, 151, false));
}

#[test]
fn a_sigterm_before_the_shutdown_unloads() {
    let looks = [Seen::Preparing(false), Seen::Term];
    assert_eq!(run(&looks, Ok(()), Ok(false)), (End::Unloaded, 2, true));
}

#[test]
fn a_cancelled_shutdown_unloads() {
    let looks = [Seen::Preparing(true), Seen::Preparing(false)];
    assert_eq!(run(&looks, Ok(()), Ok(false)), (End::Unloaded, 2, true));
}

#[test]
fn no_shutdown_in_time_unloads_after_ten_seconds() {
    let looks = vec![Seen::Preparing(false); 200];
    let (end, looked, unloaded) = run(&looks, Ok(()), Ok(false));
    assert_eq!((end, unloaded), (End::Unloaded, true));
    assert_eq!(looked, 101, "the look at 10 s decides");
}

/// Each way to an unload: a SIGTERM before the shutdown, a cancelled
/// shutdown, and no arming in time.
fn unloading_looks() -> [Vec<Seen>; 3] {
    [
        vec![Seen::Term],
        vec![Seen::Preparing(true), Seen::Preparing(false)],
        vec![Seen::NoAnswer; 101],
    ]
}

#[test]
fn a_failed_unload_or_an_image_left_loaded_powers_off() {
    for looks in unloading_looks() {
        let failed = run(&looks, Err(io::Error::other("busy")), Ok(false));
        assert_eq!(failed, (End::PowerOff, looks.len(), true), "{looks:?}");
        assert_eq!(run(&looks, Ok(()), Ok(true)).0, End::PowerOff, "{looks:?}");
        let unreadable = run(&looks, Ok(()), Err(io::Error::other("unreadable")));
        assert_eq!(unreadable.0, End::PowerOff, "{looks:?}");
        assert_eq!(run(&looks, Ok(()), Ok(false)).0, End::Unloaded, "{looks:?}");
    }
}
