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
        (false, LATE, Preparing(false), (false, Stop)),
        (false, EARLY, NoAnswer, (false, Wait)),
        (false, LATE, NoAnswer, (false, Stop)),
        (false, EARLY, Term, (false, Stop)),
        (false, LATE, Term, (false, Stop)),
        (true, EARLY, Preparing(true), (true, Wait)),
        (true, LATE, Preparing(true), (true, Wait)),
        (true, EARLY, Preparing(false), (true, Stop)),
        (true, LATE, Preparing(false), (true, Stop)),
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

/// More looks than any test needs: a guard still looking then never ends.
const LOOKS: usize = 10_000;

/// Run the guard over a list of looks, one per 100 ms, with `loaded` for
/// what `kexec_loaded` reads: how it ended, after how many looks, and how
/// often it read whether an image is loaded. Past the list, logind does not
/// answer; past [`LOOKS`] looks, the test fails.
fn run(looks: &[Seen], loaded: io::Result<bool>) -> (End, usize, usize) {
    let at = Cell::new(0usize);
    let reads = Cell::new(0usize);
    let end = watch(
        || {
            assert!(at.get() < LOOKS, "the guard never ended");
            let seen = looks.get(at.get()).copied().unwrap_or(Seen::NoAnswer);
            at.set(at.get() + 1);
            seen
        },
        || {
            reads.set(reads.get() + 1);
            loaded
        },
        || POLL * u32::try_from(at.get()).expect("a count"),
        || {},
    );
    (end, at.get(), reads.get())
}

/// An armed guard that logind stops answering leaves the image to the
/// shutdown, without reading whether it is loaded.
#[test]
fn an_armed_shutdown_is_left_alone_when_logind_goes_away() {
    let looks =
        [Seen::Preparing(false), Seen::Preparing(true), Seen::Preparing(true), Seen::NoAnswer];
    assert_eq!(run(&looks, Ok(true)), (End::Left, 4, 0));
}

/// The shutdown stops the guard's session: it leaves at once, on the first
/// look or after it armed, and never reads whether an image is loaded, let
/// alone acts on it.
#[test]
fn the_shutdown_stopping_the_session_leaves_the_image() {
    let cases: [&[Seen]; 3] = [
        &[Seen::TermWhileStopping],
        &[Seen::Preparing(true), Seen::TermWhileStopping],
        &[Seen::Preparing(false), Seen::Preparing(true), Seen::TermWhileStopping],
    ];
    for looks in cases {
        assert_eq!(run(looks, Ok(true)), (End::Left, looks.len(), 0), "{looks:?}");
    }
    let late = vec![Seen::Preparing(true); 150];
    let looks = [late.as_slice(), &[Seen::TermWhileStopping]].concat();
    assert_eq!(run(&looks, Ok(true)), (End::Left, 151, 0));
}

/// Each way to a stop: a SIGTERM before the shutdown, a cancelled
/// shutdown, and no arming in time.
fn stopping_looks() -> [Vec<Seen>; 3] {
    [
        vec![Seen::Term],
        vec![Seen::Preparing(true), Seen::Preparing(false)],
        vec![Seen::NoAnswer; 101],
    ]
}

/// A stop with no image loaded ends the guard and leaves the system
/// running: nothing reached the kernel.
#[test]
fn a_stop_with_nothing_loaded_ends_clean() {
    assert_eq!(run(&[Seen::Preparing(false), Seen::Term], Ok(false)), (End::Clean, 2, 1));
    let cancelled = [Seen::Preparing(true), Seen::Preparing(false)];
    assert_eq!(run(&cancelled, Ok(false)), (End::Clean, 2, 1));
    let (end, looked, reads) = run(&[Seen::Preparing(false); 200], Ok(false));
    assert_eq!((end, reads), (End::Clean, 1));
    assert_eq!(looked, 101, "the look at 10 s decides");
}

/// A stop with an image loaded powers off, by every way to a stop: the
/// image holds the keys, and no shutdown will boot it. So does a stop that
/// cannot read whether one is loaded.
#[test]
fn a_stop_with_an_image_loaded_or_unreadable_powers_off() {
    for looks in stopping_looks() {
        assert_eq!(run(&looks, Ok(true)), (End::PowerOff, looks.len(), 1), "{looks:?}");
        let unreadable = run(&looks, Err(io::Error::other("unreadable")));
        assert_eq!(unreadable, (End::PowerOff, looks.len(), 1), "{looks:?}");
        assert_eq!(run(&looks, Ok(false)).0, End::Clean, "{looks:?}");
    }
}

#[test]
fn the_stop_reads_once_and_decides_by_what_it_read() {
    assert_eq!(stop(|| Ok(false)), End::Clean);
    assert_eq!(stop(|| Ok(true)), End::PowerOff);
    assert_eq!(stop(|| Err(io::Error::other("unreadable"))), End::PowerOff);
}
