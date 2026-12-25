// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// A machine whose sync may never return, and which records the acts.
#[derive(Clone, Default)]
struct Fake {
    stuck: bool,
    /// The clock never answers the alarm's clear.
    clock_stuck: bool,
    /// The power-off hangs, as with a hung driver, until the restart.
    hung: bool,
    acts: Arc<Mutex<Vec<&'static str>>>,
    /// Whether the alarm was cleared: apart from `acts`, since the clear and
    /// the sync run on threads of their own, in either order.
    cleared: Arc<Mutex<bool>>,
}

impl Fake {
    fn note(&self, act: &'static str) {
        self.acts.lock().expect("the acts").push(act);
    }

    /// Wait until `act` is the last act.
    fn wait_for(&self, act: &'static str) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while self.acts.lock().expect("the acts").last() != Some(&act) {
            assert!(Instant::now() < deadline, "no {act}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Power for Fake {
    fn sync(&self) {
        self.note("sync");
        if self.stuck {
            std::thread::sleep(Duration::from_secs(3600));
        }
        self.note("synced");
    }

    fn power_off(&self) -> io::Error {
        self.note("power-off");
        if self.hung {
            self.wait_for("restart");
        }
        io::Error::other("fake")
    }

    fn clear_alarm(&self) {
        if self.clock_stuck {
            std::thread::sleep(Duration::from_secs(3600));
        }
        *self.cleared.lock().expect("the clear") = true;
    }

    fn limit(&self) -> Limited {
        let limit = if self.hung { Duration::from_millis(50) } else { limit::LIMIT };
        let fake = self.clone();
        // The limit runs from before the sync on. On a slow machine it may
        // pass before the power-off is noted.
        let restart = move || {
            fake.wait_for("power-off");
            fake.note("restart");
        };
        limit::after(limit, Box::new(restart))
    }
}

/// A driver that hangs in its shutdown holds the power-off up for good. The
/// restart then comes at the limit.
#[test]
fn a_power_off_that_hangs_restarts_the_computer_at_the_limit() {
    let fake = Fake { hung: true, ..Fake::default() };
    panic_off(&fake);
    let acts = fake.acts.lock().expect("the acts").clone();
    assert_eq!(acts, ["sync", "synced", "power-off", "restart"]);
}

/// The window asks systemd for a power-off only once the restart is overdue.
#[test]
fn the_window_waits_longer_than_the_limit() {
    assert!(nails_api::kexec_session::POWER_OFF_BEGUN_WAIT > limit::LIMIT);
}

/// The power-off clears a wake alarm the session set before it powers off,
/// on every path through `panic_off` (the chord, the lid, the listener's
/// errors and `emergency`).
#[test]
fn the_power_off_clears_the_wake_alarm_first() {
    let fake = Fake::default();
    panic_off(&fake);
    assert!(*fake.cleared.lock().expect("the clear"), "the alarm was not cleared");
    assert_eq!(fake.acts.lock().expect("the acts").last(), Some(&"power-off"));
}

/// A clock that never answers holds the power-off back a second at most,
/// and so does one together with a stuck sync: the wait is one for both.
#[test]
fn a_clear_that_never_returns_holds_the_power_off_back_a_second_at_most() {
    for stuck in [false, true] {
        let fake = Fake { clock_stuck: true, stuck, ..Fake::default() };
        let start = Instant::now();
        panic_off(&fake);
        let took = start.elapsed();
        assert!(took >= SYNC_WAIT && took < SYNC_WAIT + Duration::from_millis(900), "{took:?}");
        assert_eq!(fake.acts.lock().expect("the acts").last(), Some(&"power-off"));
    }
}

/// An alarm the session set (one that differs from the kept one) is cleared
/// and said in the kernel's log; the entry's own alarm, no kept alarm or no
/// RTC leave the clock alone.
#[test]
fn only_an_alarm_the_session_set_is_cleared() {
    let root = tempfile::tempdir().expect("a root");
    let (alarm, kept) = (root.path().join(WAKEALARM), root.path().join(KEPT_ALARM));
    for dir in [alarm.parent(), kept.parent(), Some(&root.path().join("dev"))] {
        std::fs::create_dir_all(dir.expect("a parent")).expect("mkdir");
    }
    let kmsg = root.path().join("dev/kmsg");
    // No RTC, then no kept alarm: nothing is written.
    clear_alarm_in(root.path());
    assert!(!alarm.exists() && !kmsg.exists());
    std::fs::write(&alarm, "1767000000\n").expect("write");
    clear_alarm_in(root.path());
    assert_eq!(std::fs::read_to_string(&alarm).expect("read"), "1767000000\n");
    // The entry's own alarm stays.
    std::fs::write(&kept, "1767000000\n").expect("write");
    clear_alarm_in(root.path());
    assert_eq!(std::fs::read_to_string(&alarm).expect("read"), "1767000000\n");
    assert!(!kmsg.exists());
    // One the session set is cleared, and said.
    std::fs::write(&kept, "").expect("write");
    clear_alarm_in(root.path());
    assert_eq!(std::fs::read_to_string(&alarm).expect("read"), "0");
    assert_eq!(std::fs::read_to_string(&kmsg).expect("read"), format!("<5>{ALARM_CLEARED}\n"));
}

/// The paths are nails-init's, which keeps the alarm and whose hook clears
/// it on the orderly power-off.
#[test]
fn the_alarm_paths_are_nails_inits() {
    assert_eq!(format!("/{WAKEALARM}"), nails_init::hook::WAKEALARM);
    assert_eq!(format!("/{KEPT_ALARM}"), nails_init::hook::KEPT_ALARM);
}

#[test]
fn a_sync_that_returns_comes_before_the_power_off() {
    let fake = Fake::default();
    panic_off(&fake);
    assert_eq!(*fake.acts.lock().expect("the acts"), ["sync", "synced", "power-off"]);
}

#[test]
fn a_sync_that_never_returns_holds_the_power_off_back_a_second_at_most() {
    let fake = Fake { stuck: true, ..Fake::default() };
    let start = Instant::now();
    panic_off(&fake);
    let took = start.elapsed();
    assert!(took >= SYNC_WAIT && took < SYNC_WAIT + Duration::from_millis(900), "{took:?}");
    assert_eq!(*fake.acts.lock().expect("the acts"), ["sync", "power-off"]);
}

/// An unload and a writer that note in the fake's acts that they ran.
fn ending(fake: &Fake) -> (impl FnOnce() -> io::Result<()> + '_, impl FnMut(&str) + '_) {
    (
        || {
            fake.note("unload");
            Err(io::Error::other("busy"))
        },
        |_: &str| fake.note("say"),
    )
}

/// The power-off comes before the unload and before any word: a word to a
/// stopped terminal would hold it back, and an unload would take away the
/// image the guard sees, which it powers off for if this process dies first.
#[test]
fn the_power_off_comes_before_the_unload_and_before_any_word() {
    let fake = Fake::default();
    let (unload, say) = ending(&fake);
    off_first(&fake, unload, say, &crate::Refusal::new("end", "stopped"));
    let acts = fake.acts.lock().expect("the acts").clone();
    assert_eq!(acts, ["sync", "synced", "power-off", "unload", "say", "say"]);
}

/// A power-off that returned is followed by the unload, best effort, and the
/// words say why the entry stopped and that the power-off did not happen.
#[test]
fn a_power_off_that_returned_is_followed_by_the_unload_and_says_so() {
    let fake = Fake::default();
    let (unload, _) = ending(&fake);
    let error = off_then_unload(&fake, unload);
    assert_eq!(error.to_string(), "fake");
    assert_eq!(*fake.acts.lock().expect("the acts"), ["sync", "synced", "power-off", "unload"]);
    let mut said = Vec::new();
    let quiet = Fake::default();
    let why = crate::Refusal::new("end", "stopped by a signal");
    off_first(&quiet, || Ok(()), |line: &str| said.push(line.to_string()), &why);
    assert_eq!(
        said,
        [
            "stopped by a signal (end)",
            "the power-off did not happen: fake; switch this computer off by hand"
        ]
    );
}

/// `activate --cancel`: nothing loaded is nothing to do; an image is
/// unloaded and the machine powers off; an unreadable answer refuses, names
/// `emergency` and touches nothing.
#[test]
fn the_cancel_unloads_and_powers_off_only_when_a_kernel_is_loaded() {
    let fake = Fake::default();
    let (unload, _) = ending(&fake);
    assert_eq!(cancel(&fake, || Ok(false), || panic!("asked"), unload), Ok(()));
    assert!(fake.acts.lock().expect("the acts").is_empty(), "nothing loaded, nothing done");

    let fake = Fake::default();
    let (unload, _) = ending(&fake);
    let refused =
        cancel(&fake, || Ok(true), || Ok(()), unload).expect_err("the power-off returned");
    assert_eq!(refused.id, "cancel");
    assert_eq!(
        refused.text,
        "the power-off did not happen: fake; switch this computer off by hand"
    );
    assert_eq!(*fake.acts.lock().expect("the acts"), ["unload", "sync", "synced", "power-off"]);

    let fake = Fake::default();
    let (unload, _) = ending(&fake);
    let refused = cancel(&fake, || Err(io::Error::other("gone")), || panic!("asked"), unload)
        .expect_err("unreadable");
    assert_eq!(refused.id, "cancel");
    assert!(refused.text.starts_with("cannot read whether a kernel is loaded: gone"));
    assert!(refused.text.contains("`emergency`"), "{}", refused.text);
    assert!(fake.acts.lock().expect("the acts").is_empty(), "unreadable, nothing done");
}

#[test]
fn a_cancel_that_is_not_confirmed_leaves_the_kernel_and_the_computer_on() {
    let fake = Fake::default();
    let (unload, _) = ending(&fake);
    let no = || Err(crate::Refusal::new("not-confirmed", "no"));
    assert_eq!(cancel(&fake, || Ok(true), no, unload).map_err(|r| r.id), Err("not-confirmed"));
    assert!(fake.acts.lock().expect("the acts").is_empty(), "nothing done");
}

#[test]
fn the_cancel_asks_a_person_and_takes_only_yes() {
    assert!(CANCEL_QUESTION.contains("powers this computer off at once"));
    let asked = |answer: io::Result<String>| {
        let mut said = String::new();
        let taken = confirm_cancel(true, |text| said.push_str(text), || answer);
        assert_eq!(said, CANCEL_QUESTION);
        taken.map_err(|refusal| refusal.id)
    };
    assert_eq!(asked(Ok(" yes\n".into())), Ok(()));
    for answer in ["", "\n", "y\n", "YES\n", "no\n"] {
        assert_eq!(asked(Ok(answer.into())), Err("not-confirmed"), "{answer:?}");
    }
    assert_eq!(asked(Err(io::Error::other("gone"))), Err("not-confirmed"));
    let none = confirm_cancel(false, |_| panic!("said"), || panic!("asked"));
    assert_eq!(none, Ok(()));
}
