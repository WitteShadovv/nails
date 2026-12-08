// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// A machine whose sync may never return, and which records the acts.
#[derive(Clone, Default)]
struct Fake {
    stuck: bool,
    acts: Arc<Mutex<Vec<&'static str>>>,
}

impl Fake {
    fn note(&self, act: &'static str) {
        self.acts.lock().expect("the acts").push(act);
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
        io::Error::other("fake")
    }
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
    assert_eq!(cancel(&fake, || Ok(false), unload), Ok(()));
    assert!(fake.acts.lock().expect("the acts").is_empty(), "nothing loaded, nothing done");

    let fake = Fake::default();
    let (unload, _) = ending(&fake);
    let refused = cancel(&fake, || Ok(true), unload).expect_err("the power-off returned");
    assert_eq!(refused.id, "cancel");
    assert_eq!(
        refused.text,
        "the power-off did not happen: fake; switch this computer off by hand"
    );
    assert_eq!(*fake.acts.lock().expect("the acts"), ["unload", "sync", "synced", "power-off"]);

    let fake = Fake::default();
    let (unload, _) = ending(&fake);
    let refused = cancel(&fake, || Err(io::Error::other("gone")), unload).expect_err("unreadable");
    assert_eq!(refused.id, "cancel");
    assert!(refused.text.starts_with("cannot read whether a kernel is loaded: gone"));
    assert!(refused.text.contains("`emergency`"), "{}", refused.text);
    assert!(fake.acts.lock().expect("the acts").is_empty(), "unreadable, nothing done");
}
