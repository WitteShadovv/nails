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
