// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::tests_fake::{FORMED, Fake, conf, reading};

#[test]
fn the_bound_is_fifteen_minutes_and_the_skew_a_minute() {
    assert_eq!((BOUND, SKEW), (900, 60));
}

#[test]
fn an_image_is_fresh_up_to_the_bound_after_it_formed_and_the_skew_before() {
    for (now, want) in [
        (FORMED, true),
        (FORMED + 1, true),
        (FORMED + BOUND, true),
        (FORMED + BOUND + 1, false),
        (FORMED + 3600, false),
        (u64::MAX, false),
        (FORMED - 1, true),
        (FORMED - SKEW, true),
        (FORMED - SKEW - 1, false),
        (0, false),
    ] {
        assert_eq!(fresh(FORMED, now), want, "{now}");
    }
    // No overflow at the ends of the range.
    assert!(fresh(0, 0) && fresh(u64::MAX, u64::MAX) && !fresh(u64::MAX, 0));
    assert!(!fresh(0, u64::MAX) && fresh(SKEW, 0) && !fresh(SKEW + 1, 0));
}

#[test]
fn the_clock_s_driver_loads_first_then_the_clock_is_read() {
    let fake = Fake::world();
    check(&fake, &conf()).unwrap();
    assert_eq!(fake.log(), ["module lib/modules/rtc-cmos.ko", "rtc"]);
    // A driver built into the kernel: nothing to load.
    let fake = Fake::world();
    let mut builtin = conf();
    builtin.rtc_modules.clear();
    check(&fake, &builtin).unwrap();
    assert_eq!(fake.log(), ["rtc"]);
}

#[test]
fn a_clock_that_does_not_read_stops() {
    // A module of its driver that does not load, already loaded or not.
    for errno in [libc::ENODEV, libc::EEXIST, libc::ENOENT, 0] {
        let fake = Fake::world();
        fake.fail_with("module lib/modules/rtc-cmos.ko", errno);
        assert_eq!(check(&fake, &conf()), Err(Why::Clock), "{errno}");
        assert_eq!(fake.log(), ["module lib/modules/rtc-cmos.ko"], "nothing read after it");
    }
    // A node that does not open, or a read the kernel refuses.
    for errno in [libc::ENOENT, libc::EBUSY, libc::EINVAL, libc::EIO] {
        let fake = Fake::world();
        *fake.clock.lock().unwrap() = Err(errno);
        assert_eq!(check(&fake, &conf()), Err(Why::Clock), "{errno}");
    }
    // A time that does not count.
    let fake = Fake::world();
    *fake.clock.lock().unwrap() = Ok(reading(2026, 2, 30, 0, 0, 0));
    assert_eq!(check(&fake, &conf()), Err(Why::Clock));
}

#[test]
fn a_stale_image_stops_and_a_fresh_one_goes_on() {
    for (now, want) in [
        (reading(2026, 1, 1, 0, 15, 0), Ok(())),
        (reading(2026, 1, 1, 0, 15, 1), Err(Why::Stale)),
        (reading(2026, 1, 2, 0, 0, 0), Err(Why::Stale)),
        (reading(2025, 12, 31, 23, 59, 0), Ok(())),
        (reading(2025, 12, 31, 23, 58, 59), Err(Why::Stale)),
        (reading(2025, 1, 1, 0, 0, 0), Err(Why::Stale)),
    ] {
        let fake = Fake::world();
        *fake.clock.lock().unwrap() = Ok(now);
        assert_eq!(check(&fake, &conf()), want, "{now:?}");
    }
}
