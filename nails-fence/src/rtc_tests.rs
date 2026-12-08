// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use proptest::prelude::*;

/// A reading of `year-month-day hour:minute:second`, month and day from 1.
fn at(year: i32, month: i32, day: i32, hour: i32, minute: i32, second: i32) -> RtcTime {
    RtcTime {
        tm_sec: second,
        tm_min: minute,
        tm_hour: hour,
        tm_mday: day,
        tm_mon: month - 1,
        tm_year: year - 1900,
        ..RtcTime::default()
    }
}

/// The days from 1970-01-01 to `year-month-day`, counted month by month: a
/// model of the calendar kept apart from the one under test.
fn days_by_months(year: i32, month: i32, day: i32) -> i64 {
    let leap = |y: i32| (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let length = |y: i32, m: i32| match m {
        2 if leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    let years: i64 = (1970..year).map(|y| if leap(y) { 366 } else { 365 }).sum();
    let months: i64 = (1..month).map(|m| length(year, m)).sum();
    years + months + i64::from(day) - 1
}

#[test]
fn known_instants_count_as_the_kernel_counts_them() {
    for (time, want) in [
        (at(1970, 1, 1, 0, 0, 0), 0),
        (at(1970, 1, 1, 0, 0, 1), 1),
        (at(1970, 1, 1, 0, 1, 0), 60),
        (at(1970, 1, 1, 1, 0, 0), 3600),
        (at(1970, 1, 2, 0, 0, 0), 86_400),
        (at(1970, 3, 1, 0, 0, 0), 5_097_600),
        (at(2000, 2, 29, 23, 59, 59), 951_868_799),
        (at(2000, 3, 1, 0, 0, 0), 951_868_800),
        (at(2026, 1, 1, 0, 0, 0), 1_767_225_600),
        (at(2038, 1, 19, 3, 14, 7), 2_147_483_647),
        (at(2100, 3, 1, 0, 0, 0), 4_107_542_400),
        (at(9999, 12, 31, 23, 59, 59), 253_402_300_799),
    ] {
        assert_eq!(seconds(&time), Some(want), "{time:?}");
    }
}

#[test]
fn what_the_kernel_would_not_give_is_no_reading() {
    for time in [
        at(1969, 12, 31, 23, 59, 59),
        at(2026, 0, 1, 0, 0, 0),
        at(2026, 13, 1, 0, 0, 0),
        at(2026, 1, 0, 0, 0, 0),
        at(2026, 1, 32, 0, 0, 0),
        at(2026, 4, 31, 0, 0, 0),
        at(2026, 6, 31, 0, 0, 0),
        at(2026, 9, 31, 0, 0, 0),
        at(2026, 11, 31, 0, 0, 0),
        at(2026, 2, 29, 0, 0, 0),
        at(2100, 2, 29, 0, 0, 0),
        at(2024, 2, 30, 0, 0, 0),
        at(2026, 1, 1, 24, 0, 0),
        at(2026, 1, 1, -1, 0, 0),
        at(2026, 1, 1, 0, 60, 0),
        at(2026, 1, 1, 0, -1, 0),
        at(2026, 1, 1, 0, 0, 60),
        at(2026, 1, 1, 0, 0, -1),
        RtcTime { tm_year: i32::MIN, tm_mday: 1, ..RtcTime::default() },
    ] {
        assert_eq!(seconds(&time), None, "{time:?}");
    }
    // The largest year a field holds counts without overflow.
    let last = RtcTime { tm_year: i32::MAX, tm_mon: 11, tm_mday: 31, ..RtcTime::default() };
    assert!(seconds(&last).is_some());
}

#[test]
fn every_month_ends_on_its_own_last_day() {
    for (month, last) in
        [(1, 31), (3, 31), (4, 30), (5, 31), (6, 30), (7, 31), (8, 31), (9, 30), (10, 31)]
            .into_iter()
            .chain([(11, 30), (12, 31)])
    {
        let end = seconds(&at(2026, month, last, 0, 0, 0)).expect("the last day");
        let next =
            if month == 12 { at(2027, 1, 1, 0, 0, 0) } else { at(2026, month + 1, 1, 0, 0, 0) };
        assert_eq!(seconds(&next), Some(end + 86_400), "{month}");
        assert_eq!(seconds(&at(2026, month, last + 1, 0, 0, 0)), None, "{month}");
    }
    // February: 29 days in 2000 and 2024, 28 in 2026 and 2100.
    for (year, last) in [(2000, 29), (2024, 29), (2026, 28), (2100, 28)] {
        let end = seconds(&at(year, 2, last, 0, 0, 0)).expect("the last day");
        assert_eq!(seconds(&at(year, 3, 1, 0, 0, 0)), Some(end + 86_400), "{year}");
        assert_eq!(seconds(&at(year, 2, last + 1, 0, 0, 0)), None, "{year}");
    }
}

#[test]
fn the_other_fields_are_not_read() {
    let plain = at(2026, 12, 8, 13, 45, 12);
    let mut flagged = plain;
    (flagged.tm_wday, flagged.tm_yday, flagged.tm_isdst) = (-7, 9999, 1);
    assert_eq!(seconds(&flagged), seconds(&plain));
    assert!(seconds(&plain).is_some());
}

proptest! {
    /// Any valid time counts as the days the month-by-month model counts,
    /// and its hour, minute and second.
    #[test]
    fn a_valid_time_counts_as_the_calendar_model_does(
        year in 1970i32..2500,
        month in 1i32..=12,
        day in 1i32..=28,
        hour in 0i32..24,
        minute in 0i32..60,
        second in 0i32..60,
    ) {
        let days = days_by_months(year, month, day);
        let want = days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
        let got = seconds(&at(year, month, day, hour, minute, second));
        prop_assert_eq!(got, Some(u64::try_from(want).unwrap()));
    }
}
