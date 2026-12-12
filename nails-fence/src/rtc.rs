// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The hardware clock's reading, as the entry and `nails-init` take it: the
//! broken-down time `RTC_RD_TIME` gives for `/dev/rtc0`
//! ([`crate::sys::rtc_read_time`]), counted in seconds by [`seconds`], the one
//! way both count it. The clock may keep UTC or local time: two readings of
//! one clock in one convention differ by the time between them either way,
//! and that difference is all they are used for. No system clock enters.

/// `struct rtc_time` of `include/uapi/linux/rtc.h`, what `RTC_RD_TIME` gives:
/// the fields of `struct tm`. Integers only, so every bit pattern is a value.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RtcTime {
    pub tm_sec: i32,
    pub tm_min: i32,
    pub tm_hour: i32,
    pub tm_mday: i32,
    pub tm_mon: i32,
    pub tm_year: i32,
    pub tm_wday: i32,
    pub tm_yday: i32,
    pub tm_isdst: i32,
}

/// The seconds from 1970-01-01 00:00:00 of `time` read as UTC, as the
/// kernel's `rtc_tm_to_time64` counts them, or `None` for a time before 1970
/// or with a field past its range, as the kernel's `rtc_valid_tm` checks
/// them: a month outside 0 to 11, a day outside its month, an hour, minute
/// or second past its range. The days of the week and of the year and the
/// summer-time flag are not read.
pub fn seconds(time: &RtcTime) -> Option<u64> {
    let year = i64::from(time.tm_year) + 1900;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let last = match time.tm_mon {
        1 if leap => 29,
        1 => 28,
        3 | 5 | 8 | 10 => 30,
        _ => 31,
    };
    let valid = year >= 1970
        && (0..12).contains(&time.tm_mon)
        && (1..=last).contains(&time.tm_mday)
        && (0..24).contains(&time.tm_hour)
        && (0..60).contains(&time.tm_min)
        && (0..60).contains(&time.tm_sec);
    if !valid {
        return None;
    }
    // The days from the civil date, in years that start in March (Howard
    // Hinnant's `days_from_civil`), here for 1969 on only.
    let month = i64::from(time.tm_mon) + 1;
    let y = if month <= 2 { year - 1 } else { year };
    let (era, of_era) = (y / 400, y % 400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + i64::from(time.tm_mday) - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    let clock = [(time.tm_hour, 3600), (time.tm_min, 60), (time.tm_sec, 1)];
    let secs = clock.iter().fold(days * 86_400, |sum, (n, unit)| sum + i64::from(*n) * unit);
    u64::try_from(secs).ok()
}

#[cfg(test)]
#[path = "rtc_tests.rs"]
mod tests;
