// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The hardware clock's reading, as the entry and `nails-init` take it: the
//! broken-down time `RTC_RD_TIME` gives for `/dev/rtc0`
//! ([`crate::sys::rtc_read_time`]), counted in seconds by [`seconds`], the one
//! way both count it. The clock may keep UTC or local time: two readings of
//! one clock in one convention differ by the time between them either way,
//! and that difference is all they are used for. No system clock enters.

/// `struct rtc_time` of `include/uapi/linux/rtc.h`, what `RTC_RD_TIME` gives:
/// the fields of `struct tm` in their order (`tm_sec`, `tm_min`, `tm_hour`,
/// `tm_mday`, `tm_mon`, `tm_year`, `tm_wday`, `tm_yday`, `tm_isdst`), all
/// `int`. Integers only, so every bit pattern is a value.
pub type RtcTime = [i32; 9];

/// The seconds from 1970-01-01 00:00:00 of `time` read as UTC, as the
/// kernel's `rtc_tm_to_time64` counts them, or `None` for a time before 1970
/// or with a field past its range, as the kernel's `rtc_valid_tm` checks
/// them: a month outside 0 to 11, a day outside its month, an hour, minute
/// or second past its range. The days of the week and of the year and the
/// summer-time flag are not read.
pub fn seconds(time: &RtcTime) -> Option<u64> {
    let [sec, min, hour, mday, mon, year, ..] = *time;
    let year = i64::from(year) + 1900;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let last = [31, 28 + i32::from(leap), 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let last = *usize::try_from(mon).ok().and_then(|m| last.get(m))?;
    let clock = [(hour, 24, 3600), (min, 60, 60), (sec, 60, 1)];
    let fits = clock.iter().all(|&(n, end, _)| (0..end).contains(&n));
    (year >= 1970 && (1..=last).contains(&mday) && fits).then_some(())?;
    // The days from the civil date, in years that start in March (Howard
    // Hinnant's `days_from_civil`), here for 1969 on only.
    let y = year - i64::from(mon < 2);
    let (era, of_era) = (y / 400, y % 400);
    let of_year = (153 * ((i64::from(mon) + 10) % 12) + 2) / 5 + i64::from(mday) - 1;
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468;
    let secs = clock.iter().fold(days * 86_400, |sum, &(n, _, unit)| sum + i64::from(n) * unit);
    u64::try_from(secs).ok()
}

/// Whether `name` is a time zone name, as the entry writes it into the RAM
/// disk's clock file and `nails-init` reads it: `zoneinfo`'s relative path,
/// of letters, digits, `_`, `+`, `-` and `/`, with no empty, `.` or `..` part.
pub fn zone_name(name: &str) -> bool {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"_+-/".contains(&b);
    name.len() <= 64
        && name.bytes().all(plain)
        && name.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

#[cfg(test)]
#[path = "rtc_tests.rs"]
mod tests;
