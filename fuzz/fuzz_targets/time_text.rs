// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The time text NAILS reads: an RFC 3339 timestamp from the state file or a
//! log line.
//!
//! The input is the text. A timestamp that is read is written back in both of
//! NAILS's forms, and each reads again as the same instant unless the offset
//! carried it outside the years 0 to 9999; the state file's serde form matches.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nails_base::time::Timestamp;

fuzz_target!(|data: &[u8]| timestamp(&String::from_utf8_lossy(data)));

fn timestamp(text: &str) {
    let Ok(instant) = Timestamp::parse_rfc3339(text) else {
        return;
    };
    let z = instant.to_rfc3339_z();
    assert_eq!(serde_json::to_string(&instant).unwrap(), format!("\"{z}\""));
    // An offset can carry a time read in year 9999 into year 10000, or one
    // read in year 0 into year -1, whose forms have a sign (`+10000`,
    // `-0001`), which the reading refuses, as it refuses any year that is not
    // four digits.
    if z.starts_with(['+', '-']) {
        assert!(Timestamp::parse_rfc3339(&z).is_err(), "{text:?}");
        return;
    }
    assert_eq!(Timestamp::parse_rfc3339(&z), Ok(instant), "{text:?}");
    assert_eq!(
        Timestamp::parse_rfc3339(&instant.to_rfc3339()),
        Ok(instant),
        "{text:?}"
    );
}
