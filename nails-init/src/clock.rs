// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The image's expiry. The entry writes the hardware clock's reading into
//! the configuration as the image forms (its `rtc` line). nails-init reads
//! the same clock the same way, before it loads any other module, opens a
//! disk or uses a key, and stops when the image is stale: older than
//! [`BOUND`], or formed when the clock read later than it reads now by more
//! than [`SKEW`], as a clock that was set back or runs backwards shows. A
//! clock it cannot read stops it too.
//!
//! Both readings are the clock's own, counted the one way nails-fence counts
//! them ([`nails_fence::rtc::seconds`]): no system clock enters, so a clock
//! kept in local time compares as one kept in UTC. The bound is a constant,
//! which nothing read at run time lengthens or shortens.

use crate::at;
use crate::exit::{Kernel, Why};
use nails_fence::conf::Conf;

/// The longest an image may wait between its formation and this check, by
/// the hardware clock: fifteen minutes.
pub const BOUND: u64 = 15 * 60;
/// How much earlier than at the image's formation the clock may read: the
/// whole seconds both readings drop, and a small correction of the clock by
/// the running kernel before the restart.
pub const SKEW: u64 = 60;

/// Whether an image formed when the clock read `formed` may go on now that
/// it reads `now`: no more than [`BOUND`] later, no more than [`SKEW`]
/// earlier.
pub fn fresh(formed: u64, now: u64) -> bool {
    match now.checked_sub(formed) {
        Some(age) => age <= BOUND,
        None => formed - now <= SKEW,
    }
}

/// Load the clock driver's modules (the `rtcmodule` lines, in order), read
/// the clock through the kernel's seam, and judge the image by the
/// configuration's reading: a module that does not load, a clock that does
/// not read and a time that does not count stop ([`Why::Clock`]), and so
/// does a stale image ([`Why::Stale`]).
pub fn check(k: &impl Kernel, conf: &Conf) -> Result<(), Why> {
    for path in &conf.rtc_modules {
        k.load_module(&at(k, path)).map_err(|_| Why::Clock)?;
    }
    let time = k.rtc().map_err(|_| Why::Clock)?;
    let now = nails_fence::rtc::seconds(&time).ok_or(Why::Clock)?;
    if !fresh(conf.rtc, now) {
        return Err(Why::Stale);
    }
    Ok(())
}

#[cfg(test)]
#[path = "clock_tests.rs"]
mod tests;
