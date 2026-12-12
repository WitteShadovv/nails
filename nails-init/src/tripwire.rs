// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The tripwire: nails-init's mode in the hidden session that detects a
//! write to the hidden disk that did not come through `d0`, the only way the
//! fence leaves to it. It does not prevent one: the fence does. It finds a
//! write that bypassed the fence, and powers off.
//!
//! systemd starts it from [`UNIT`], which the posture writes, as the hidden
//! root's copy of nails-init with the argument `tripwire` (the guard admits
//! the mode only as a child of PID 1). Each second it reads the counters of
//! `d0` and of the hidden disk and judges them against the baseline that
//! nails-init kept before the hidden root mounted:
//!
//! - A quiet sample, with no write in flight on `d0` at either of two reads
//!   and `d0`'s counters equal at both, must show the hidden disk's written
//!   sectors grown by exactly `d0`'s since the baseline. The reads are in
//!   the order of [`read`], so a write of `d0` that completes or starts
//!   between them makes the sample not quiet; it never shows as an excess.
//! - Under load the excess may not pass what `d0` sent while it was read:
//!   its sectors written between the two reads, and its writes in flight
//!   times its queue's `max_sectors_kb`. Each second tries [`TRIES`]
//!   times for a quiet sample. A long write is no alarm: a slow disk under
//!   a large copy may not be quiet for minutes. A bypass smaller than that
//!   slack, made while the writes never pause, shows at the next quiet
//!   sample, and the end needs one.
//! - Discards on either device, a counter that goes down, and a device whose
//!   I/O is not counted are alarms too.
//!
//! Every alarm and every error powers off: one console line with the
//! alarm's number, then the one way out's sync and `reboot(RB_POWER_OFF)`.
//! SIGTERM, which systemd-shutdown sends at the end, gets a last quiet
//! sample, read again for up to [`LAST_WAIT`]; a clean one exits 0, and
//! none at all is an alarm. The service manager's watchdog hears from it every
//! second, and the unit powers off when the tripwire fails, hangs or stops.

use crate::disk;
use nails_fence::sysfs::{DevNum, Sysfs};
use std::io;
use std::path::Path;
use std::time::Duration;

/// The tripwire's unit, in `/run/systemd/system.control`.
pub const UNIT: &str = "nails-tripwire.service";

/// [`UNIT`]'s text.
pub const UNIT_TEXT: &str = "[Unit]
Description=Hidden disk write watch
DefaultDependencies=no
IgnoreOnIsolate=yes
FailureAction=poweroff-force
SuccessAction=poweroff-force

[Service]
Type=notify
NotifyAccess=main
ExecStart=/usr/local/sbin/nails-init tripwire
WatchdogSec=5
TimeoutStartSec=10s
Restart=no
";

/// How long the tripwire waits between samples.
pub const TICK: Duration = Duration::from_secs(1);

/// How long the last sample at SIGTERM tries for a quiet one.
pub const LAST_WAIT: Duration = Duration::from_secs(2);

/// The pause between the last sample's reads.
const LAST_PAUSE: Duration = Duration::from_millis(10);

/// How many reads each second makes, at most, to find a quiet sample.
pub const TRIES: usize = 64;

/// The fields of a `stat` line on the kernels the entry boots (6.1 on).
const STAT_FIELDS: usize = 17;

/// What the tripwire needs besides plain file reads.
pub trait Watch {
    /// Where the hidden system's tree starts: `/`, or a test's directory.
    fn root(&self) -> &Path;
    /// Wait up to `time` for SIGTERM: whether it came.
    fn wait_term(&self, time: Duration) -> io::Result<bool>;
    /// Send `state` to the service manager.
    fn notify(&self, state: &str) -> io::Result<()>;
}

/// Why the tripwire powers off. The console line names only its number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alarm {
    /// A counter, the baseline or the service manager could not be read or
    /// reached.
    Unread,
    /// A device's I/O is not counted.
    Uncounted,
    /// A counter went down.
    Backwards,
    /// A discard on the hidden disk or on `d0`.
    Discard,
    /// The hidden disk took writes that `d0` did not send.
    Excess,
    /// No quiet sample came within [`LAST_WAIT`] at the end.
    Stalled,
}

impl Alarm {
    /// The alarm's number on the console.
    pub fn number(self) -> u8 {
        match self {
            Alarm::Unread => 1,
            Alarm::Uncounted => 2,
            Alarm::Backwards => 3,
            Alarm::Discard => 4,
            Alarm::Excess => 5,
            Alarm::Stalled => 6,
        }
    }
}

/// The counters of one device, in 512-byte sectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counters {
    /// Sectors written.
    pub written: u64,
    /// Sectors discarded.
    pub discarded: u64,
}

fn malformed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "a malformed counter line")
}

/// The counters of a `stat` line. Every field must be a number and all
/// [`STAT_FIELDS`] must be there: a missing one is an error, never 0.
pub fn stat(text: &str) -> io::Result<Counters> {
    let fields: Vec<u64> = text
        .split_whitespace()
        .map(|f| f.parse().map_err(|_| malformed()))
        .collect::<Result<_, _>>()?;
    match (fields.len(), fields.get(6), fields.get(13)) {
        (STAT_FIELDS, Some(&written), Some(&discarded)) => Ok(Counters { written, discarded }),
        _ => Err(malformed()),
    }
}

/// The writes in flight of an `inflight` line: reads, then writes.
pub fn writes_in_flight(text: &str) -> io::Result<u64> {
    let fields: Vec<u64> = text
        .split_whitespace()
        .map(|f| f.parse().map_err(|_| malformed()))
        .collect::<Result<_, _>>()?;
    match fields.as_slice() {
        [_, writes] => Ok(*writes),
        _ => Err(malformed()),
    }
}

/// The counters nails-init kept before the hidden root mounted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Baseline {
    /// The hidden disk and its counters.
    pub disk: (DevNum, Counters),
    /// `d0` and its counters.
    pub d0: (DevNum, Counters),
}

/// The baseline file's two lines, the hidden disk's then `d0`'s, each the
/// device's number and its `stat` (`disk::baseline`).
pub fn baseline(text: &str) -> io::Result<Baseline> {
    let line = |line: &str| -> io::Result<(DevNum, Counters)> {
        let (dev, rest) = line.split_once(' ').ok_or_else(malformed)?;
        Ok((DevNum::parse(dev)?, stat(rest)?))
    };
    match text.lines().collect::<Vec<_>>().as_slice() {
        [disk, d0] => Ok(Baseline { disk: line(disk)?, d0: line(d0)? }),
        _ => Err(malformed()),
    }
}

/// One sample: `d0`'s counters and writes in flight before and after the
/// hidden disk's counters were read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    /// The second of the sample, counted from the tripwire's start.
    pub tick: u64,
    /// `d0`'s counters, before and after.
    pub d0: [Counters; 2],
    /// `d0`'s writes in flight, before and after.
    pub in_flight: [u64; 2],
    /// The hidden disk's counters.
    pub disk: Counters,
    /// `d0`'s queue's `max_sectors_kb`.
    pub max_sectors_kb: u64,
    /// Whether both devices count their I/O (`queue/iostats` 1).
    pub counted: bool,
}

impl Sample {
    /// No write of `d0` was in flight or completed while it was read.
    pub fn quiet(&self) -> bool {
        self.in_flight == [0, 0] && self.d0[0] == self.d0[1]
    }
}

/// What the samples so far left to judge the next by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    /// The second of the last quiet sample.
    pub quiet: u64,
    /// The hidden disk's counters at the last sample.
    pub disk: Counters,
    /// `d0`'s counters at the last sample.
    pub d0: Counters,
}

impl Seen {
    /// Before the first sample: the baseline, quiet at second 0.
    pub fn start(base: &Baseline) -> Self {
        Self { quiet: 0, disk: base.disk.1, d0: base.d0.1 }
    }
}

/// Judge `now` against the baseline and the samples before it.
pub fn judge(base: &Baseline, previous: &Seen, now: &Sample) -> Result<Seen, Alarm> {
    if !now.counted {
        return Err(Alarm::Uncounted);
    }
    let [before, after] = now.d0;
    let monotone = previous.d0.written <= before.written
        && before.written <= after.written
        && previous.disk.written <= now.disk.written;
    if !monotone {
        return Err(Alarm::Backwards);
    }
    let (disk_base, d0_base) = (base.disk.1, base.d0.1);
    if now.disk.discarded != disk_base.discarded || after.discarded != d0_base.discarded {
        return Err(Alarm::Discard);
    }
    let disk = now.disk.written.checked_sub(disk_base.written).ok_or(Alarm::Backwards)?;
    let d0 = before.written.checked_sub(d0_base.written).ok_or(Alarm::Backwards)?;
    let excess = disk.checked_sub(d0).ok_or(Alarm::Excess)?;
    let mut quiet = previous.quiet;
    if now.quiet() {
        if excess != 0 {
            return Err(Alarm::Excess);
        }
        quiet = now.tick;
    } else {
        // A write of d0 that overlapped the reads either completed, and
        // shows in d0's counters between them, or is still in flight at the
        // second read, at most `max_sectors_kb` each.
        let in_flight = now.in_flight[0].max(now.in_flight[1]);
        let sent = after.written.saturating_sub(before.written);
        let bound =
            in_flight.saturating_mul(now.max_sectors_kb).saturating_mul(2).saturating_add(sent);
        if excess > bound {
            return Err(Alarm::Excess);
        }
    }
    Ok(Seen { quiet, disk: now.disk, d0: after })
}

/// One read of the counters, in an order that makes a sample quiet only
/// when no write of `d0` overlapped it: `d0`'s writes in flight, `d0`'s
/// counters, the hidden disk's counters, `d0`'s writes in flight, `d0`'s
/// counters. The kernel adds a write's sectors before it takes the write
/// off the in-flight count, and a write of `d0` completes only after what
/// it sent to the disk did.
pub fn read(sys: &Sysfs, base: &Baseline, tick: u64) -> io::Result<Sample> {
    let (disk, d0) = (base.disk.0, base.d0.0);
    let in_flight_0 = writes_in_flight(&sys.attr(d0, "inflight")?)?;
    let d0_0 = stat(&sys.attr(d0, "stat")?)?;
    let disk_now = stat(&sys.attr(disk, "stat")?)?;
    let in_flight_1 = writes_in_flight(&sys.attr(d0, "inflight")?)?;
    let d0_1 = stat(&sys.attr(d0, "stat")?)?;
    let counted = sys.number(disk, "queue/iostats")? == 1 && sys.number(d0, "queue/iostats")? == 1;
    Ok(Sample {
        tick,
        d0: [d0_0, d0_1],
        in_flight: [in_flight_0, in_flight_1],
        disk: disk_now,
        max_sectors_kb: sys.number(d0, "queue/max_sectors_kb")?,
        counted,
    })
}

/// The first quiet one of up to [`TRIES`] reads, else the last.
pub fn sample(sys: &Sysfs, base: &Baseline, tick: u64) -> io::Result<Sample> {
    let mut last = read(sys, base, tick)?;
    for _ in 1..TRIES {
        if last.quiet() {
            break;
        }
        last = read(sys, base, tick)?;
    }
    Ok(last)
}

/// Watch until SIGTERM: `Ok` after a clean last sample, else the alarm.
pub fn watch(w: &impl Watch) -> Result<(), Alarm> {
    let text = std::fs::read_to_string(w.root().join(disk::BASELINE.trim_start_matches('/')));
    let base = baseline(&text.map_err(|_| Alarm::Unread)?).map_err(|_| Alarm::Unread)?;
    let sys = Sysfs { root: w.root().join("sys") };
    let mut seen =
        judge(&base, &Seen::start(&base), &sample(&sys, &base, 0).map_err(|_| Alarm::Unread)?)?;
    w.notify("READY=1").map_err(|_| Alarm::Unread)?;
    let mut tick = 0;
    loop {
        tick += 1;
        let term = w.wait_term(TICK).map_err(|_| Alarm::Unread)?;
        let now = sample(&sys, &base, tick).map_err(|_| Alarm::Unread)?;
        seen = judge(&base, &seen, &now)?;
        if term {
            return last(&sys, &base, seen, now, tick);
        }
        w.notify("WATCHDOG=1").map_err(|_| Alarm::Unread)?;
    }
}

/// The end: `now` judged, and read again until a quiet one, for at most
/// [`LAST_WAIT`]; every read is judged.
fn last(
    sys: &Sysfs,
    base: &Baseline,
    mut seen: Seen,
    mut now: Sample,
    tick: u64,
) -> Result<(), Alarm> {
    let tries = LAST_WAIT.as_millis() / LAST_PAUSE.as_millis();
    for _ in 0..tries {
        if now.quiet() {
            return Ok(());
        }
        std::thread::sleep(LAST_PAUSE);
        now = read(sys, base, tick).map_err(|_| Alarm::Unread)?;
        seen = judge(base, &seen, &now)?;
    }
    if now.quiet() { Ok(()) } else { Err(Alarm::Stalled) }
}

/// The tripwire's console line for `alarm`.
pub fn line(alarm: Alarm) -> String {
    format!("nails-init: tripwire {}", alarm.number())
}

#[cfg(test)]
#[path = "tripwire_tests.rs"]
mod tests;
