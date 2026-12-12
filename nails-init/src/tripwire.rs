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
//!   its sectors written between the two reads, and for each write in
//!   flight the larger of [`WRITE_FLOOR`] and its queue's request limit.
//! - A read is clean when its excess is exactly 0, which
//!   proves no bypass whatever is in flight. Each second judges up to
//!   [`TRIES`] reads and stops at the first clean one. A long write is no
//!   alarm: a slow disk under a large copy may not be quiet for minutes.
//! - Discards on either device, a counter that goes down, and a device whose
//!   I/O is not counted are alarms too.
//!
//! Each second it also runs the effect probes, and until a user's process
//! comes it waits for the session's arrival (`effects.rs`).
//!
//! Every alarm and every error powers off: one line with the alarm's number,
//! on the console too (`StandardError=journal+console`), then the one way
//! out's sync and `reboot(RB_POWER_OFF)`. SIGTERM, which systemd-shutdown
//! sends at the end, needs a clean read within [`LAST_WAIT`]; one exits 0,
//! none is an alarm. The service manager's watchdog hears from it every
//! second, and the unit powers off when the tripwire fails, hangs or stops.
//! A watchdog ping that fails while PID 1 is systemd-shutdown is no alarm:
//! nobody reads the socket after systemd's hand-over, and systemd-shutdown
//! sends its SIGTERM only after its own sync. The tripwire samples on without
//! pings and takes the end read at that SIGTERM. A drop-in directory of the
//! unit in any unit directory at its start is an alarm too, and nails-init
//! refuses the drop-in forms systemd applies to it before the switch. The counter rule needs Linux 6.3 or later, where `d0` counts a
//! write at its completion; nails-init refuses an older kernel.
//!
//! ## Limits
//!
//! - After a bypass no read is clean again, so it shows at the next quiet
//!   read (alarm 5) or at the end (alarm 6). Under a long write that pauses
//!   never, that is when the write ends.
//! - Drop-ins the start check and nails-init cannot see: the vendor
//!   directories' `service.d`, which distributions ship (Fedora's
//!   `10-timeout-abort.conf`), and one that replaces `ExecStart=` in a unit
//!   directory under `/run` made after the switch.
//! - Root in the session can blind it without a power-off: turn the service
//!   watchdogs off (`systemctl service-watchdogs off`) and then stop the
//!   process, add a drop-in after its start (`FailureAction=none`), or turn
//!   a disk's `queue/iostats` off around a write and on again before the
//!   next read. Writes by passthrough commands are not counted by the block
//!   layer; the fence denies their nodes.

use crate::{disk, effects};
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
StandardError=journal+console
";

/// How long the tripwire waits between samples.
pub const TICK: Duration = Duration::from_secs(1);

/// How long the last sample at SIGTERM tries for a clean read.
pub const LAST_WAIT: Duration = Duration::from_secs(2);

/// The pause between the last sample's reads.
const LAST_PAUSE: Duration = Duration::from_millis(10);

/// How many reads each second makes, at most, to find a clean one.
pub const TRIES: usize = 64;

/// The fields of a `stat` line on the kernels the entry boots (6.3 on).
const STAT_FIELDS: usize = 17;

/// What the tripwire needs besides plain file reads.
pub trait Watch {
    /// Where the hidden system's tree starts: `/`, or a test's directory.
    fn root(&self) -> &Path;
    /// Wait up to `time` for SIGTERM: whether it came.
    fn wait_term(&self, time: Duration) -> io::Result<bool>;
    /// Send `state` to the service manager.
    fn notify(&self, state: &str) -> io::Result<()>;
    /// Open a node of the block (or character) device `dev`, made in
    /// `/run/nails` the first time, read-only, and close it again.
    fn open_node(&self, block: bool, dev: DevNum) -> io::Result<()>;
    /// `kexec_file_load(-1, -1, "", 0)`, a probe of whether a kexec may load.
    fn kexec_probe(&self) -> io::Result<()>;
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
    /// No clean sample came within [`LAST_WAIT`] at the end.
    Stalled,
    /// A drop-in directory of [`UNIT`] exists at the start.
    Overridden,
    /// This effect row failed (`effects.rs`).
    Effect(u8),
    /// No user's process came within [`effects::ARRIVAL`] seconds.
    NoArrival,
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
            Alarm::Effect(_) => 7,
            Alarm::NoArrival => 8,
            Alarm::Overridden => 9,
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

/// The sectors one write of `d0` in flight may have put on the disk at
/// least: dm does not split a write to the queue's `max_sectors_kb`, and
/// dm-crypt sends up to 1 MiB in one before Linux 6.10.
pub const WRITE_FLOOR: u64 = 2048;

impl Sample {
    /// The hidden disk's sectors written since the baseline beyond `d0`'s,
    /// `d0` read first; `None` when the disk is behind.
    pub fn excess(&self, base: &Baseline) -> Option<u64> {
        let disk = self.disk.written.checked_sub(base.disk.1.written)?;
        let d0 = self.d0[0].written.checked_sub(base.d0.1.written)?;
        disk.checked_sub(d0)
    }

    /// Whether it proves no bypass: an excess of exactly 0. A quiet read,
    /// with no write of `d0` in flight or completed while it was read, has
    /// a bound of 0 in [`judge`], so it is clean or an alarm. From
    /// Linux 6.3 on `d0` counts a write only after the disk did, and `d0` is
    /// read first, so the excess is the bypass plus what the disk completed
    /// ahead of `d0`, neither below 0.
    pub fn clean(&self, base: &Baseline) -> bool {
        self.excess(base) == Some(0)
    }
}

/// What the samples so far left to judge the next by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    /// The hidden disk's counters at the last sample.
    pub disk: Counters,
    /// `d0`'s counters at the last sample.
    pub d0: Counters,
}

impl Seen {
    /// Before the first sample: the baseline.
    pub fn start(base: &Baseline) -> Self {
        Self { disk: base.disk.1, d0: base.d0.1 }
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
        && previous.disk.written <= now.disk.written
        && base.disk.1.written <= now.disk.written
        && base.d0.1.written <= before.written;
    if !monotone {
        return Err(Alarm::Backwards);
    }
    let (disk_base, d0_base) = (base.disk.1, base.d0.1);
    if now.disk.discarded != disk_base.discarded || after.discarded != d0_base.discarded {
        return Err(Alarm::Discard);
    }
    let excess = now.excess(base).ok_or(Alarm::Excess)?;
    // A write of d0 that overlapped the reads either completed, and shows
    // in d0's counters between them, or is still in flight at a read: each
    // at most the larger of [`WRITE_FLOOR`] and the queue's request limit.
    // With none (a quiet read) the bound is 0.
    let in_flight = now.in_flight[0].max(now.in_flight[1]);
    let per_write = now.max_sectors_kb.saturating_mul(2).max(WRITE_FLOOR);
    let sent = after.written.saturating_sub(before.written);
    let bound = in_flight.saturating_mul(per_write).saturating_add(sent);
    if excess > bound {
        return Err(Alarm::Excess);
    }
    Ok(Seen { disk: now.disk, d0: after })
}

/// One read of the counters, in an order that makes a sample quiet only
/// when no write of `d0` overlapped it: `d0`'s writes in flight, `d0`'s
/// counters, the hidden disk's counters, `d0`'s writes in flight, `d0`'s
/// counters. The kernel adds a write's sectors before it takes the write
/// off the in-flight count, and a write of `d0` completes only after what
/// it sent to the disk did.
pub fn read(sys: &Sysfs, base: &Baseline) -> io::Result<Sample> {
    let (disk, d0) = (base.disk.0, base.d0.0);
    let in_flight_0 = writes_in_flight(&sys.attr(d0, "inflight")?)?;
    let d0_0 = stat(&sys.attr(d0, "stat")?)?;
    let disk_now = stat(&sys.attr(disk, "stat")?)?;
    let in_flight_1 = writes_in_flight(&sys.attr(d0, "inflight")?)?;
    let d0_1 = stat(&sys.attr(d0, "stat")?)?;
    let counted = sys.number(disk, "queue/iostats")? == 1 && sys.number(d0, "queue/iostats")? == 1;
    Ok(Sample {
        d0: [d0_0, d0_1],
        in_flight: [in_flight_0, in_flight_1],
        disk: disk_now,
        max_sectors_kb: sys.number(d0, "queue/max_sectors_kb")?,
        counted,
    })
}

/// Up to [`TRIES`] reads, each judged: the first clean one, else the last.
pub fn sample(sys: &Sysfs, base: &Baseline, mut seen: Seen) -> Result<(Seen, Sample), Alarm> {
    let mut now = read(sys, base).map_err(|_| Alarm::Unread)?;
    seen = judge(base, &seen, &now)?;
    for _ in 1..TRIES {
        if now.clean(base) {
            break;
        }
        now = read(sys, base).map_err(|_| Alarm::Unread)?;
        seen = judge(base, &seen, &now)?;
    }
    Ok((seen, now))
}

/// The hidden system's unit directories, where a drop-in directory of
/// [`UNIT`] could change it.
pub const UNIT_DIRS: [&str; 10] = [
    "/etc/systemd/system",
    "/run/systemd/system",
    "/run/systemd/transient",
    "/run/systemd/generator",
    "/run/systemd/generator.early",
    "/run/systemd/generator.late",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/etc/systemd/system.attached",
];

/// Whether a drop-in directory of [`UNIT`] exists in any unit directory.
pub fn overridden(w: &impl Watch) -> io::Result<bool> {
    for dir in UNIT_DIRS {
        let path = w.root().join(dir.trim_start_matches('/')).join(format!("{UNIT}.d"));
        match std::fs::symlink_metadata(path) {
            Ok(_) => return Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

/// Watch until SIGTERM: `Ok` after a clean last sample, else the alarm.
pub fn watch(w: &impl Watch) -> Result<(), Alarm> {
    if !matches!(overridden(w), Ok(false)) {
        return Err(Alarm::Overridden);
    }
    let text = std::fs::read_to_string(w.root().join(disk::BASELINE.trim_start_matches('/')));
    let base = baseline(&text.map_err(|_| Alarm::Unread)?).map_err(|_| Alarm::Unread)?;
    let sys = Sysfs { root: w.root().join("sys") };
    let (mut seen, _) = sample(&sys, &base, Seen::start(&base))?;
    let nvme = effects::nvme_bound(w).map_err(|_| Alarm::Effect(7))?;
    effects::check(w, &base, nvme)?;
    w.notify("READY=1").map_err(|_| Alarm::Unread)?;
    let mut pinging = true;
    let (mut tick, mut arrived) = (0, false);
    loop {
        let term = w.wait_term(TICK).map_err(|_| Alarm::Unread)?;
        let (judged, now) = sample(&sys, &base, seen)?;
        seen = judged;
        effects::check(w, &base, nvme)?;
        tick += 1;
        if !arrived {
            arrived = effects::arrived(w).map_err(|_| Alarm::Unread)?;
            if arrived {
                effects::record(w, &effects::arrival(w));
            } else if tick >= effects::ARRIVAL {
                effects::record(w, "no-arrival");
                return Err(Alarm::NoArrival);
            }
        }
        if term {
            return last(&sys, &base, seen, now);
        }
        if pinging && w.notify("WATCHDOG=1").is_err() {
            // Once systemd has handed over to systemd-shutdown nobody reads
            // the socket; sampling goes on until its SIGTERM. The kernel
            // closes the socket before it renames PID 1 in the same exec,
            // so the name may follow the failed ping by a moment.
            if !becomes_shutdown(w) {
                return Err(Alarm::Unread);
            }
            pinging = false;
        }
    }
}

/// How long a failed ping waits for PID 1's name to turn to
/// systemd-shutdown's.
pub const HAND_OVER: Duration = Duration::from_millis(500);

/// Whether PID 1 is, or within [`HAND_OVER`] becomes, systemd-shutdown.
fn becomes_shutdown(w: &impl Watch) -> bool {
    let pause = Duration::from_millis(10);
    for _ in 0..HAND_OVER.as_millis() / pause.as_millis() {
        if shutting_down(w) {
            return true;
        }
        std::thread::sleep(pause);
    }
    shutting_down(w)
}

/// Whether PID 1 is systemd-shutdown, by `/proc/1/comm`. A name that cannot
/// be read is not.
pub fn shutting_down(w: &impl Watch) -> bool {
    let comm = std::fs::read_to_string(w.root().join("proc/1/comm"));
    matches!(comm, Ok(comm) if crate::guard::is_shutdown(&comm))
}

/// The end: `now`, and reads after it, each judged, until a clean one, for
/// at most [`LAST_WAIT`].
fn last(sys: &Sysfs, base: &Baseline, mut seen: Seen, mut now: Sample) -> Result<(), Alarm> {
    let tries = LAST_WAIT.as_millis() / LAST_PAUSE.as_millis();
    for _ in 0..tries {
        if now.clean(base) {
            return Ok(());
        }
        std::thread::sleep(LAST_PAUSE);
        now = read(sys, base).map_err(|_| Alarm::Unread)?;
        seen = judge(base, &seen, &now)?;
    }
    if now.clean(base) { Ok(()) } else { Err(Alarm::Stalled) }
}

/// The tripwire's console line for `alarm`.
pub fn line(alarm: Alarm) -> String {
    match alarm {
        Alarm::Effect(row) => format!("nails-init: tripwire {}.{row}", alarm.number()),
        _ => format!("nails-init: tripwire {}", alarm.number()),
    }
}

#[cfg(test)]
#[path = "tripwire_tests.rs"]
pub(crate) mod tests;
