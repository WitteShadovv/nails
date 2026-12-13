// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The hidden disk, found by what it holds, never by its name or its bus.
//! Of the whole disks with hardware below them, it is the one whose
//! capacity is the configuration's, whose partition of the configuration's
//! number (in the hidden kernel's own sysfs) contains the range, or which
//! has no partition at all for a range on the whole disk, and whose range
//! starts with the configuration's 4 KiB. nails-init looks every 100 ms for
//! 60 s, since a real disk can take that long to link up after the kexec
//! (a SATA disk waking from a low-power link state, a controller retrying
//! its reset), and waits for no other disk. No such disk within the wait,
//! or two, stops. A disk of the configuration's capacity whose layout or
//! first bytes are final and differ stops at once with its own reason: no
//! longer wait would change it. Only a partition the kernel does not show
//! yet is waited for.

use crate::exit::{Kernel, Why};
use crate::{at, modules, node, sysfs};
use nails_fence::conf::{Conf, MATCH};
use nails_fence::range::{self, HiddenRange, Span};
use nails_fence::sysfs::{DevNum, Sysfs};
use std::io;
use std::time::Duration;

/// How often, and how many times, nails-init looks: every 100 ms for 60 s.
const POLL: Duration = Duration::from_millis(100);
const POLLS: u32 = 600;

/// The bytes of a sector, the unit of the configuration's numbers.
const SECTOR: u64 = 512;

/// Where the counters of the hidden disk and of `d0` are kept, in
/// nails-init's directory.
pub const BASELINE: &str = "/run/nails/baseline";

/// The hidden disk and the range on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hidden {
    /// The whole disk.
    pub disk: DevNum,
    /// The range, in sectors of the whole disk, checked against its
    /// partition.
    pub range: HiddenRange,
}

/// The block devices sysfs shows, each with the disk it is a partition of.
fn devices(sys: &Sysfs) -> io::Result<Vec<(DevNum, Option<DevNum>)>> {
    let mut devices = Vec::new();
    for (dev, _) in sys.devices()? {
        devices.push((dev, sys.parent(dev)?));
    }
    Ok(devices)
}

/// The whole disks with hardware below them.
pub fn whole_disks(sys: &Sysfs) -> io::Result<Vec<DevNum>> {
    let mut disks = Vec::new();
    for (dev, parent) in devices(sys)? {
        if parent.is_none() && sys.is_hardware(dev)? {
            disks.push(dev);
        }
    }
    Ok(disks)
}

/// Find the hidden disk. A look that fails decides nothing, so a disk the
/// kernel is still adding is looked at again at the next poll. When the
/// configuration loads the NVMe driver, the hidden disk's controller must be
/// the one NVMe controller bound.
pub fn find(k: &impl Kernel, conf: &Conf) -> Result<Hidden, Why> {
    for poll in 0..POLLS {
        if poll > 0 {
            k.sleep(POLL);
        }
        if let Ok((found, differs)) = look(k, conf) {
            match found.as_slice() {
                [] if differs => return Err(Why::Mismatch),
                [] => {}
                [hidden] => return one_controller(k, conf).map(|()| *hidden),
                _ => return Err(Why::TwoDisks),
            }
        }
    }
    Err(Why::NoDisk)
}

/// Invariant 9: with the NVMe driver loaded, exactly one NVMe controller is
/// bound, the hidden disk's, by `/sys/class/nvme`. This only detects: the
/// controllers are bound already. Every other NVMe controller is one of the
/// configuration's `nobind` functions, kept from the driver before it
/// loaded ([`modules::load`]).
fn one_controller(k: &impl Kernel, conf: &Conf) -> Result<(), Why> {
    if !modules::loads(conf, "nvme") {
        return Ok(());
    }
    let bound = std::fs::read_dir(at(k, "/sys/class/nvme")).map_err(|_| Why::Storage)?;
    match bound.count() {
        1 => Ok(()),
        _ => Err(Why::Storage),
    }
}

/// What a disk of the configuration's capacity shows of the hidden range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shows {
    /// It holds the range.
    Holds(HiddenRange),
    /// Its partition of the configuration's number is not shown (yet).
    Absent,
    /// Its layout or first bytes differ, and will not change by waiting.
    Differs,
}

/// Every disk that holds the hidden range now, and whether a disk of the
/// configuration's capacity differs for good.
fn look(k: &impl Kernel, conf: &Conf) -> io::Result<(Vec<Hidden>, bool)> {
    let sys = sysfs(k);
    let mut found = Vec::new();
    let mut differs = false;
    for disk in whole_disks(&sys)? {
        let capacity = sys.number(disk, "size")?;
        if capacity != conf.disk.capacity {
            continue;
        }
        match holds(k, &sys, conf, disk, capacity)? {
            Shows::Holds(range) => found.push(Hidden { disk, range }),
            Shows::Absent => {}
            Shows::Differs => differs = true,
        }
    }
    Ok((found, differs))
}

/// What `disk` shows of the hidden range.
fn holds(
    k: &impl Kernel,
    sys: &Sysfs,
    conf: &Conf,
    disk: DevNum,
    capacity: u64,
) -> io::Result<Shows> {
    let node = node(k, true, disk)?;
    if conf.disk.partition == 0 {
        // A range on the whole disk needs a disk with no partition table,
        // and the kernel may still be reading one it does not show yet: it
        // reads the table again and shows every partition before it returns.
        k.rescan(&node)?;
    }
    let mut partitions = Vec::new();
    for (dev, parent) in devices(sys)? {
        if parent == Some(disk) {
            let span = Span { start: sys.number(dev, "start")?, len: sys.number(dev, "size")? };
            partitions.push((sys.number(dev, "partition")?, span));
        }
    }
    let partition = match conf.disk.partition {
        0 => None,
        number => match partitions.iter().find(|(n, _)| *n == u64::from(number)) {
            Some(&(_, span)) => Some(span),
            None => return Ok(Shows::Absent),
        },
    };
    let want = Span { start: conf.disk.start, len: conf.disk.len };
    let Ok(range) = range::inside(want, partition, capacity, !partitions.is_empty()) else {
        return Ok(Shows::Differs);
    };
    let offset = range.span().start.checked_mul(SECTOR);
    let offset = offset.ok_or_else(|| io::Error::other("a range past the end of u64"))?;
    let mut first = vec![0; MATCH];
    k.read_at(&node, offset, &mut first)?;
    Ok(if first == conf.first { Shows::Holds(range) } else { Shows::Differs })
}

/// Keep the counters of the hidden disk and of `d0` from before the hidden
/// root mounts, one line each: the device's number and its `stat`.
pub fn baseline(k: &impl Kernel, disk: DevNum, d0: DevNum) -> Result<(), Why> {
    let sys = sysfs(k);
    let mut lines = String::new();
    for dev in [disk, d0] {
        let stat = sys.attr(dev, "stat").map_err(|_| Why::Baseline)?;
        lines.push_str(&format!("{dev} {stat}\n"));
    }
    std::fs::write(at(k, BASELINE), lines).map_err(|_| Why::Baseline)
}

#[cfg(test)]
#[path = "disk_tests.rs"]
mod tests;
