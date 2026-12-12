// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The decoy's clock convention in the hidden root, at every entry: the
//! hardware clock's mode in `/etc/adjtime` and the time zone's link
//! `/etc/localtime`. A dual-boot decoy that keeps the hardware clock in
//! local time then keeps it, and the session shows the decoy's time zone.
//! Both are written inside the hidden root (links resolve in it); the
//! configuration carries them only for a system that does not set its
//! own.

use crate::exit::Why;
use nails_fence::conf::Clock;
use rustix::fs::{Mode, OFlags, ResolveFlags};
use std::io::{self, Write};
use std::path::Path;

/// `/etc/adjtime` for `local`: no drift known, and the mode on its third
/// line.
pub fn adjtime(local: bool) -> String {
    format!("0.0 0 0.0\n0\n{}\n", if local { "LOCAL" } else { "UTC" })
}

fn resolve() -> ResolveFlags {
    ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV
}

/// Write `clock` into the hidden root at `sysroot`: `etc/adjtime`, and
/// `etc/localtime` as a link to the zone's file where the root has that
/// zone (else the link stays as it is).
pub fn apply(sysroot: &Path, clock: Option<&Clock>) -> Result<(), Why> {
    let Some(clock) = clock else { return Ok(()) };
    write(sysroot, clock).map_err(|_| Why::Clock)
}

fn write(sysroot: &Path, clock: &Clock) -> io::Result<()> {
    let root = rustix::fs::open(
        sysroot,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let flags =
        OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let file =
        rustix::fs::openat2(&root, "etc/adjtime", flags, Mode::from_raw_mode(0o644), resolve())?;
    std::fs::File::from(file).write_all(adjtime(clock.local).as_bytes())?;
    let Some(zone) = &clock.zone else { return Ok(()) };
    let target = format!("usr/share/zoneinfo/{zone}");
    match rustix::fs::openat2(
        &root,
        &target,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        resolve(),
    ) {
        Ok(_) => {}
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(e) => return Err(e.into()),
    }
    let etc = rustix::fs::openat2(
        &root,
        "etc",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        resolve(),
    )?;
    let link = format!("../{target}");
    match rustix::fs::unlinkat(&etc, "localtime.nails", rustix::fs::AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    rustix::fs::symlinkat(link.as_str(), &etc, "localtime.nails")?;
    rustix::fs::renameat(&etc, "localtime.nails", &etc, "localtime")?;
    Ok(())
}

#[cfg(test)]
#[path = "clock_tests.rs"]
mod tests;
