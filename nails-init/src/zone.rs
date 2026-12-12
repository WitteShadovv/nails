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
use rustix::fd::OwnedFd;
use rustix::fs::{Mode, OFlags, ResolveFlags};
use std::io::{self, Read, Write};
use std::path::Path;

/// `/etc/adjtime` with `local`'s mode on its third line, keeping the drift
/// lines of `existing` where it has them.
pub fn adjtime(existing: Option<&str>, local: bool) -> String {
    let mode = if local { "LOCAL" } else { "UTC" };
    let lines: Vec<&str> = match existing {
        Some(text) => text.lines().take(2).collect(),
        None => Vec::new(),
    };
    match lines.as_slice() {
        [drift, epoch] => format!("{drift}\n{epoch}\n{mode}\n"),
        _ => format!("0.0 0 0.0\n0\n{mode}\n"),
    }
}

fn resolve() -> ResolveFlags {
    ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV
}

/// Write `clock` into the hidden root at `sysroot`: `etc/adjtime`, and
/// `etc/localtime` as a link to the zone's file where the root has that
/// zone (else the link stays as it is). Each only where it differs, each
/// through a new name renamed over the old one.
pub fn apply(sysroot: &Path, clock: Option<&Clock>) -> Result<(), Why> {
    let Some(clock) = clock else { return Ok(()) };
    write(sysroot, clock).map_err(|_| Why::Zone)
}

/// The bytes of `name` in `etc`, at most 4 KiB, `None` where it does not
/// exist. A link (NixOS's) or a FIFO is an error.
fn read_small(etc: &OwnedFd, name: &str) -> io::Result<Option<String>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = match rustix::fs::openat(etc, name, flags, Mode::empty()) {
        Ok(file) => file,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if rustix::fs::fstat(&file)?.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(io::Error::other("not a file"));
    }
    let mut text = String::new();
    std::fs::File::from(file).take(4096).read_to_string(&mut text)?;
    Ok(Some(text))
}

fn write(sysroot: &Path, clock: &Clock) -> io::Result<()> {
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let root = rustix::fs::open(sysroot, flags, Mode::empty())?;
    let etc = rustix::fs::openat2(&root, "etc", flags, Mode::empty(), resolve())?;
    let existing = read_small(&etc, "adjtime")?;
    let wanted = adjtime(existing.as_deref(), clock.local);
    if existing.as_deref() != Some(wanted.as_str()) {
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let file = rustix::fs::openat(&etc, "adjtime.nails", flags, Mode::from_raw_mode(0o644))?;
        std::fs::File::from(file).write_all(wanted.as_bytes())?;
        rustix::fs::renameat(&etc, "adjtime.nails", &etc, "adjtime")?;
    }
    let Some(zone) = &clock.zone else { return Ok(()) };
    let target = format!("usr/share/zoneinfo/{zone}");
    let flags = OFlags::PATH | OFlags::CLOEXEC;
    match rustix::fs::openat2(&root, &target, flags, Mode::empty(), resolve()) {
        Ok(_) => {}
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(e) => return Err(e.into()),
    }
    let link = format!("../{target}");
    match rustix::fs::readlinkat(&etc, "localtime", Vec::new()) {
        Ok(now) if now.as_bytes() == link.as_bytes() => return Ok(()),
        Ok(_) | Err(rustix::io::Errno::NOENT | rustix::io::Errno::INVAL) => {}
        Err(e) => return Err(e.into()),
    }
    match rustix::fs::unlinkat(&etc, "localtime.nails", rustix::fs::AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(e) => return Err(e.into()),
    }
    rustix::fs::symlinkat(link.as_str(), &etc, "localtime.nails")?;
    rustix::fs::renameat(&etc, "localtime.nails", &etc, "localtime")?;
    Ok(())
}

#[cfg(test)]
#[path = "zone_tests.rs"]
mod tests;
