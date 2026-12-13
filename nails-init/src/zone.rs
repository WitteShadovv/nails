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
use rustix::fd::OwnedFd;
use rustix::fs::{Mode, OFlags, ResolveFlags};
use std::io::{self, Read, Write};
use std::path::Path;

/// Where the entry puts the decoy's clock convention in the RAM disk: one
/// line, `local` or `utc`, then a space and the zone's name if it has one.
/// No file: a system that sets its own (NixOS).
pub const FILE: &str = "/clock";

/// The decoy's clock convention: the hardware clock in local time, and the
/// time zone's name below `/usr/share/zoneinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clock {
    /// The hardware clock keeps local time.
    pub local: bool,
    /// The time zone, such as `Europe/Zurich`.
    pub zone: Option<String>,
}

/// Whether `name` is a time zone name: `zoneinfo`'s relative path, of
/// letters, digits, `_`, `+`, `-` and `/`, with no empty, `.` or `..` part.
pub fn zone_name(name: &str) -> bool {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"_+-/".contains(&b);
    name.len() <= 64
        && name.bytes().all(plain)
        && name.split('/').all(|p| !matches!(p, "" | "." | ".."))
}

/// The clock convention the file's `text` says, `None` for anything but
/// one line in [`FILE`]'s form.
pub fn parse(text: &str) -> Option<Clock> {
    let line = text.strip_suffix('\n')?;
    let (mode, zone) = match line.split_once(' ') {
        Some((mode, zone)) => (mode, Some(zone)),
        None => (line, None),
    };
    let local = match mode {
        "local" => true,
        "utc" => false,
        _ => return None,
    };
    if zone.is_some_and(|zone| !zone_name(zone)) {
        return None;
    }
    Some(Clock { local, zone: zone.map(String::from) })
}

/// The clock convention the RAM disk carries at [`FILE`] (under `root`):
/// `None` without the file; a file that does not read or parse stops.
pub fn read(root: &Path) -> Result<Option<Clock>, Why> {
    match std::fs::read_to_string(root.join(FILE.trim_start_matches('/'))) {
        Ok(text) => parse(&text).map(Some).ok_or(Why::Zone),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Why::Zone),
    }
}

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
