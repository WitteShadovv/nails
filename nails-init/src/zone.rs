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
use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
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

/// Whether `name` is a time zone name, as the entry writes it.
pub use nails_fence::rtc::zone_name;

/// The clock convention the file's `text` says, `None` for anything but
/// one line in [`FILE`]'s form.
pub fn parse(text: &str) -> Option<Clock> {
    let line = text.strip_suffix('\n')?;
    let (mode, zone) = line.split_once(' ').map_or((line, None), |(mode, zone)| (mode, Some(zone)));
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
    let lines: Vec<&str> = existing.map_or_else(Vec::new, |text| text.lines().take(2).collect());
    match lines.as_slice() {
        [drift, epoch] => format!("{drift}\n{epoch}\n{mode}\n"),
        _ => format!("0.0 0 0.0\n0\n{mode}\n"),
    }
}

const RESOLVE: ResolveFlags =
    ResolveFlags::IN_ROOT.union(ResolveFlags::NO_MAGICLINKS).union(ResolveFlags::NO_XDEV);

/// Write `clock` into the hidden root at `sysroot`: `etc/adjtime`, and
/// `etc/localtime` as a link to the zone's file where the root has that
/// zone (else the link stays as it is). Each only where it differs, each
/// through a new name renamed over the old one.
pub fn apply(sysroot: &Path, clock: Option<&Clock>) -> Result<(), Why> {
    clock.map_or(Ok(()), |clock| write(sysroot, clock).map_err(|_| Why::Zone))
}

/// The bytes of `name` in `etc`, at most 4 KiB, `None` where it does not
/// exist. A link (NixOS's) or a FIFO is an error.
fn read_small(etc: &OwnedFd, name: &str) -> io::Result<Option<String>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = match rustix::fs::openat(etc, name, flags, Mode::empty()) {
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        file => file?,
    };
    if rustix::fs::fstat(&file)?.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(io::Error::other("not a file"));
    }
    let mut text = String::new();
    std::fs::File::from(file).take(4096).read_to_string(&mut text)?;
    Ok(Some(text))
}

/// The directory `path` below `dir`, open for lookups: what is no directory
/// is refused here.
fn open_dir(dir: impl AsFd, path: &Path, resolve: ResolveFlags) -> io::Result<OwnedFd> {
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    Ok(openat2(dir, path, flags, Mode::empty(), resolve)?)
}

fn write(sysroot: &Path, clock: &Clock) -> io::Result<()> {
    let root = open_dir(CWD, sysroot, ResolveFlags::empty())?;
    let etc = open_dir(&root, Path::new("etc"), RESOLVE)?;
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
    match openat2(&root, &target, OFlags::PATH | OFlags::CLOEXEC, Mode::empty(), RESOLVE) {
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        found => found?,
    };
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
    Ok(rustix::fs::renameat(&etc, "localtime.nails", &etc, "localtime")?)
}

#[cfg(test)]
#[path = "zone_tests.rs"]
mod tests;
