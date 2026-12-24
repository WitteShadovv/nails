// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The clone's busy check: no package manager at work and no offline update
//! pending on the system it copies, asked without mounting anything and
//! without changing an access time.

use super::{LOCKS, MARKERS, automount, look, refused};
use crate::Refusal;
use std::io;
use std::path::Path;

/// Refuse while a package manager is at work or an update is pending on
/// the system at `root` (`/`): no file of [`LOCKS`] locked, none of
/// [`MARKERS`] there. A directory on the way to one that is an idle
/// automount point refuses, unmounted ([`way_in`]).
pub fn check_idle(root: &Path) -> Result<(), Refusal> {
    check_idle_by(root, || nails_sys::noatime::quiet_copy(root))
}

/// [`check_idle`], with `quiet` giving the copy of the mounts at `root`
/// that a lock behind a link is opened through ([`open_lock`]).
pub(super) fn check_idle_by(
    root: &Path,
    quiet: impl Fn() -> Option<rustix::fd::OwnedFd>,
) -> Result<(), Refusal> {
    let at = |path: &str| root.join(path.trim_start_matches('/'));
    let mut locks = Vec::new();
    for (path, text) in LOCKS {
        if way_in(root, path)? {
            locks.push((path.trim_start_matches('/'), text));
        }
    }
    check_idle_in(root, &locks, quiet)?;
    for (path, text) in MARKERS {
        if !way_in(root, path)? {
            continue;
        }
        match look(&at(path), false) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => return Err(Refusal::new("clone-busy", text)),
            Err(e) => return Err(refused("clone-busy")(e)),
        }
    }
    Ok(())
}

/// Whether every directory on the way to `path` below `root` is there
/// (`false` when one is missing, and so is `path`), each looked at
/// without mounting it: an idle automount point among them refuses, since
/// opening `path` would mount it.
pub fn way_in(root: &Path, path: &str) -> Result<bool, Refusal> {
    way_in_by(root, path, automount)
}

/// [`way_in`], asking `is_automount` of each directory.
pub(super) fn way_in_by(
    root: &Path,
    path: &str,
    is_automount: impl Fn(&Path) -> io::Result<bool>,
) -> Result<bool, Refusal> {
    let mut dir = root.to_path_buf();
    let mut parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    parts.pop(); // the file itself
    for part in parts {
        dir.push(part);
        match look(&dir, false) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(refused("clone-busy")(e)),
            Ok(seen) if !seen.dir || !is_automount(&dir).map_err(refused("clone-busy"))? => {}
            Ok(_) => {
                let shown = dir.strip_prefix(root).unwrap_or(&dir).display();
                let text =
                    format!("/{shown} is an idle automount point: mount it, then run this again");
                return Err(Refusal::new("clone-source", text));
            }
        }
    }
    Ok(true)
}

/// Refuse unless no file of `paths` (each below `root`) is locked by
/// another open file, saying the text paired with a held one: each is
/// opened read-only without changing an access time ([`open_lock`]) and the
/// kernel asked. A missing file is no lock; any other error refuses.
pub(super) fn check_idle_in(
    root: &Path,
    paths: &[(&str, &str)],
    quiet: impl Fn() -> Option<rustix::fd::OwnedFd>,
) -> Result<(), Refusal> {
    check_idle_asking(root, paths, quiet, ASK_AGAIN)
}

/// How often a lookup that a rename or mount raced (EAGAIN) is asked again.
const ASK_AGAIN: u32 = 64;

/// [`check_idle_in`], asking a raced lookup again up to `again` times.
pub(super) fn check_idle_asking(
    root: &Path,
    paths: &[(&str, &str)],
    quiet: impl Fn() -> Option<rustix::fd::OwnedFd>,
    again: u32,
) -> Result<(), Refusal> {
    for (rel, busy) in paths {
        let fd = match open_lock(root, rel, &quiet, again) {
            Ok(Some(fd)) => fd,
            Ok(None) => continue,
            Err(e) => return Err(refused("clone-busy")(e)),
        };
        if lock_held(&fd).map_err(refused("clone-busy"))? {
            return Err(Refusal::new("clone-busy", *busy));
        }
    }
    Ok(())
}

/// The file `rel` below `root`, open read-only with `O_NOATIME`, `None`
/// where it does not exist. No link on the way is followed: following one
/// stamps that link's access time, and Fedora's `/var/lib/rpm` is a link to
/// `/usr/lib/sysimage/rpm`. A path with a link on the way is opened again
/// through `quiet`'s copy of the mounts at `root`, every one `noatime`
/// ([`nails_sys::noatime::quiet_copy`]), where following it stamps
/// nothing, and refused where there is no such copy. The file itself is
/// never followed: a lock file that is a link refuses.
fn open_lock(
    root: &Path,
    rel: &str,
    quiet: &impl Fn() -> Option<rustix::fd::OwnedFd>,
    again: u32,
) -> io::Result<Option<rustix::fd::OwnedFd>> {
    use rustix::fs::{Mode, OFlags, ResolveFlags};
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    // A scoped lookup through `..` (rpm's link is `../../usr/lib/sysimage/rpm`)
    // fails with EAGAIN when any rename or mount on the system races it:
    // asked again, as openat2(2) says, `again` times; then it refuses.
    let at = |dir: &rustix::fd::OwnedFd, how: ResolveFlags| {
        asked_again(again, || {
            nails_sys::noatime::with_noatime(|extra| {
                rustix::fs::openat2(dir, rel, flags | extra, Mode::empty(), how)
            })
        })
    };
    let top = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let dir = rustix::fs::open(root, top, Mode::empty())?;
    let opened = match at(&dir, ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS) {
        Err(rustix::io::Errno::LOOP) => {
            let view = quiet().ok_or_else(|| {
                io::Error::other(format!(
                    "/{rel} lies behind a link, which cannot be followed without changing its access time"
                ))
            })?;
            at(&view, ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS)
        }
        other => other,
    };
    match opened {
        Ok(fd) => Ok(Some(fd)),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(rustix::io::Errno::AGAIN) => Err(io::Error::other(format!(
            "/{rel} could not be looked at while files on this system were renamed or \
             mounted: try again in a moment"
        ))),
        Err(e) => Err(e.into()),
    }
}

/// `open`'s answer, asked again while it is EAGAIN, at most `again` more
/// times: the last EAGAIN is the answer then.
pub(super) fn asked_again<T>(
    again: u32,
    mut open: impl FnMut() -> rustix::io::Result<T>,
) -> rustix::io::Result<T> {
    let mut tries = 0;
    loop {
        match open() {
            Err(rustix::io::Errno::AGAIN) if tries < again => tries += 1,
            other => break other,
        }
    }
}

/// Whether another open file holds a lock on the file open as `fd`: an
/// fcntl lock (`F_OFD_GETLK` for a write lock on all of it, which also
/// reports other processes' locks; dpkg's and rpm's) or a flock (a
/// non-blocking try, given back at once; some tools take one).
#[allow(unsafe_code)]
pub fn lock_held(fd: &rustix::fd::OwnedFd) -> io::Result<bool> {
    use std::os::fd::AsRawFd;
    // SAFETY: `flock` is plain data; zero is a valid value of every field.
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_WRLCK as libc::c_short;
    lock.l_whence = libc::SEEK_SET as libc::c_short;
    // SAFETY: a valid descriptor and a pointer to a `flock` this call fills.
    let done = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_OFD_GETLK, &mut lock) };
    if done < 0 {
        return Err(io::Error::last_os_error());
    }
    if lock.l_type != libc::F_UNLCK as libc::c_short {
        return Ok(true);
    }
    use rustix::fs::{FlockOperation, flock};
    match flock(fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {
            flock(fd, FlockOperation::Unlock)?;
            Ok(false)
        }
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(true),
        Err(e) => Err(e.into()),
    }
}
