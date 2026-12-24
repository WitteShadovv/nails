// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The one reader of the decoy's files that never changes an access time,
//! whoever owns the file, and whatever links lead to it.
//!
//! Under `relatime` a read stamps a file that nobody read for a day, or that
//! changed since, with the minute of the read. `O_NOATIME` keeps the opened
//! file's time only: each link on the way still takes the minute of the
//! lookup, and on a NixOS decoy every file of `/etc` is a link. So root reads
//! through a detached copy of the mounts, each `noatime`
//! ([`crate::noatime::quiet_copy`]), in which neither a file, a directory nor
//! a link takes one, whoever owns it. An idmapped mount changes nothing about
//! that. A network or FUSE mount (NFS, 9p) does: `noatime` binds this kernel
//! alone, and the server or the daemon behind it keeps its own access times.
//!
//! [`quiet`] makes one such copy for as long as it lives, and every read of
//! this module, of [`crate::nomount`] and of nails-base's `RealFilesystem`
//! goes through it. Without one, each call here makes its own. A copy holds
//! every mount it copied, the volume's too: it must be gone before the volume
//! closes.
//!
//! Where the process may not make a copy (it is not root of the system's own
//! user namespace) a file is opened with `O_NOATIME` alone, and one the
//! process does not own, for which the kernel refuses the flag, is an error:
//! never a read that stamps it. The entry's verbs that read the decoy need
//! root.
//!
//! `/proc`, `/sys` and `/dev` keep no access time on a disk and are read as
//! they are, so their own links (`/proc/self/fd`) still work.
//!
//! `scripts/tests/test_decoy_reads.py` fails on a plain `std::fs` read in the
//! crates the entry runs, unless it is listed there with its reason.

use crate::noatime::QuietMounts;
use rustix::fd::OwnedFd;
use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, ResolveFlags, Statx, StatxFlags};
use rustix::io::Errno;
use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// What the guards of [`quiet`] share while one lives.
#[derive(Debug)]
struct Kept {
    /// The copy; `None` where this process may not make one, so that no read
    /// under the guard asks again.
    view: Option<Arc<OwnedFd>>,
    guards: usize,
}

static KEPT: Mutex<Option<Kept>> = Mutex::new(None);

fn shared() -> MutexGuard<'static, Option<Kept>> {
    KEPT.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How often a lookup the kernel could not finish against a rename or a
/// mount is tried again.
const RETRIES: usize = 64;

/// Keeps the copy [`quiet`] made until it is dropped.
#[derive(Debug)]
#[must_use = "the reads share one copy only while it lives"]
pub struct Quiet(());

impl Drop for Quiet {
    fn drop(&mut self) {
        let mut kept = shared();
        let last = kept.as_mut().is_none_or(|kept| {
            kept.guards -= 1;
            kept.guards == 0
        });
        if last {
            *kept = None;
        }
    }
}

/// Read through one copy of the mounts until the guard is dropped. An error
/// where this process may make one and the kernel refuses; the guard holds
/// none where it may not.
pub fn quiet() -> io::Result<Quiet> {
    let mut kept = shared();
    if let Some(kept) = kept.as_mut() {
        kept.guards += 1;
        return Ok(Quiet(()));
    }
    let view = copy()?.map(Arc::new);
    *kept = Some(Kept { view, guards: 1 });
    Ok(Quiet(()))
}

/// [`quiet`], and the local disks' own mounts `noatime` while it lives.
#[derive(Debug)]
#[must_use = "the mounts get their mode back when it is dropped"]
pub struct Hushed {
    _mounts: QuietMounts,
    _reads: Quiet,
}

/// [`quiet`] around questions to systemd: PID 1 reads the units it has not
/// loaded for the answer, and the preset files each time, through the
/// system's own mounts ([`QuietMounts`]). Both parts hold every mount. A
/// process killed while it lives leaves the mounts `noatime` until they are
/// mounted again, which is on no disk.
pub fn hush() -> io::Result<Hushed> {
    let refused =
        |e: io::Error| io::Error::new(e.kind(), format!("cannot hold back access times: {e}"));
    Ok(Hushed {
        _mounts: QuietMounts::open().map_err(refused)?,
        _reads: quiet()?,
    })
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static COPIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How often this thread made a copy of the mounts, or asked whether it may.
#[cfg(any(test, feature = "test-support"))]
pub fn copies() -> usize {
    COPIES.get()
}

/// A copy of the mounts, `None` where this process may not make one.
fn copy() -> io::Result<Option<OwnedFd>> {
    #[cfg(any(test, feature = "test-support"))]
    COPIES.set(COPIES.get() + 1);
    if !crate::noatime::may_spawn_without_access_times() {
        return Ok(None);
    }
    let refused = || io::Error::other("cannot read this system without changing access times");
    crate::noatime::quiet_copy(Path::new("/"))
        .map(Some)
        .ok_or_else(refused)
}

/// Whether `path` lies where no access time is kept on a disk.
fn in_memory(path: &Path) -> bool {
    ["/proc", "/sys", "/dev"]
        .iter()
        .any(|top| path.starts_with(top))
}

/// The copy a [`quiet`] guard keeps, for a `path` that needs one.
fn kept(path: &Path) -> Option<Arc<OwnedFd>> {
    if in_memory(path) {
        return None;
    }
    shared().as_ref()?.view.clone()
}

/// Open the absolute `path` in the copy `view` of `/`, where absolute links
/// and `..` stay.
fn open_in(view: &OwnedFd, path: &Path, flags: OFlags) -> io::Result<OwnedFd> {
    // The copy shows the system's own files: nothing is written through it.
    if flags.intersects(OFlags::WRONLY | OFlags::RDWR | OFlags::CREATE | OFlags::TRUNC) {
        return Err(Errno::INVAL.into());
    }
    let path = std::path::absolute(path)?;
    let below = path.strip_prefix("/").unwrap_or(&path).as_os_str();
    let below = if below.is_empty() {
        OsStr::new(".")
    } else {
        below
    };
    let mut tries = 0;
    loop {
        let flags = flags | OFlags::CLOEXEC;
        match rustix::fs::openat2(view, below, flags, Mode::empty(), ResolveFlags::IN_ROOT) {
            Err(Errno::AGAIN) if tries < RETRIES => tries += 1,
            opened => return Ok(opened?),
        }
    }
}

/// Open `path` with `flags` through the copy a [`quiet`] guard keeps; `None`
/// without one, or for a path that needs none. For the readers with a rule of
/// their own outside the entry (nails-base).
pub fn open_kept(path: &Path, flags: OFlags) -> Option<io::Result<OwnedFd>> {
    kept(path).map(|view| open_in(&view, path, flags))
}

/// Open `path` with `flags` so that neither the lookup nor a read of it
/// changes an access time.
pub fn open(path: &Path, flags: OFlags) -> io::Result<OwnedFd> {
    if in_memory(path) {
        return Ok(rustix::fs::open(
            path,
            flags | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
    }
    let _quiet = quiet()?;
    if let Some(opened) = open_kept(path, flags) {
        return opened;
    }
    // An O_PATH open reads nothing, and the kernel ignores the flag there.
    let flags = flags | OFlags::CLOEXEC | OFlags::NOATIME;
    Ok(rustix::fs::open(path, flags, Mode::empty())?)
}

/// `/dev/null`'s major and minor number.
const NULL: (u32, u32) = (1, 3);

/// The bytes of the regular file at `path`, links followed; none for
/// `/dev/null`, which a link to it puts in a settings file's place to switch
/// it off. Anything else there is an error, and a FIFO does not block it.
pub fn read(path: &Path) -> io::Result<Vec<u8>> {
    let fd = open(path, OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY)?;
    let stat = rustix::fs::fstat(&fd)?;
    let kind = FileType::from_raw_mode(stat.st_mode);
    let device = (
        rustix::fs::major(stat.st_rdev),
        rustix::fs::minor(stat.st_rdev),
    );
    if kind == FileType::CharacterDevice && device == NULL {
        return Ok(Vec::new());
    }
    if kind != FileType::RegularFile {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut bytes = Vec::new();
    std::fs::File::from(fd).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// [`read`] as text, each byte that is no UTF-8 replaced: a settings file
/// may hold any byte in a comment.
pub fn read_text(path: &Path) -> io::Result<String> {
    let bytes = read(path)?;
    Ok(String::from_utf8(bytes)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

/// The names in the directory `path`, but `.` and `..`, sorted.
pub fn names(path: &Path) -> io::Result<Vec<OsString>> {
    let fd = open(path, OFlags::RDONLY | OFlags::DIRECTORY)?;
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::new(fd)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            names.push(OsStr::from_bytes(name).to_os_string());
        }
    }
    names.sort();
    Ok(names)
}

/// The text of the link `path`.
pub fn read_link(path: &Path) -> io::Result<PathBuf> {
    match open(path, OFlags::PATH | OFlags::NOFOLLOW) {
        Ok(fd) => link_text(&fd),
        Err(e) => Err(e),
    }
}

/// The text of the link open as `fd` (`O_PATH`), `EINVAL` when it is none, as
/// `readlink(2)` of a path says.
fn link_text(fd: &OwnedFd) -> io::Result<PathBuf> {
    let stat = rustix::fs::fstat(fd)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Symlink {
        return Err(Errno::INVAL.into());
    }
    let text = rustix::fs::readlinkat(fd, "", Vec::new())?;
    Ok(PathBuf::from(OsString::from_vec(text.into_bytes())))
}

/// [`read_link`] through the copy a [`quiet`] guard keeps, `None` without one.
pub fn read_link_kept(path: &Path) -> Option<io::Result<PathBuf>> {
    let fd = open_kept(path, OFlags::PATH | OFlags::NOFOLLOW)?;
    Some(fd.and_then(|fd| link_text(&fd)))
}

/// The path of `path` with every link followed, through the copy a [`quiet`]
/// guard keeps, `None` without one.
pub fn canonicalize_kept(path: &Path) -> Option<io::Result<PathBuf>> {
    let fd = open_kept(path, OFlags::PATH)?;
    // The kernel names a file of a detached copy from the copy's own root.
    let named = |fd: OwnedFd| std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()));
    Some(fd.and_then(named))
}

/// `statx` of `path` for `want`, a link there followed when `follow`, with no
/// automount mounted there, through the copy a [`quiet`] guard keeps, `None`
/// without one.
pub fn look_kept(path: &Path, follow: bool, want: StatxFlags) -> Option<Result<Statx, Errno>> {
    let end = if follow {
        OFlags::empty()
    } else {
        OFlags::NOFOLLOW
    };
    // O_PATH without O_DIRECTORY mounts no automount at the end.
    let fd = open_kept(path, OFlags::PATH | end)?;
    let flags = AtFlags::EMPTY_PATH | AtFlags::NO_AUTOMOUNT;
    let known = |e: io::Error| Errno::from_io_error(&e).unwrap_or(Errno::IO);
    Some(
        fd.map_err(known)
            .and_then(|fd| rustix::fs::statx(fd, "", flags, want)),
    )
}

/// [`look_kept`], without a guard through a copy of its own, since a plain
/// lookup stamps each link on the way. Plainly only below the file systems in
/// memory and where the process may not make a copy. One that looks up many
/// files keeps a guard: a copy each is slow, and takes the kernel's lock on
/// every mount.
pub(crate) fn look(path: &Path, follow: bool, want: StatxFlags) -> io::Result<Statx> {
    let _quiet = if in_memory(path) {
        None
    } else {
        Some(quiet()?)
    };
    let plain = || rustix::fs::statx(CWD, path, crate::nomount::flags(follow), want);
    Ok(look_kept(path, follow, want).unwrap_or_else(plain)?)
}

#[cfg(test)]
#[path = "decoy_tests.rs"]
mod tests;
