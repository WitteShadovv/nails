// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Lookups below a directory as if it were `/`: absolute symlinks and `..`
//! stay inside it, as they do for a system that boots from it. The attach
//! gate and the examiner read a root's `/etc/fstab` this way.

use crate::noatime::with_noatime;
use rustix::fs::{Mode, OFlags, ResolveFlags};
use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn to_io(e: rustix::io::Errno) -> io::Error {
    io::Error::from_raw_os_error(e.raw_os_error())
}

/// Open the directory `root` itself, for lookups below it. While the kexec
/// entry keeps a quiet copy of the mounts ([`crate::decoy::quiet`]), the
/// directory in that copy, where no lookup changes an access time.
fn open_root(root: &Path) -> io::Result<OwnedFd> {
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    crate::decoy::open_kept(root, flags)
        .unwrap_or_else(|| rustix::fs::open(root, flags, Mode::empty()).map_err(to_io))
}

/// How often a raced lookup is tried again at once, then for how long, and
/// the pause before each of those later tries.
const AT_ONCE: u32 = 32;
const WAIT: Duration = Duration::from_secs(1);
const PAUSE: Duration = Duration::from_millis(1);

/// Run the scoped lookup `open` again while the kernel reports `EAGAIN`: at
/// once a few times, then with a short pause for about a second, after which
/// the `EAGAIN` is the answer. With `RESOLVE_IN_ROOT` or `RESOLVE_BENEATH`
/// the kernel gives up a lookup through a `..` component when a rename or a
/// mount anywhere on the system races it, and leaves the retry to the
/// caller: a link such as `/etc/os-release -> ../usr/lib/os-release`, or a
/// dotfile link a tool such as GNU stow makes (`~/.config ->
/// ../dotfiles/config`), would otherwise fail now and then on a busy system.
/// The kernel gives up on the way there, before it creates anything.
pub fn retry_lookup<T>(open: impl FnMut() -> rustix::io::Result<T>) -> rustix::io::Result<T> {
    retry_raced(AT_ONCE, WAIT, open)
}

/// `openat2` with close-on-exec set, tried again as [`retry_lookup`] does. A
/// file it creates gets mode 0600.
pub fn open_scoped(
    dir: impl AsFd,
    path: impl rustix::path::Arg + Copy,
    flags: OFlags,
    resolve: ResolveFlags,
) -> rustix::io::Result<OwnedFd> {
    // openat2 refuses a mode without O_CREAT.
    let mode = if flags.contains(OFlags::CREATE) {
        Mode::RUSR | Mode::WUSR
    } else {
        Mode::empty()
    };
    let flags = flags | OFlags::CLOEXEC;
    retry_lookup(|| rustix::fs::openat2(dir.as_fd(), path, flags, mode, resolve))
}

/// [`retry_lookup`] with its bounds given: `at_once` more tries without a
/// pause, then tries with one until `wait` has passed.
fn retry_raced<T>(
    at_once: u32,
    wait: Duration,
    mut open: impl FnMut() -> rustix::io::Result<T>,
) -> rustix::io::Result<T> {
    let mut tries = 0;
    let mut paused_since = None;
    loop {
        match open() {
            Err(rustix::io::Errno::AGAIN) if tries < at_once => tries += 1,
            Err(rustix::io::Errno::AGAIN)
                if paused_since.get_or_insert_with(Instant::now).elapsed() < wait =>
            {
                std::thread::sleep(PAUSE);
            }
            result => return result,
        }
    }
}

/// Open `path` with the open flags `flags` as if `root` were `/`.
fn open_in_root(root: &Path, path: &Path, flags: OFlags) -> io::Result<OwnedFd> {
    let dir = open_root(root)?;
    let relative = path.strip_prefix("/").unwrap_or(path);
    let relative = if relative.as_os_str().is_empty() {
        Path::new(".")
    } else {
        relative
    };
    open_scoped(&dir, relative, flags, ResolveFlags::IN_ROOT).map_err(to_io)
}

/// The path the kernel reports for `fd`: absolute, with no symlink in it, so
/// a later call on it reaches the same directory.
fn real_path(fd: &OwnedFd) -> io::Result<PathBuf> {
    std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

/// How many symlinks [`resolve_in_root`] follows by their text before it
/// gives a path up, as the kernel's own limit for one lookup.
const MAX_LINK_HOPS: usize = 40;

/// `path` as it resolves inside `root`, with every symlink on the way followed
/// inside `root` (absolute links and `..` stay within it): under a root whose
/// `/home` is a link to `var/home`, `/home` yields `/var/home`. A trailing
/// component that does not exist is resolved as far as its deepest existing
/// ancestor and then appended again. A symlink whose target does not exist is
/// followed all the same, as systemd's fstab generator follows it. The result
/// is absolute, as seen from `root`.
///
/// `None` where the path does not resolve there: through a loop of links (an
/// absolute link out of `root` whose target lies below a folder of the link's
/// own name leads back through the link), when `root` cannot be opened, or
/// when the kernel refuses the lookup, as without `openat2`. `root` joined
/// with `path` itself would follow the links of `root` on the running system
/// then, out of `root`, so a reader takes `None` as nothing it may read.
pub fn resolve_in_root(root: &Path, path: &Path) -> Option<PathBuf> {
    let root_real = open_root(root).and_then(|fd| real_path(&fd)).ok()?;
    // The path of the opened `fd` as seen from `root`.
    let seen = |fd: &OwnedFd| {
        real_path(fd).map(|real| {
            let mut out = PathBuf::from("/");
            out.push(real.strip_prefix(&root_real).unwrap_or(&real));
            out
        })
    };
    let mut current = path.to_path_buf();
    'lookup: for _ in 0..=MAX_LINK_HOPS {
        // Open the longest prefix of `current` that resolves inside `root`,
        // reading its real (symlink-free) path, then re-append the components
        // past it.
        let mut tail: Vec<OsString> = Vec::new();
        let mut prefix = current.clone();
        loop {
            if let Ok(mut out) = open_in_root(root, &prefix, OFlags::PATH).and_then(|fd| seen(&fd))
            {
                out.extend(tail.iter().rev());
                return Some(out);
            }
            let (Some(parent), Some(name)) = (prefix.parent(), prefix.file_name()) else {
                return None;
            };
            // A link that leads to nothing yet: go on from its target.
            if let Ok(dir) = open_in_root(root, parent, OFlags::PATH | OFlags::DIRECTORY)
                && let Ok(target) = rustix::fs::readlinkat(&dir, name, Vec::new())
                && let Ok(base) = seen(&dir)
            {
                let target = PathBuf::from(OsString::from_vec(target.into_bytes()));
                let mut next = if target.is_absolute() {
                    target
                } else {
                    base.join(target)
                };
                next.extend(tail.iter().rev());
                current = next;
                continue 'lookup;
            }
            tail.push(name.to_os_string());
            prefix = parent.to_path_buf();
        }
    }
    None
}

/// The longest file [`read_in_root`] reads: a table a system boots from is far
/// shorter.
const MOST_IN_ROOT: u64 = 64 << 20;

/// Read the file at `path` as if `root` were `/` (absolute symlinks resolve
/// inside `root`), such as the `/etc/fstab` of a root, which on NixOS is a
/// link into its store.
///
/// The file is opened with `O_NOATIME` ([`with_noatime`]), so a check or an
/// entry that reads the decoy's fstab does not stamp it with the time of the
/// read on a `relatime` filesystem; a caller that neither owns the file nor
/// holds `CAP_FOWNER` cannot avoid that. The flag covers the file alone: on
/// NixOS the decoy's `/etc/fstab` and `/etc/static` are links on its root,
/// and the lookup that follows them can still update their access times
/// outside a quiet copy ([`crate::decoy::quiet`]).
///
/// Only a regular file of at most [`MOST_IN_ROOT`] bytes is read, and
/// `/dev/null` holds nothing. A FIFO or a device in its place is not opened,
/// so it neither blocks the caller nor fills its memory.
pub fn read_in_root(root: &Path, path: &Path) -> io::Result<Vec<u8>> {
    if !crate::decoy::fd_holds_bytes(&open_in_root(root, path, OFlags::PATH)?)? {
        return Ok(Vec::new());
    }
    let dir = open_root(root)?;
    let relative = path.strip_prefix("/").unwrap_or(path);
    let fd = with_noatime(|noatime| {
        retry_lookup(|| {
            rustix::fs::openat2(
                &dir,
                relative.as_os_str().as_bytes(),
                noatime | crate::decoy::READ | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::IN_ROOT,
            )
        })
    })
    .map_err(to_io)?;
    match crate::decoy::read_start(fd, MOST_IN_ROOT)? {
        (bytes, false) => Ok(bytes),
        (_, true) => Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            format!("longer than {} MiB", MOST_IN_ROOT >> 20),
        )),
    }
}

#[cfg(test)]
#[path = "in_root_tests.rs"]
mod tests;
