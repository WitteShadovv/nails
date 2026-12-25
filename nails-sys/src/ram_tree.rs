// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! A program started from a copy of its files in RAM, in a mount namespace
//! that does not hold the volume the files came from.
//!
//! The window stays open while `activate` closes the volume, to show a
//! refusal that comes only then. Started from the volume, it would keep the
//! volume's file system alive by its open program and libraries, and by the
//! copy of every mount its namespace holds. So its files are copied to a file
//! system in RAM ([`RamTree`]), and in its own namespace every mount of the
//! volume's file system is taken away and the copy put in its place
//! ([`spawn_in_place_of`]): each file keeps its path, and nothing of the
//! volume stays.
//!
//! The file system is a `ramfs`, whose pages the kernel never swaps out. It
//! is mounted nowhere until the program's own namespace gets it, so no mount
//! table but that one ever lists it, and it goes away with the program. A
//! `ramfs` has no size limit of its own: [`RamTree`] keeps one, and refuses
//! before the memory runs out.

use crate::mountinfo::MountEntry;
use crate::noatime::spawn_without_access_times;
use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{Mode, OFlags};
use rustix::mount::{FsMountFlags, FsOpenFlags, MountAttrFlags};
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// The most a copy may hold, in bytes.
pub const MOST: u64 = 256 << 20;

/// The room for a copy: half of the memory that is available (`text`, as
/// `/proc/meminfo` reads), and never more than [`MOST`]. None where the
/// kernel does not say.
fn room(text: &str) -> u64 {
    text.lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))
        .and_then(|rest| rest.trim().strip_suffix("kB"))
        .and_then(|kib| kib.trim().parse::<u64>().ok())
        .map_or(0, |kib| (kib.saturating_mul(1024) / 2).min(MOST))
}

/// The names of `at`, which must be relative and hold nothing but names.
fn names(at: &Path) -> io::Result<Vec<&std::ffi::OsStr>> {
    at.components()
        .map(|part| match part {
            Component::Normal(name) => Ok(name),
            _ => Err(io::Error::from(io::ErrorKind::InvalidInput)),
        })
        .collect()
}

/// Copy what `from` reads to the new file `at` below `dir`, with the
/// permission bits `mode`, and make the directories above it. `room` is what
/// may still be written, and goes down by the size.
fn put(
    dir: BorrowedFd<'_>,
    at: &Path,
    from: &mut impl Read,
    mode: u32,
    room: &mut u64,
) -> io::Result<()> {
    let names = names(at)?;
    let (name, above) = names
        .split_last()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let look = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir = rustix::io::fcntl_dupfd_cloexec(dir, 0)?;
    for part in above {
        match rustix::fs::mkdirat(&dir, *part, Mode::from_raw_mode(0o755)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(error) => return Err(error.into()),
        }
        dir = rustix::fs::openat(&dir, *part, look, Mode::empty())?;
        // Whatever the umask is, the program's account must get through.
        rustix::fs::fchmod(&dir, Mode::from_raw_mode(0o755))?;
    }
    let make = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
    let file = rustix::fs::openat(&dir, *name, make, Mode::from_raw_mode(0o600))?;
    let mut file = File::from(file);
    let size = io::copy(&mut from.take(room.saturating_add(1)), &mut file)?;
    *room = room.checked_sub(size).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::OutOfMemory,
            "not enough free memory for the copy",
        )
    })?;
    Ok(rustix::fs::fchmod(
        &file,
        Mode::from_raw_mode(mode & 0o777),
    )?)
}

/// A file system in RAM that is mounted nowhere, being filled.
#[derive(Debug)]
pub struct RamTree {
    mount: OwnedFd,
    room: u64,
}

impl RamTree {
    /// An empty one. Making it needs root.
    pub fn new() -> io::Result<Self> {
        let fs = rustix::mount::fsopen("ramfs", FsOpenFlags::FSOPEN_CLOEXEC)?;
        rustix::mount::fsconfig_create(&fs)?;
        let mount = rustix::mount::fsmount(
            &fs,
            FsMountFlags::FSMOUNT_CLOEXEC,
            MountAttrFlags::MOUNT_ATTR_NOSUID
                | MountAttrFlags::MOUNT_ATTR_NODEV
                | MountAttrFlags::MOUNT_ATTR_NOATIME,
        )?;
        Ok(Self {
            mount,
            room: room(&crate::decoy::read_text(Path::new("/proc/meminfo"))?),
        })
    }

    /// Put a copy of the file `from` (any descriptor of it, one that names it
    /// only included) at `at`, relative to the tree's top, with the
    /// permission bits `mode`.
    pub fn add(&mut self, at: &Path, from: impl AsFd, mode: u32) -> io::Result<()> {
        let mut from = reading(from)?;
        put(self.mount.as_fd(), at, &mut from, mode, &mut self.room)
    }
}

/// The file `of` names, open for reading from its start, with no change of
/// its access time.
pub fn reading(of: impl AsFd) -> io::Result<File> {
    let link = format!("/proc/self/fd/{}", of.as_fd().as_raw_fd());
    let fd = crate::noatime::with_noatime(|flags| {
        rustix::fs::open(
            &link,
            OFlags::RDONLY | OFlags::CLOEXEC | flags,
            Mode::empty(),
        )
    })?;
    Ok(File::from(fd))
}

/// The mounts of the file system that holds a file, in one mount table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The file system's device, `major:minor`, as a mount table names it.
    pub dev: String,
    /// Where the mount that holds the file is.
    pub at: PathBuf,
    /// Every mount point of that file system, the last mounted first.
    pub points: Vec<PathBuf>,
}

/// The mounts of the file system that holds `file` (absolute, no link in
/// it), by the mount table `mounts`: `None` where that is the system's own,
/// mounted at `/`, which no namespace can do without.
#[must_use]
pub fn held(mounts: &[MountEntry], file: &Path) -> Option<Held> {
    let above = |mount: &&MountEntry| file.starts_with(&mount.mount_point);
    let depth = |mount: &MountEntry| mount.mount_point.components().count();
    let deepest = mounts.iter().filter(above).map(depth).max()?;
    let own = mounts
        .iter()
        .filter(above)
        .rfind(|mount| depth(mount) == deepest)?;
    let points: Vec<PathBuf> = mounts
        .iter()
        .rev()
        .filter(|mount| mount.dev == own.dev)
        .map(|mount| mount.mount_point.clone())
        .collect();
    if points.iter().any(|point| point == Path::new("/")) {
        return None;
    }
    Some(Held {
        dev: own.dev.clone(),
        at: own.mount_point.clone(),
        points,
    })
}

impl Held {
    /// Whether a mount of the file system is still in the mount table of the
    /// process `pid`, which [`spawn_in_place_of`] started. One stays where
    /// another file system is mounted over it or over a directory above it:
    /// its path then leads to that one. A table with no mount is no answer.
    pub fn stays_in(&self, pid: u32) -> io::Result<bool> {
        let table = format!("/proc/{pid}/mountinfo");
        self.is_in(&crate::mountinfo::read_mountinfo_at(Path::new(&table))?)
    }

    fn is_in(&self, mounts: &[MountEntry]) -> io::Result<bool> {
        if mounts.is_empty() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        Ok(mounts.iter().any(|mount| mount.dev == self.dev))
    }
}

/// `move_mount(2)`, by its number, the same on every architecture.
const SYS_MOVE_MOUNT: libc::c_long = 429;
/// `MOVE_MOUNT_F_EMPTY_PATH`: the mount to move is the descriptor's own.
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 0x4;

/// Start the child `command` makes as
/// [`spawn_without_access_times`] does, and in its namespace take away every
/// mount of `held` and mount `tree` where the file's own mount was. Nothing of this
/// shows outside the namespace. A step that fails fails the spawn. A mount
/// that another one covers is not found by its path and stays: ask
/// [`Held::stays_in`] once the child runs.
///
/// The caller must be root ([`crate::noatime::may_spawn_without_access_times`]):
/// anyone else gets an error and no child. Add it before a hook that drops
/// the child's privileges.
#[allow(unsafe_code)]
pub fn spawn_in_place_of(command: &mut Command, held: &Held, tree: RamTree) -> io::Result<()> {
    use std::os::unix::process::CommandExt;
    if !crate::noatime::may_spawn_without_access_times() {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    let c = |path: &Path| CString::new(path.as_os_str().as_bytes()).map_err(io::Error::from);
    let at = c(&held.at)?;
    let points = held
        .points
        .iter()
        .map(|point| c(point))
        .collect::<io::Result<Vec<_>>>()?;
    spawn_without_access_times(command);
    let mount = tree.mount;
    // SAFETY: the closure runs in the child between fork and exec, after the
    // hook above gave it a namespace of its own whose mounts are private. It
    // calls only `umount2(2)`, `move_mount(2)` and `errno`'s reader on
    // strings and a descriptor made before the fork: all async-signal-safe,
    // with no allocation and no shared state.
    unsafe {
        command.pre_exec(move || {
            for point in &points {
                let gone = libc::umount2(point.as_ptr(), libc::MNT_DETACH | libc::UMOUNT_NOFOLLOW);
                if gone != 0 {
                    let error = io::Error::last_os_error();
                    // One that went with the mount it was in is gone too.
                    if !matches!(error.raw_os_error(), Some(libc::EINVAL | libc::ENOENT)) {
                        return Err(error);
                    }
                }
            }
            if libc::syscall(
                SYS_MOVE_MOUNT,
                mount.as_raw_fd(),
                c"".as_ptr(),
                libc::AT_FDCWD,
                at.as_ptr(),
                MOVE_MOUNT_F_EMPTY_PATH,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

#[cfg(test)]
#[path = "ram_tree_tests.rs"]
mod tests;
