// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `init`'s writes into the volume, each resolved below the volume's top.
//!
//! A path joined onto the mount point follows every link on the way, so a
//! link the volume holds (`usr -> /`) would send a directory, a program or a
//! file onto the decoy. Here every path is resolved from a descriptor of the
//! volume's top with RESOLVE_BENEATH, RESOLVE_NO_XDEV and RESOLVE_NO_SYMLINKS:
//! a link, a `..` or another mount on the way refuses, and nothing is
//! followed. Each file is written under a new name and renamed into place in
//! its directory, and a link replaces only a link.

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, RenameFlags, ResolveFlags};
use rustix::io::Errno;
use std::io;
use std::path::Path;

/// The volume's top, held open.
pub struct Top(OwnedFd);

/// Open `path` below `dir` without following anything or leaving the mount.
fn beneath(dir: BorrowedFd<'_>, path: &str, flags: OFlags) -> io::Result<OwnedFd> {
    let resolve = ResolveFlags::BENEATH
        | ResolveFlags::NO_XDEV
        | ResolveFlags::NO_SYMLINKS
        | ResolveFlags::NO_MAGICLINKS;
    // A mode only with O_CREAT: openat2 refuses one otherwise. fchmod sets
    // the real mode afterwards, whatever the umask took.
    let mode = if flags.contains(OFlags::CREATE) { 0o600 } else { 0 };
    let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(rustix::fs::openat2(dir, path, flags, Mode::from_raw_mode(mode), resolve)?)
}

/// What `name` in `dir` is, not following a link; `None` when it is absent.
fn kind(dir: BorrowedFd<'_>, name: &str) -> io::Result<Option<FileType>> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(FileType::from_raw_mode(stat.st_mode))),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Remove `name` from `dir` when it is there.
fn unlink_if_there(dir: BorrowedFd<'_>, name: &str) -> io::Result<()> {
    match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn refused(what: &str) -> io::Error {
    io::Error::other(what.to_string())
}

impl Top {
    /// Hold the volume's top at `root`, its mount point.
    pub fn open(root: &Path) -> io::Result<Self> {
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        Ok(Self(rustix::fs::open(root, flags, Mode::empty())?))
    }

    /// The directory `rel` below the top, made with mode 0755 where it is
    /// missing, and held open.
    pub fn dir(&self, rel: &str) -> io::Result<OwnedFd> {
        self.dir_with_mode(rel, 0o755)
    }

    /// [`Top::dir`], making each missing directory with `mode`.
    pub fn dir_with_mode(&self, rel: &str, mode: u32) -> io::Result<OwnedFd> {
        if rel.starts_with('/') {
            return Err(refused("a path in the volume is relative to its top"));
        }
        let mut dir = beneath(self.0.as_fd(), ".", OFlags::PATH | OFlags::DIRECTORY)?;
        for part in rel.split('/').filter(|part| !part.is_empty()) {
            if part == "." || part == ".." {
                return Err(refused("a path in the volume names . or .."));
            }
            match rustix::fs::mkdirat(&dir, part, Mode::from_raw_mode(mode)) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
            dir = beneath(dir.as_fd(), part, OFlags::PATH | OFlags::DIRECTORY)?;
        }
        Ok(dir)
    }

    /// Write `bytes` with `mode` as `name` in the directory `rel`, through a
    /// new file renamed over it.
    pub fn write(&self, rel: &str, name: &str, bytes: &[u8], mode: u32) -> io::Result<()> {
        let dir = self.dir(rel)?;
        let new = format!("{name}.new");
        unlink_if_there(dir.as_fd(), &new)?;
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL;
        let file = beneath(dir.as_fd(), &new, flags)?;
        rustix::fs::fchmod(&file, Mode::from_raw_mode(mode))?;
        io::Write::write_all(&mut std::fs::File::from(file), bytes)?;
        rustix::fs::renameat(&dir, &new, &dir, name)?;
        Ok(())
    }

    /// Remove `name` from the directory `rel` when it is there; a directory
    /// refuses.
    pub fn remove(&self, rel: &str, name: &str) -> io::Result<()> {
        unlink_if_there(self.dir(rel)?.as_fd(), name)
    }

    /// Make `name` in the directory `rel` a link to `target`. Only a link is
    /// replaced: a file, a directory or anything else there refuses and stays.
    /// The new link is swapped with what is there (RENAME_EXCHANGE), so a file
    /// that appeared after any look is swapped back, never lost.
    pub fn put_link(&self, rel: &str, name: &str, target: &str) -> io::Result<()> {
        let dir = self.dir(rel)?;
        let new = format!("{name}.new");
        unlink_if_there(dir.as_fd(), &new)?;
        rustix::fs::symlinkat(target, &dir, &new)?;
        match rustix::fs::renameat_with(&dir, &new, &dir, name, RenameFlags::NOREPLACE) {
            Ok(()) => return Ok(()),
            Err(Errno::EXIST) => {}
            Err(e) => return Err(e.into()),
        }
        rustix::fs::renameat_with(&dir, &new, &dir, name, RenameFlags::EXCHANGE)?;
        if kind(dir.as_fd(), &new)? == Some(FileType::Symlink) {
            return unlink_if_there(dir.as_fd(), &new);
        }
        rustix::fs::renameat_with(&dir, &new, &dir, name, RenameFlags::EXCHANGE)?;
        unlink_if_there(dir.as_fd(), &new)?;
        Err(refused(&format!("{rel}/{name} is no link, and init replaces only a link there")))
    }

    /// Make the empty regular file `name` in the directory `rel` unless it is
    /// there; anything else there refuses.
    pub fn touch(&self, rel: &str, name: &str) -> io::Result<()> {
        let dir = self.dir(rel)?;
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::NONBLOCK;
        let file = beneath(dir.as_fd(), name, flags)?;
        let stat = rustix::fs::fstat(&file)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(refused(&format!("{rel}/{name} is no regular file")));
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "volume_files_tests.rs"]
mod tests;
