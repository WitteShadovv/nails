// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `init`'s writes into the volume, each resolved below the volume's top.
//!
//! A path joined onto the mount point follows every link on the way, so a
//! link the volume holds (`usr -> /`) would send a directory, a program or a
//! file onto the decoy. Here every path is resolved from a descriptor of the
//! volume's top with RESOLVE_BENEATH, RESOLVE_NO_XDEV and RESOLVE_NO_SYMLINKS:
//! a link, a `..` or another mount on the way refuses, and nothing is
//! followed. Each file is written under a name of its own and renamed into
//! place in its directory, and a link replaces only a link `init` would have
//! made there. These are `init`'s own writes: Nix's store, state, logs and
//! caches below these directories are Nix's, which follows a link it meets
//! there.

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, RenameFlags, ResolveFlags, XattrFlags};
use rustix::io::Errno;
use rustix::process::{Gid, Uid};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// What a file written gets beside its bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Attributes {
    pub mode: u32,
    /// Its user and group, this program's where `None`.
    pub owner: Option<(u32, u32)>,
    /// Its SELinux label, its directory's rule where `None`.
    pub label: Option<Vec<u8>>,
}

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

/// What a name holds, not following a link.
#[derive(Debug, PartialEq, Eq)]
enum Look {
    /// Nothing.
    Absent,
    /// A link, with its text.
    Link(Vec<u8>),
    /// Anything else.
    Other(FileType),
}

/// What `name` in `dir` holds.
fn look(dir: BorrowedFd<'_>, name: &str) -> io::Result<Look> {
    match rustix::fs::readlinkat(dir, name, Vec::new()) {
        Ok(text) => return Ok(Look::Link(text.into_bytes())),
        Err(Errno::NOENT) => return Ok(Look::Absent),
        Err(Errno::INVAL) => {}
        Err(e) => return Err(e.into()),
    }
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Look::Other(FileType::from_raw_mode(stat.st_mode))),
        Err(Errno::NOENT) => Ok(Look::Absent),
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

/// A name beside `name` that this process has not used before: a new file or
/// link is made there exclusively, so nothing already there is ever removed
/// or written through.
fn spare(name: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    format!(".{name}.{}-{n}.new", rustix::process::getpid().as_raw_nonzero())
}

fn refused(what: &str) -> io::Error {
    io::Error::other(what.to_string())
}

/// Whether `text` is a link to a system's `etc`: `/nix/store/<one name>/etc`,
/// as `init` writes it, or as a booted system's activation leaves it.
pub fn store_etc(text: &[u8]) -> bool {
    let Some(rest) = text.strip_prefix(b"/nix/store/") else { return false };
    let Some(name) = rest.strip_suffix(b"/etc") else { return false };
    !name.is_empty() && !name.contains(&b'/') && name != b"." && name != b".."
}

impl Top {
    /// Hold the volume's top at `root`, its mount point.
    pub fn open(root: &Path) -> io::Result<Self> {
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        Ok(Self(rustix::fs::open(root, flags, Mode::empty())?))
    }

    /// The volume's top already open as `root`, held by a descriptor of its
    /// own: the same mount, whatever its path leads to by now.
    pub fn of(root: BorrowedFd<'_>) -> io::Result<Self> {
        Ok(Self(root.try_clone_to_owned()?))
    }

    /// The top's own descriptor.
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }

    /// The directory `rel` below the top, made with mode 0755 where it is
    /// missing, and held open.
    pub fn dir(&self, rel: &str) -> io::Result<OwnedFd> {
        self.dir_with_mode(rel, 0o755)
    }

    /// [`Top::dir`], making the last directory with `mode` where it is
    /// missing (those on the way with 0755).
    pub fn dir_with_mode(&self, rel: &str, mode: u32) -> io::Result<OwnedFd> {
        if rel.starts_with('/') {
            return Err(refused("a path in the volume is relative to its top"));
        }
        let mut dir = beneath(self.0.as_fd(), ".", OFlags::PATH | OFlags::DIRECTORY)?;
        let parts: Vec<&str> = rel.split('/').filter(|part| !part.is_empty()).collect();
        for (n, part) in parts.iter().copied().enumerate() {
            if part == "." || part == ".." {
                return Err(refused("a path in the volume names . or .."));
            }
            match rustix::fs::mkdirat(
                &dir,
                part,
                Mode::from_raw_mode(if n + 1 == parts.len() { mode } else { 0o755 }),
            ) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
            dir = beneath(dir.as_fd(), part, OFlags::PATH | OFlags::DIRECTORY)?;
        }
        Ok(dir)
    }

    /// Write `bytes` with `mode` as `name` in the directory `rel`, through a
    /// new file of a name of its own, flushed, renamed over it.
    pub fn write(&self, rel: &str, name: &str, bytes: &[u8], mode: u32) -> io::Result<()> {
        self.write_as(rel, name, bytes, &Attributes { mode, ..Attributes::default() })
    }

    /// [`Top::write`] with the attributes `with`, all set before the file has
    /// its name.
    pub fn write_as(
        &self,
        rel: &str,
        name: &str,
        bytes: &[u8],
        with: &Attributes,
    ) -> io::Result<()> {
        let dir = self.dir(rel)?;
        let new = spare(name);
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL;
        let file = beneath(dir.as_fd(), &new, flags)?;
        // The owner first: a change of it can clear mode bits.
        let written = with
            .owner
            .map_or(Ok(()), |(user, group)| {
                let (user, group) = (Uid::from_raw(user), Gid::from_raw(group));
                rustix::fs::fchown(&file, Some(user), Some(group))
            })
            .and_then(|()| rustix::fs::fchmod(&file, Mode::from_raw_mode(with.mode)))
            .and_then(|()| {
                with.label.as_ref().map_or(Ok(()), |label| {
                    let flags = XattrFlags::empty();
                    rustix::fs::fsetxattr(&file, "security.selinux", label, flags)
                })
            })
            .map_err(io::Error::from)
            .and_then(|()| {
                // Flushed before the rename: a password hash must not be
                // renamed into place empty.
                let mut file = std::fs::File::from(file);
                io::Write::write_all(&mut file, bytes)?;
                file.sync_all()
            })
            .and_then(|()| rustix::fs::renameat(&dir, &new, &dir, name).map_err(io::Error::from));
        if written.is_err() {
            // The new name is this run's own: nothing else was there.
            unlink_if_there(dir.as_fd(), &new)?;
        }
        written
    }

    /// Remove `name` from the directory `rel` when it is there; a directory
    /// refuses.
    pub fn remove(&self, rel: &str, name: &str) -> io::Result<()> {
        unlink_if_there(self.dir(rel)?.as_fd(), name)
    }

    /// Make `name` in the directory `rel` a link to `target`. Where a link is
    /// already there, it is replaced only when `ours` accepts its text (one
    /// that `init` or the system it installs writes there); anything else
    /// refuses and stays. A missing name is made with symlink(2), which never
    /// replaces. A link of ours is replaced by swapping a new link in
    /// (RENAME_EXCHANGE) and removing what came out only when that is still a
    /// link of ours: anything that took the name meanwhile is swapped back,
    /// or, should that fail, left at the new link's name, which the refusal
    /// names. Nothing is removed blind.
    pub fn put_link(
        &self,
        rel: &str,
        name: &str,
        target: &str,
        ours: fn(&[u8]) -> bool,
    ) -> io::Result<()> {
        let dir = self.dir(rel)?;
        if look(dir.as_fd(), name)? == Look::Absent {
            match rustix::fs::symlinkat(target, &dir, name) {
                Ok(()) => return Ok(()),
                Err(Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
        }
        let foreign = || refused(&format!("{rel}/{name} holds no link init made, and stays"));
        match look(dir.as_fd(), name)? {
            Look::Link(text) if text == target.as_bytes() => return Ok(()),
            Look::Link(text) if ours(&text) => {}
            Look::Absent => return Err(refused(&format!("{rel}/{name} came and went"))),
            Look::Link(_) | Look::Other(_) => return Err(foreign()),
        }
        let new = spare(name);
        rustix::fs::symlinkat(target, &dir, &new)?;
        let mine = |dir: &OwnedFd| -> io::Result<()> {
            match look(dir.as_fd(), &new)? {
                Look::Link(text) if text == target.as_bytes() => unlink_if_there(dir.as_fd(), &new),
                _ => Ok(()),
            }
        };
        if let Err(e) = rustix::fs::renameat_with(&dir, &new, &dir, name, RenameFlags::EXCHANGE) {
            mine(&dir)?;
            return Err(e.into());
        }
        match look(dir.as_fd(), &new)? {
            Look::Link(text) if ours(&text) => return unlink_if_there(dir.as_fd(), &new),
            _ => {}
        }
        match rustix::fs::renameat_with(&dir, &new, &dir, name, RenameFlags::EXCHANGE) {
            Ok(()) => {
                mine(&dir)?;
                Err(foreign())
            }
            Err(e) => Err(refused(&format!(
                "{rel}/{name} changed while init replaced its link: what took the name now \
                 lies at {rel}/{new} ({e})"
            ))),
        }
    }

    /// Make the empty regular file `name` in the directory `rel` unless one
    /// is there; anything else there refuses. Nothing that is there is
    /// opened.
    pub fn touch(&self, rel: &str, name: &str) -> io::Result<()> {
        let dir = self.dir(rel)?;
        if look(dir.as_fd(), name)? == Look::Absent {
            let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL;
            match beneath(dir.as_fd(), name, flags) {
                Ok(_) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        match look(dir.as_fd(), name)? {
            Look::Other(FileType::RegularFile) => Ok(()),
            _ => Err(refused(&format!("{rel}/{name} is no regular file"))),
        }
    }
}

#[cfg(test)]
#[path = "volume_files_tests.rs"]
mod tests;
