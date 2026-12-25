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

use crate::selinux::LABEL;
use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, RenameFlags, ResolveFlags, XattrFlags};
use rustix::io::Errno;
use rustix::process::{Gid, Uid};
use std::io;
use std::os::unix::ffi::OsStrExt;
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

impl Attributes {
    /// Those of the open `file`.
    pub fn of(file: impl AsFd) -> io::Result<Self> {
        let stat = rustix::fs::fstat(&file)?;
        let owner = Some((stat.st_uid, stat.st_gid));
        Ok(Self { mode: stat.st_mode & 0o7777, owner, label: label_of(file)? })
    }

    /// Give the open `file` these, where it has others.
    pub fn give(&self, file: impl AsFd) -> io::Result<()> {
        if Self::of(&file)? == *self {
            return Ok(());
        }
        // The owner first: a change of it can clear mode bits.
        if let Some((user, group)) = self.owner {
            let (user, group) = (Uid::from_raw(user), Gid::from_raw(group));
            rustix::fs::fchown(&file, Some(user), Some(group))?;
        }
        rustix::fs::fchmod(&file, Mode::from_raw_mode(self.mode))?;
        if let Some(label) = &self.label {
            rustix::fs::fsetxattr(&file, LABEL, label, XattrFlags::empty())?;
        }
        Ok(())
    }
}

/// The volume's top, held open.
pub struct Top(OwnedFd);

/// One `init`'s hold on the volume ([`Top::lock`]), until it is dropped.
pub struct Lock(OwnedFd);

impl Drop for Lock {
    /// Closing is not enough: a child that another thread has just forked
    /// holds a copy of the descriptor until it runs its program, and the lock
    /// belongs to all copies.
    fn drop(&mut self) {
        let _ = rustix::fs::flock(&self.0, rustix::fs::FlockOperation::Unlock);
    }
}

/// Make the directory `name` in `parent` with `mode`, whatever the umask
/// takes. One that is there answers `EXIST` and keeps its own mode.
pub fn make_dir(parent: BorrowedFd<'_>, name: &str, mode: u32) -> rustix::io::Result<()> {
    let mode = Mode::from_raw_mode(mode);
    rustix::fs::mkdirat(parent, name, mode)?;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    rustix::fs::fchmod(rustix::fs::openat(parent, name, flags, Mode::empty())?, mode)
}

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
pub enum Found {
    /// Nothing.
    Absent,
    /// A link, with its text.
    Link(Vec<u8>),
    /// A regular file, by its device and inode.
    File((u64, u64)),
    /// Anything else.
    Other,
}

/// What `name` in `dir` holds.
fn look(dir: BorrowedFd<'_>, name: &str) -> io::Result<Found> {
    match rustix::fs::readlinkat(dir, name, Vec::new()) {
        Ok(text) => return Ok(Found::Link(text.into_bytes())),
        Err(Errno::NOENT) => return Ok(Found::Absent),
        Err(Errno::INVAL) => {}
        Err(e) => return Err(e.into()),
    }
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => Found::File((stat.st_dev, stat.st_ino)),
            _ => Found::Other,
        }),
        Err(Errno::NOENT) => Ok(Found::Absent),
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
    unused(name, "new")
}

/// [`spare`] with the ending `end`.
fn unused(name: &str, end: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    format!(".{name}.{}-{n}.{end}", rustix::process::getpid().as_raw_nonzero())
}

/// Give what lies at `new` in `dir`, which is not init's, a name that no
/// clean-up of init's touches (`.<name>.<process>-<number>.kept`), and say
/// which name it has now: `new` still, should the rename fail.
fn park(dir: BorrowedFd<'_>, new: &str, name: &str) -> String {
    let kept = unused(name, "kept");
    match rustix::fs::renameat_with(dir, new, dir, &kept, RenameFlags::NOREPLACE) {
        Ok(()) => kept,
        Err(_) => new.to_string(),
    }
}

/// Set `attribute` of the open directory `dir`, and of all it holds, to
/// `label`.
fn label_all(dir: impl AsFd, attribute: &str, label: &[u8]) -> io::Result<()> {
    let dir = dir.as_fd();
    rustix::fs::fsetxattr(dir, attribute, label, XattrFlags::empty())?;
    for entry in rustix::fs::Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        match rustix::fs::openat(dir, name, flags, Mode::empty()) {
            Ok(below) => label_all(below, attribute, label)?,
            // A file, or a link, which gets the label itself.
            Err(Errno::NOTDIR | Errno::LOOP) => {
                let path = below_fd(dir, std::ffi::OsStr::from_bytes(name.to_bytes()));
                rustix::fs::lsetxattr(path, attribute, label, XattrFlags::empty())?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// The path of `name` in the open directory `dir`.
fn below_fd(dir: BorrowedFd<'_>, name: impl AsRef<Path>) -> std::path::PathBuf {
    let dir = format!("/proc/self/fd/{}", rustix::fd::AsRawFd::as_raw_fd(&dir));
    Path::new(&dir).join(name)
}

/// The SELinux label of the open `file`, `None` where it has none.
pub fn label_of(file: impl AsFd) -> io::Result<Option<Vec<u8>>> {
    let mut label = vec![0; 1024];
    match rustix::fs::fgetxattr(file, LABEL, label.as_mut_slice()) {
        Ok(n) => {
            label.truncate(n);
            Ok(Some(label))
        }
        Err(Errno::NODATA | Errno::OPNOTSUPP) => Ok(None),
        Err(e) => Err(e.into()),
    }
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

    /// Write everything the volume's file system still holds in memory to the
    /// disk, whoever wrote it, and report a write that failed.
    pub fn sync(&self) -> io::Result<()> {
        // syncfs(2) refuses the top's own descriptor, which is O_PATH.
        let top = beneath(self.fd(), ".", OFlags::RDONLY | OFlags::DIRECTORY)?;
        Ok(rustix::fs::syncfs(top)?)
    }

    /// Take the volume for one `init` until what this returns is dropped, or
    /// the process ends in any way: `None` while another run holds it.
    pub fn lock(&self) -> io::Result<Option<Lock>> {
        // flock(2) refuses the top's own descriptor, which is O_PATH.
        let top = beneath(self.fd(), ".", OFlags::RDONLY | OFlags::DIRECTORY)?;
        match rustix::fs::flock(&top, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Some(Lock(top))),
            Err(Errno::WOULDBLOCK) => Ok(None),
            Err(e) => Err(e.into()),
        }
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
            let mode = if n + 1 == parts.len() { mode } else { 0o755 };
            match make_dir(dir.as_fd(), part, mode) {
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
        let written = with
            .give(&file)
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

    /// Whether `rel` is there, a link that leads nowhere too.
    pub fn has(&self, rel: &str) -> io::Result<bool> {
        match beneath(self.fd(), rel, OFlags::PATH) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// The directory `rel` as a top of its own, `None` where it is missing.
    pub fn below(&self, rel: &str) -> io::Result<Option<Self>> {
        match beneath(self.fd(), rel, OFlags::PATH | OFlags::DIRECTORY) {
            Ok(dir) => Ok(Some(Self(dir))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The regular file `rel`, open for reading.
    pub fn file(&self, rel: &str) -> io::Result<std::fs::File> {
        // Non-blocking: a FIFO opens at once and is then refused.
        let file = beneath(self.fd(), rel, OFlags::RDONLY | OFlags::NONBLOCK)?;
        let file = std::fs::File::from(file);
        if file.metadata()?.is_file() {
            Ok(file)
        } else {
            Err(refused(&format!("{rel} is no regular file")))
        }
    }

    /// The bytes of the regular file `rel`.
    pub fn read(&self, rel: &str) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        io::Read::read_to_end(&mut self.file(rel)?, &mut bytes)?;
        Ok(bytes)
    }

    /// Give `from` the name `to`, which must be free.
    pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let split = |path| str::rsplit_once(path, '/').unwrap_or((".", path));
        let ((from_dir, from), (to_dir, to)) = (split(from), split(to));
        let open = |dir| beneath(self.fd(), dir, OFlags::PATH | OFlags::DIRECTORY);
        let (from_dir, to_dir) = (open(from_dir)?, open(to_dir)?);
        Ok(rustix::fs::renameat_with(from_dir, from, to_dir, to, RenameFlags::NOREPLACE)?)
    }

    /// Give the directory `name` at the top, and all it holds, the `label` as
    /// its `attribute` ([`LABEL`]). No link in it is followed.
    pub fn label_tree(&self, name: &str, attribute: &str, label: &[u8]) -> io::Result<()> {
        label_all(beneath(self.fd(), name, OFlags::RDONLY | OFlags::DIRECTORY)?, attribute, label)
    }

    /// Remove the directory `name` at the top with all it holds, when it is
    /// there. No link in it is followed.
    pub fn remove_tree(&self, name: &str) -> io::Result<()> {
        match std::fs::remove_dir_all(below_fd(self.fd(), name)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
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
    /// or, should that fail, left beside it under a name nothing of init's
    /// removes ([`park`]), which the refusal names. Nothing is removed blind.
    pub fn put_link(
        &self,
        rel: &str,
        name: &str,
        target: &str,
        ours: fn(&[u8]) -> bool,
    ) -> io::Result<()> {
        let dir = self.dir(rel)?;
        if look(dir.as_fd(), name)? == Found::Absent {
            match rustix::fs::symlinkat(target, &dir, name) {
                Ok(()) => return Ok(()),
                Err(Errno::EXIST) => {}
                Err(e) => return Err(e.into()),
            }
        }
        let foreign = || refused(&format!("{rel}/{name} holds no link init made, and stays"));
        match look(dir.as_fd(), name)? {
            Found::Link(text) if text == target.as_bytes() => return Ok(()),
            Found::Link(text) if ours(&text) => {}
            Found::Absent => return Err(refused(&format!("{rel}/{name} came and went"))),
            Found::Link(_) | Found::File(_) | Found::Other => return Err(foreign()),
        }
        self.swap_link(rel, name, target, &|found| matches!(found, Found::Link(text) if ours(text)))
    }

    /// Replace what `name` in the directory `rel` holds, when `ours` accepts
    /// it, by a link to `target`, as [`Top::put_link`] says: swapped in, and
    /// what came out removed only when `ours` still accepts it.
    pub fn swap_link(
        &self,
        rel: &str,
        name: &str,
        target: &str,
        ours: &dyn Fn(&Found) -> bool,
    ) -> io::Result<()> {
        if !ours(&look(self.dir(rel)?.as_fd(), name)?) {
            return Err(refused(&format!(
                "{rel}/{name} holds nothing init may replace, and stays"
            )));
        }
        let new = self.new_link(rel, name, target)?;
        self.swap_in(rel, &new, name, target, ours)
    }

    /// Make a link to `target` beside `name` in the directory `rel`, under
    /// the name of its own that this returns, for [`Top::swap_in`] or
    /// [`Top::drop_link`].
    pub fn new_link(&self, rel: &str, name: &str, target: &str) -> io::Result<String> {
        let new = spare(name);
        rustix::fs::symlinkat(target, self.dir(rel)?, &new)?;
        Ok(new)
    }

    /// Remove `new` from the directory `rel` when it is still a link to
    /// `target`.
    pub fn drop_link(&self, rel: &str, new: &str, target: &str) -> io::Result<()> {
        let dir = self.dir(rel)?;
        match look(dir.as_fd(), new)? {
            Found::Link(text) if text == target.as_bytes() => unlink_if_there(dir.as_fd(), new),
            _ => Ok(()),
        }
    }

    /// Give the link `new` to `target` ([`Top::new_link`]) the name `name`
    /// where that is free: nothing is ever replaced.
    pub fn name_link(&self, rel: &str, new: &str, name: &str, target: &str) -> io::Result<()> {
        let dir = self.dir(rel)?;
        if let Err(e) = rustix::fs::renameat_with(&dir, new, &dir, name, RenameFlags::NOREPLACE) {
            self.drop_link(rel, new, target)?;
            return Err(e.into());
        }
        Ok(())
    }

    /// Swap the link `new` to `target` ([`Top::new_link`]) with what `name`
    /// in the directory `rel` holds, as [`Top::swap_link`] says.
    pub fn swap_in(
        &self,
        rel: &str,
        new: &str,
        name: &str,
        target: &str,
        ours: &dyn Fn(&Found) -> bool,
    ) -> io::Result<()> {
        let dir = self.dir(rel)?;
        let swap = || rustix::fs::renameat_with(&dir, new, &dir, name, RenameFlags::EXCHANGE);
        if let Err(e) = swap() {
            self.drop_link(rel, new, target)?;
            return Err(e.into());
        }
        if ours(&look(dir.as_fd(), new)?) {
            return unlink_if_there(dir.as_fd(), new);
        }
        if let Err(e) = swap() {
            let kept = park(dir.as_fd(), new, name);
            return Err(refused(&format!(
                "{rel}/{name} changed while init replaced its link: what took the name now \
                 lies at {rel}/{kept} ({e})"
            )));
        }
        self.drop_link(rel, new, target)?;
        Err(refused(&format!("{rel}/{name} holds nothing init may replace, and stays")))
    }

    /// Make the empty regular file `name` in the directory `rel` unless one
    /// is there; anything else there refuses. Nothing that is there is
    /// opened.
    pub fn touch(&self, rel: &str, name: &str) -> io::Result<()> {
        let dir = self.dir(rel)?;
        if look(dir.as_fd(), name)? == Found::Absent {
            let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL;
            match beneath(dir.as_fd(), name, flags) {
                Ok(_) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        match look(dir.as_fd(), name)? {
            Found::File(_) => Ok(()),
            _ => Err(refused(&format!("{rel}/{name} is no regular file"))),
        }
    }
}

#[cfg(test)]
#[path = "volume_files_tests.rs"]
mod tests;
