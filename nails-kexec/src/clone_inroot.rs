//! Writes into the clone's copy, each path resolved inside it.

use std::io;
use std::path::{Path, PathBuf};

/// Whose a file [`InRoot`] writes is: the old file's owner and mode where
/// there was one, this process's, or a given owner.
#[derive(Clone, Copy)]
enum Owner {
    Kept,
    Mine,
    Given(u32, u32),
}

/// The copy on the volume, for the writes after the copy: every path is
/// resolved inside it (`RESOLVE_IN_ROOT`), so a link the copy holds, such
/// as an absolute `/usr/local/sbin`, never leads a write onto the system
/// the copy was taken from.
pub struct InRoot {
    root: rustix::fd::OwnedFd,
    path: PathBuf,
}

impl InRoot {
    /// The copy whose root directory is `root`.
    pub fn open(root: &Path) -> io::Result<Self> {
        use rustix::fs::{Mode, OFlags};
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        Ok(Self { root: rustix::fs::open(root, flags, Mode::empty())?, path: root.to_path_buf() })
    }

    pub(super) fn resolve() -> rustix::fs::ResolveFlags {
        use rustix::fs::ResolveFlags;
        ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV
    }

    fn at(&self, rel: &str, flags: rustix::fs::OFlags) -> io::Result<rustix::fd::OwnedFd> {
        use rustix::fs::{Mode, OFlags};
        let rel = if rel.is_empty() { "." } else { rel };
        let flags = flags | OFlags::CLOEXEC;
        Ok(rustix::fs::openat2(&self.root, rel, flags, Mode::empty(), Self::resolve())?)
    }

    /// The directory `rel`, made with mode 0755 (and its parents) where
    /// missing, open for reading.
    pub fn dir(&self, rel: &str) -> io::Result<rustix::fd::OwnedFd> {
        use rustix::fs::{Mode, OFlags};
        let mut done = String::new();
        for part in rel.split('/').filter(|part| !part.is_empty()) {
            let next = if done.is_empty() { part.to_string() } else { format!("{done}/{part}") };
            match self.at(&next, OFlags::PATH | OFlags::DIRECTORY) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let parent = self.at(&done, OFlags::PATH | OFlags::DIRECTORY)?;
                    match rustix::fs::mkdirat(&parent, part, Mode::from_raw_mode(0o755)) {
                        Ok(()) => {}
                        // A name there that does not resolve inside the copy:
                        // a link that leads out of it, which is refused.
                        Err(rustix::io::Errno::EXIST) => {
                            return Err(io::Error::other(format!(
                                "{next} in the copy is a link that leads out of it"
                            )));
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                Err(e) => return Err(e),
            }
            done = next;
        }
        self.at(&done, OFlags::RDONLY | OFlags::DIRECTORY)
    }

    /// Refuse unless the directory `rel` is no link, is missing, or is a link
    /// to a directory right beside it (Fedora's `sbin -> bin`). Any other
    /// link leads past the owner checks of the directories on the way, and
    /// the system follows an absolute one out of the copy at `activate`.
    pub fn plain_way(&self, rel: &str) -> io::Result<()> {
        use rustix::fs::{AtFlags, FileType, Mode, OFlags, ResolveFlags};
        let (parent, name) = rel.rsplit_once('/').unwrap_or(("", rel));
        let dir = match self.at(parent, OFlags::PATH | OFlags::DIRECTORY) {
            Ok(dir) => dir,
            // Made by `dir` later, with nothing below it.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        match rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if FileType::from_raw_mode(stat.st_mode) != FileType::Symlink => {
                return Ok(());
            }
            Ok(_) => {}
            Err(rustix::io::Errno::NOENT) => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        let away = || {
            io::Error::other(format!("{rel} in the copy is a link that leads out of its directory"))
        };
        let how = ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV;
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let target =
            rustix::fs::openat2(&dir, name, flags, Mode::empty(), how).map_err(|_| away())?;
        let up = rustix::fs::openat(&target, "..", flags, Mode::empty())?;
        let (up, dir) = (rustix::fs::fstat(&up)?, rustix::fs::fstat(&dir)?);
        if (up.st_dev, up.st_ino) != (dir.st_dev, dir.st_ino) {
            return Err(away());
        }
        Ok(())
    }

    /// Whether `rel` is there (its links followed inside the copy).
    pub fn exists(&self, rel: &str) -> io::Result<bool> {
        match self.at(rel, rustix::fs::OFlags::PATH) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// The file `rel`'s bytes, `None` where it does not exist.
    pub fn read(&self, rel: &str) -> io::Result<Option<Vec<u8>>> {
        use rustix::fs::OFlags;
        match self.at(rel, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK) {
            Ok(fd) => {
                let mut bytes = Vec::new();
                std::io::Read::read_to_end(&mut std::fs::File::from(fd), &mut bytes)?;
                Ok(Some(bytes))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Write `bytes` to `rel` through a new name renamed over it, with
    /// `mode`, or with the old file's owner and mode where `keep` and it
    /// existed.
    pub fn write(&self, rel: &str, bytes: &[u8], mode: u32, keep: bool) -> io::Result<()> {
        self.write_as(rel, bytes, mode, if keep { Owner::Kept } else { Owner::Mine })
    }

    /// [`write`](Self::write) with the owner `(uid, gid)` and `mode`,
    /// whatever the old file was.
    pub fn write_owned(
        &self,
        rel: &str,
        bytes: &[u8],
        mode: u32,
        (uid, gid): (u32, u32),
    ) -> io::Result<()> {
        self.write_as(rel, bytes, mode, Owner::Given(uid, gid))
    }

    fn write_as(&self, rel: &str, bytes: &[u8], mode: u32, owner: Owner) -> io::Result<()> {
        use rustix::fs::{AtFlags, Mode};
        let (parent, name) = rel.rsplit_once('/').unwrap_or(("", rel));
        let dir = self.dir(parent)?;
        let old = match rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if matches!(owner, Owner::Kept) => Some(stat),
            Ok(_) => None,
            Err(rustix::io::Errno::NOENT) => None,
            Err(e) => return Err(e.into()),
        };
        let new = format!(".{name}.new");
        match rustix::fs::unlinkat(&dir, new.as_str(), AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        let file = Self::create_new(&dir, &new)?;
        std::io::Write::write_all(&mut &file, bytes)?;
        match (old, owner) {
            (Some(stat), _) => {
                std::os::unix::fs::fchown(&file, Some(stat.st_uid), Some(stat.st_gid))?;
                rustix::fs::fchmod(&file, Mode::from_raw_mode(stat.st_mode & 0o7777))?;
            }
            (None, Owner::Given(uid, gid)) => {
                std::os::unix::fs::fchown(&file, Some(uid), Some(gid))?;
                rustix::fs::fchmod(&file, Mode::from_raw_mode(mode))?;
            }
            (None, _) => rustix::fs::fchmod(&file, Mode::from_raw_mode(mode))?,
        }
        rustix::fs::renameat(&dir, new.as_str(), &dir, name)?;
        Ok(())
    }

    /// The new file `name` in `dir`, open for writing: refused where
    /// something is at that name, a link included, so that nothing is ever
    /// written through what another process put there.
    pub(super) fn create_new(dir: &rustix::fd::OwnedFd, name: &str) -> io::Result<std::fs::File> {
        use rustix::fs::{Mode, OFlags};
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let file = rustix::fs::openat(dir, name, flags, Mode::from_raw_mode(0o600))?;
        Ok(file.into())
    }

    /// The path a tool given `rel` by name reaches, refused unless it is the
    /// directory `dir` resolved inside the copy (no link leads it out).
    pub fn checked(&self, rel: &str, dir: &rustix::fd::OwnedFd) -> io::Result<PathBuf> {
        let inside = rustix::fs::fstat(dir)?;
        let path = self.path.join(rel);
        let reached = nails_sys::nomount::look(&path, true)?;
        let dev = rustix::fs::makedev(reached.stx_dev_major, reached.stx_dev_minor);
        if (dev, reached.stx_ino) == (inside.st_dev, inside.st_ino) {
            Ok(path)
        } else {
            Err(io::Error::other(format!("{rel} in the copy leads out of it")))
        }
    }
}
