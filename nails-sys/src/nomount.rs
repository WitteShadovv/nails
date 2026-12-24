// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Looks at a path without mounting an automount point there.
//!
//! `std::fs::metadata`, `symlink_metadata`, `DirEntry::metadata` and the
//! `Path` checks built on them call `statx` without `AT_NO_AUTOMOUNT` on
//! glibc, so a look at an autofs point on the decoy mounts it. These ask
//! `statx` with that flag. The crates that touch decoy paths forbid the std
//! calls through their `clippy.toml`.
//!
//! The flag spares the last component of the path only: an automount point
//! on the way to it is mounted by the walk, and so is the last component
//! when the path ends in `/`. These calls need `statx` (Linux 4.11); on an
//! older kernel every answer is an error.
//!
//! While a [`crate::decoy::quiet`] guard lives, every look goes through its
//! copy of the mounts, so that no link on the way takes an access time.

use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::decoy;
use rustix::fs::{AtFlags, FileType, Statx, StatxFlags};

/// The flags of a look that follows a link at the end of the path.
pub const FOLLOW: AtFlags = AtFlags::NO_AUTOMOUNT;

/// The flags of a look at a link itself.
pub const NOFOLLOW: AtFlags = AtFlags::NO_AUTOMOUNT.union(AtFlags::SYMLINK_NOFOLLOW);

/// The `statx` flags of a look, following a link at the end when `follow`.
#[must_use]
pub fn flags(follow: bool) -> AtFlags {
    if follow { FOLLOW } else { NOFOLLOW }
}

/// The basic `statx` fields of the file at `path`, following a link there
/// when `follow`. Nothing there is `NotFound`, as with `std::fs::metadata`.
pub fn look(path: &Path, follow: bool) -> io::Result<Statx> {
    decoy::look(path, follow, StatxFlags::BASIC_STATS)
}

/// The modification time of a [`look`], as `Metadata::modified` gives it;
/// `None` when the kernel did not report it.
#[must_use]
pub fn modified(st: &Statx) -> Option<SystemTime> {
    if !StatxFlags::from_bits_retain(st.stx_mask).contains(StatxFlags::MTIME) {
        return None;
    }
    let (secs, nanos) = (st.stx_mtime.tv_sec, st.stx_mtime.tv_nsec);
    let whole = Duration::from_secs(secs.unsigned_abs());
    let at = if secs < 0 {
        UNIX_EPOCH.checked_sub(whole)
    } else {
        UNIX_EPOCH.checked_add(whole)
    };
    at?.checked_add(Duration::from_nanos(u64::from(nanos)))
}

/// The type of the file at `path`, following a link there when `follow`;
/// `None` when nothing is there. Any other error is returned, not taken
/// for absent.
pub fn file_type(path: &Path, follow: bool) -> io::Result<Option<FileType>> {
    match decoy::look(path, follow, StatxFlags::TYPE) {
        Ok(stat) => Ok(Some(FileType::from_raw_mode(u32::from(stat.stx_mode)))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Whether something is at `path`, following links, like `Path::exists`:
/// `false` on any error.
pub fn exists(path: &Path) -> bool {
    matches!(file_type(path, true), Ok(Some(_)))
}

/// Whether something is at `path`, following links, like `Path::try_exists`:
/// `Ok(false)` only when nothing is there, any other error is returned.
pub fn try_exists(path: &Path) -> io::Result<bool> {
    file_type(path, true).map(|t| t.is_some())
}

/// Whether `path` is a directory, following links, like `Path::is_dir`:
/// `false` on any error.
pub fn is_dir(path: &Path) -> bool {
    matches!(file_type(path, true), Ok(Some(FileType::Directory)))
}

/// [`file_type`] of `path` itself, for a file of a session in `/run`: a memory
/// file system, whose access times are on no disk. It needs no copy of the
/// mounts, whose refusal would end the session (`refence`).
pub fn runtime_file_type(path: &Path) -> io::Result<Option<FileType>> {
    match rustix::fs::statx(rustix::fs::CWD, path, NOFOLLOW, StatxFlags::TYPE) {
        Ok(st) => Ok(Some(FileType::from_raw_mode(st.stx_mode.into()))),
        Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Whether `path` is a regular file, following links, like `Path::is_file`:
/// `false` on any error.
pub fn is_file(path: &Path) -> bool {
    matches!(file_type(path, true), Ok(Some(FileType::RegularFile)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_look_passes_no_automount() {
        // A temporary directory holds no automount point, so the answers
        // below cannot tell whether the flag was passed: these can.
        for follow in [true, false] {
            let f = flags(follow);
            assert!(f.contains(AtFlags::NO_AUTOMOUNT), "follow={follow}");
            assert_eq!(f.contains(AtFlags::SYMLINK_NOFOLLOW), !follow);
            assert_eq!(f.bits() & !NOFOLLOW.bits(), 0, "no other flag");
        }
        assert_eq!(
            NOFOLLOW.bits(),
            AtFlags::NO_AUTOMOUNT.bits() | AtFlags::SYMLINK_NOFOLLOW.bits()
        );
    }

    /// A session's own files in `/run` need no copy of the mounts, so none
    /// that the kernel refuses can end the session.
    #[test]
    fn a_look_at_a_session_file_makes_no_copy() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        let before = decoy::copies();
        let regular = Some(FileType::RegularFile);
        assert_eq!(runtime_file_type(&file).unwrap(), regular);
        assert_eq!(runtime_file_type(&dir.path().join("gone")).unwrap(), None);
        assert_eq!(runtime_file_type(&file.join("below")).unwrap(), None);
        assert_eq!(decoy::copies(), before);
    }

    #[test]
    fn tells_a_directory_a_file_a_link_and_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        let link = dir.path().join("l");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let gone = dir.path().join("gone");
        let dangling = dir.path().join("d");
        std::os::unix::fs::symlink(&gone, &dangling).unwrap();

        assert_eq!(
            file_type(dir.path(), true).unwrap(),
            Some(FileType::Directory)
        );
        assert_eq!(file_type(&file, true).unwrap(), Some(FileType::RegularFile));
        assert_eq!(file_type(&link, true).unwrap(), Some(FileType::RegularFile));
        assert_eq!(file_type(&link, false).unwrap(), Some(FileType::Symlink));
        assert_eq!(file_type(&gone, false).unwrap(), None);
        assert!(exists(&file));
        assert!(exists(&link));
        assert!(!exists(&gone));
        assert!(
            !exists(&dangling),
            "a dangling link is absent, as with Path::exists"
        );
        assert!(try_exists(&file).unwrap());
        assert!(!try_exists(&gone).unwrap());
        assert!(is_dir(dir.path()));
        assert!(!is_dir(&file));
        assert!(!is_dir(&gone));
        assert!(is_file(&link));
        assert!(!is_file(dir.path()));
        assert!(!is_file(&gone));
    }

    #[test]
    fn a_look_reads_the_mode_and_the_owner() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"xyz").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        let link = dir.path().join("l");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let meta = std::fs::metadata(&file).unwrap();

        let st = look(&link, true).unwrap();
        assert_eq!(u32::from(st.stx_mode) & 0o7777, 0o640);
        assert_eq!(st.stx_uid, meta.uid());
        assert_eq!(st.stx_size, 3);
        let st = look(&link, false).unwrap();
        assert_eq!(
            FileType::from_raw_mode(u32::from(st.stx_mode)),
            FileType::Symlink
        );
        let st = look(&file, true).unwrap();
        assert_eq!(modified(&st), Some(meta.modified().unwrap()));
        let mut old = st;
        old.stx_mtime.tv_sec = -2;
        old.stx_mtime.tv_nsec = 500_000_000;
        assert_eq!(
            modified(&old),
            UNIX_EPOCH.checked_sub(Duration::from_millis(1_500))
        );
        old.stx_mask &= !StatxFlags::MTIME.bits();
        assert_eq!(modified(&old), None);
        let err = look(&dir.path().join("gone"), true).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn an_error_other_than_absent_is_returned() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        // A path through a regular file is ENOTDIR, not absent.
        let below = file.join("below");
        let err = file_type(&below, false).unwrap_err();
        assert_eq!(
            err.raw_os_error(),
            Some(rustix::io::Errno::NOTDIR.raw_os_error())
        );
        assert!(!exists(&below));
        assert!(try_exists(&below).is_err());
        assert!(!is_dir(&below));
        assert!(!is_file(&below));
    }
}
