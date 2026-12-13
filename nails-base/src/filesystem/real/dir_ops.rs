// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Directory listing, enumeration, copy, size, and submount operations.

use super::noatime::{OpenKind, open_noatime, read_dir_noatime};
use crate::{NailsError, Result};
use nails_teardown::nomount;
use rustix::fs::{FileType, Statx};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub(super) fn list_directory(dir: &Path) -> Result<Vec<PathBuf>> {
    let entries = read_dir_noatime(dir).map_err(|e| {
        NailsError::io(
            dir,
            std::io::Error::new(
                e.kind(),
                format!("Failed to read directory {}: {}", dir.display(), e),
            ),
        )
    })?;

    Ok(entries.into_iter().map(|e| dir.join(e.name)).collect())
}

pub(super) fn modified_time(path: &Path) -> Result<std::time::SystemTime> {
    let metadata = nomount::look(path, true).map_err(|e| {
        NailsError::io(
            path,
            std::io::Error::new(
                e.kind(),
                format!("Failed to get metadata for {}: {}", path.display(), e),
            ),
        )
    })?;

    let modified = nomount::modified(&metadata).ok_or_else(|| {
        let e = std::io::Error::from(std::io::ErrorKind::Unsupported);
        NailsError::io(
            path,
            std::io::Error::new(
                e.kind(),
                format!(
                    "Failed to get modification time for {}: {}",
                    path.display(),
                    e
                ),
            ),
        )
    })?;

    Ok(modified)
}

/// Copy the contents of `src` into `dst`, atime-safe and in-process.
///
/// This replaces the former `cp -a` child process. Like `cp -a` it keeps modes,
/// ownership, timestamps, symlinks, hard links, special files and extended
/// attributes, but unlike `cp -a` it opens every source for reading with
/// `O_NOATIME`, so snapshotting a decoy tree (the vfat `/boot` pivot) never
/// updates the lower files' access times — a forensic tell `cp` would leave.
///
/// `O_NOATIME` requires owning the file (or `CAP_FOWNER`); for a source the
/// caller does not own the open falls back to a plain read, which is still
/// correct, only not atime-preserving for that one file. Ownership, xattrs and
/// timestamp restoration on the destination are best-effort: a vfat lower (the
/// only filesystem that takes this path) carries none of them, and a tmpfs that
/// rejects a `user.*` xattr must not fail the snapshot.
pub(super) fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
    let mut hard_links: HashMap<(u64, u64), PathBuf> = HashMap::new();
    copy_dir_contents(src, dst, &mut hard_links).map_err(|err| {
        NailsError::io(
            src,
            io::Error::new(
                err.kind(),
                format!(
                    "atime-safe copy of {}/. into {} failed: {}",
                    src.display(),
                    dst.display(),
                    err
                ),
            ),
        )
    })
}

/// Recursively copy the entries of `src_dir` into the already-existing `dst_dir`.
fn copy_dir_contents(
    src_dir: &Path,
    dst_dir: &Path,
    hard_links: &mut HashMap<(u64, u64), PathBuf>,
) -> io::Result<()> {
    for entry in read_dir_noatime(src_dir)? {
        let name = entry.name;
        let src = src_dir.join(&name);
        let dst = dst_dir.join(&name);
        let meta = nomount::look(&src, false)?;
        let file_type = FileType::from_raw_mode(meta.stx_mode.into());

        if file_type == FileType::Directory {
            match std::fs::create_dir(&dst) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            copy_dir_contents(&src, &dst, hard_links)?;
            // Apply the directory's own metadata AFTER its children exist, so
            // creating them does not bump the mtime we are about to restore.
            apply_metadata(&src, &dst, &meta, false);
        } else if file_type == FileType::Symlink {
            let target = std::fs::read_link(&src)?;
            std::os::unix::fs::symlink(&target, &dst)?;
            apply_metadata(&src, &dst, &meta, true);
        } else if file_type == FileType::RegularFile {
            // A file reached through several hard links is copied once and then
            // hard-linked, so the destination preserves the link structure.
            let key = (
                rustix::fs::makedev(meta.stx_dev_major, meta.stx_dev_minor),
                meta.stx_ino,
            );
            if meta.stx_nlink > 1
                && let Some(first) = hard_links.get(&key)
            {
                std::fs::hard_link(first, &dst)?;
                continue;
            }
            copy_file_noatime(&src, &dst)?;
            apply_metadata(&src, &dst, &meta, false);
            if meta.stx_nlink > 1 {
                hard_links.insert(key, dst);
            }
        } else {
            // FIFO, socket or device node: recreate it with mknod, best-effort.
            copy_special_file(&dst, &meta, file_type);
            apply_metadata(&src, &dst, &meta, false);
        }
    }
    Ok(())
}

/// Copy one regular file's contents, reading the source with `O_NOATIME`.
fn copy_file_noatime(src: &Path, dst: &Path) -> io::Result<()> {
    let fd = open_noatime(src, OpenKind::FileNoFollow)?;
    let mut reader = std::fs::File::from(fd);
    let mut writer = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)?;
    io::copy(&mut reader, &mut writer)?;
    Ok(())
}

/// Recreate a FIFO, socket or device node. Best-effort: a snapshot target that
/// cannot hold one (or a caller without privilege for a device node) is skipped
/// rather than failing the whole snapshot.
fn copy_special_file(dst: &Path, meta: &Statx, file_type: FileType) {
    use nix::sys::stat::{Mode, SFlag, mknod};

    let kind = match file_type {
        FileType::Fifo => SFlag::S_IFIFO,
        FileType::Socket => SFlag::S_IFSOCK,
        FileType::CharacterDevice => SFlag::S_IFCHR,
        FileType::BlockDevice => SFlag::S_IFBLK,
        _ => return,
    };
    let perm = Mode::from_bits_truncate(u32::from(meta.stx_mode) & 0o7777);
    let rdev = rustix::fs::makedev(meta.stx_rdev_major, meta.stx_rdev_minor);
    let _ = mknod(dst, kind, perm, rdev);
}

/// Apply mode, ownership, extended attributes and timestamps from `src`'s
/// metadata onto `dst`. Ownership, xattrs and timestamps are best-effort; the
/// mode is only applied to non-symlinks (a symlink's own mode is fixed). The
/// timestamps are set last so no earlier step overwrites the restored atime.
fn apply_metadata(src: &Path, dst: &Path, meta: &Statx, is_symlink: bool) {
    if !is_symlink {
        let mode = u32::from(meta.stx_mode) & 0o7777;
        let _ = std::fs::set_permissions(dst, std::fs::Permissions::from_mode(mode));
    }
    restore_ownership(dst, meta, is_symlink);
    copy_xattrs(src, dst);
    restore_times(dst, meta, is_symlink);
}

fn restore_ownership(dst: &Path, meta: &Statx, is_symlink: bool) {
    use nix::fcntl::{AT_FDCWD, AtFlags};
    use nix::unistd::{Gid, Uid, fchownat};

    let flag = if is_symlink {
        AtFlags::AT_SYMLINK_NOFOLLOW
    } else {
        AtFlags::empty()
    };
    let _ = fchownat(
        AT_FDCWD,
        dst,
        Some(Uid::from_raw(meta.stx_uid)),
        Some(Gid::from_raw(meta.stx_gid)),
        flag,
    );
}

fn restore_times(dst: &Path, meta: &Statx, is_symlink: bool) {
    use nix::fcntl::AT_FDCWD;
    use nix::sys::stat::{UtimensatFlags, utimensat};
    use nix::sys::time::TimeSpec;

    let atime = TimeSpec::new(meta.stx_atime.tv_sec, meta.stx_atime.tv_nsec.into());
    let mtime = TimeSpec::new(meta.stx_mtime.tv_sec, meta.stx_mtime.tv_nsec.into());
    let flag = if is_symlink {
        UtimensatFlags::NoFollowSymlink
    } else {
        UtimensatFlags::FollowSymlink
    };
    let _ = utimensat(AT_FDCWD, dst, &atime, &mtime, flag);
}

/// Copy every extended attribute from `src` to `dst`, following no symlinks.
/// Best-effort: a filesystem without xattr support or one that rejects a name is
/// silently skipped.
fn copy_xattrs(src: &Path, dst: &Path) {
    let Ok(size) = rustix::fs::llistxattr_query(src) else {
        return;
    };
    if size == 0 {
        return;
    }
    let mut names = vec![0u8; size];
    let Ok(written) = rustix::fs::llistxattr(src, &mut names[..]) else {
        return;
    };
    names.truncate(written);

    for name in names.split(|b| *b == 0).filter(|n| !n.is_empty()) {
        let name = OsStr::from_bytes(name);
        let Ok(vsize) = rustix::fs::lgetxattr_query(src, name) else {
            continue;
        };
        let mut value = vec![0u8; vsize];
        let Ok(vwritten) = rustix::fs::lgetxattr(src, name, &mut value[..]) else {
            continue;
        };
        value.truncate(vwritten);
        let _ = rustix::fs::lsetxattr(dst, name, &value, rustix::fs::XattrFlags::empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    #[test]
    fn copy_tree_errors_when_the_source_is_missing() {
        let temp_dir = tempfile::tempdir().unwrap();
        let dst = temp_dir.path().join("dst");
        fs::create_dir_all(&dst).unwrap();

        let err = copy_tree(&temp_dir.path().join("nope"), &dst).unwrap_err();
        assert!(matches!(err, NailsError::IoError { .. }), "got {err:?}");
    }

    #[test]
    fn copy_tree_copies_nested_content_and_directory_metadata() {
        let temp_dir = tempfile::tempdir().unwrap();
        let src = temp_dir.path().join("src");
        let dst = temp_dir.path().join("dst");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(src.join("sub/deep.txt"), "deep").unwrap();
        fs::set_permissions(src.join("sub"), fs::Permissions::from_mode(0o750)).unwrap();

        copy_tree(&src, &dst).unwrap();

        assert_eq!(
            fs::read_to_string(dst.join("sub/deep.txt")).unwrap(),
            "deep"
        );
        assert_eq!(
            fs::symlink_metadata(dst.join("sub"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o750
        );
    }

    #[test]
    fn copy_tree_does_not_update_the_source_access_time() {
        // tmpfs is usually relatime, which only bumps atime when it is older than
        // mtime; set atime well before mtime so a non-O_NOATIME read WOULD update
        // it, making this a real regression guard rather than a relatime no-op.
        let temp_dir = tempfile::tempdir().unwrap();
        let src = temp_dir.path().join("src");
        let dst = temp_dir.path().join("dst");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();
        let file = src.join("secret.txt");
        fs::write(&file, "watch my atime").unwrap();

        let old_atime = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000);
        let mtime = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(2_000_000);
        let handle = fs::File::options().write(true).open(&file).unwrap();
        handle
            .set_times(
                fs::FileTimes::new()
                    .set_accessed(old_atime)
                    .set_modified(mtime),
            )
            .unwrap();
        drop(handle);
        let before = fs::metadata(&file).unwrap().accessed().unwrap();

        copy_tree(&src, &dst).unwrap();

        let after = fs::metadata(&file).unwrap().accessed().unwrap();
        assert_eq!(
            before, after,
            "O_NOATIME read must leave the source access time untouched"
        );
        // And the content still copied.
        assert_eq!(
            fs::read_to_string(dst.join("secret.txt")).unwrap(),
            "watch my atime"
        );
    }

    #[test]
    fn copy_tree_preserves_extended_attributes_when_supported() {
        use rustix::fs::XattrFlags;

        let temp_dir = tempfile::tempdir().unwrap();
        let src = temp_dir.path().join("src");
        let dst = temp_dir.path().join("dst");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();
        let file = src.join("a.txt");
        fs::write(&file, "a").unwrap();

        // Some tmpfs configurations reject user.* xattrs; self-skip if so.
        if rustix::fs::lsetxattr(&file, "user.nails.test", b"v", XattrFlags::empty()).is_err() {
            return;
        }

        copy_tree(&src, &dst).unwrap();

        let mut buf = [0u8; 16];
        let n = rustix::fs::lgetxattr(dst.join("a.txt"), "user.nails.test", &mut buf[..]).unwrap();
        assert_eq!(&buf[..n], b"v");
    }

    #[test]
    fn copy_tree_preserves_symlinks_modes_timestamps_and_hard_links() {
        let temp_dir = tempfile::tempdir().unwrap();
        let src = temp_dir.path().join("src");
        let dst = temp_dir.path().join("dst");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();
        let file = src.join("a.txt");
        fs::write(&file, "a").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        let mtime = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
        fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        fs::hard_link(&file, src.join("b.txt")).unwrap();
        symlink("a.txt", src.join("link")).unwrap();

        copy_tree(&src, &dst).unwrap();

        let copied = fs::symlink_metadata(dst.join("a.txt")).unwrap();
        assert_eq!(copied.permissions().mode() & 0o7777, 0o640);
        assert_eq!(copied.modified().unwrap(), mtime);
        // The destination atime/mtime are restored from the source (cp -a parity).
        assert_eq!(
            copied.accessed().unwrap(),
            fs::symlink_metadata(&file).unwrap().accessed().unwrap()
        );
        assert_eq!(
            fs::symlink_metadata(dst.join("b.txt")).unwrap().ino(),
            copied.ino()
        );
        assert!(fs::symlink_metadata(dst.join("link")).unwrap().is_symlink());
        assert_eq!(fs::read_link(dst.join("link")).unwrap(), Path::new("a.txt"));
    }

    #[test]
    fn copy_tree_recreates_fifos_and_sockets() {
        let temp_dir = tempfile::tempdir().unwrap();
        let src = temp_dir.path().join("src");
        let dst = temp_dir.path().join("dst");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            src.join("fifo"),
            FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o640),
            0,
        )
        .unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(src.join("sock")).unwrap();

        copy_tree(&src, &dst).unwrap();

        let kind = |name: &str| {
            let meta = nomount::look(&dst.join(name), false).unwrap();
            FileType::from_raw_mode(meta.stx_mode.into())
        };
        assert_eq!(kind("fifo"), FileType::Fifo);
        assert_eq!(kind("sock"), FileType::Socket);
    }

    #[test]
    fn copy_tree_accepts_source_paths_that_are_not_utf8() {
        let temp_dir = tempfile::tempdir().unwrap();
        let src = temp_dir.path().join(OsStr::from_bytes(b"src-\xff"));
        let dst = temp_dir.path().join("dst");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(src.join("a.txt"), "a").unwrap();

        copy_tree(&src, &dst).unwrap();

        assert_eq!(fs::read_to_string(dst.join("a.txt")).unwrap(), "a");
    }
}
