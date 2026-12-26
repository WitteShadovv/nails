// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! File and path operations for RealFilesystem.

use super::RealFilesystem;
use super::noatime::EntryType;
use crate::filesystem::bounded_walk::{BoundedWalk, Step, too_deep};
use crate::filesystem::{DiskUsage, MountRoot, PatternScan};
use crate::{IoResultExt, NailsError, Result};
use nails_sys::nomount;
use rustix::fs::Statx;
use std::path::{Path, PathBuf};

mod record_lock;
mod secure_delete;
mod user_write;

pub(super) use record_lock::record_lock_holder;
pub(super) use secure_delete::{secure_delete, secure_delete_dir_all};
pub(super) use user_write::write_user_file;

/// Whether a lookup that failed with `error` says that nothing is there: no
/// entry on the way (`ENOENT`), or a component on the way that is no
/// directory (`ENOTDIR`), below which nothing can be.
fn nothing_there(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

/// The file type a [`nomount::look`] read.
fn type_of(st: &Statx) -> rustix::fs::FileType {
    rustix::fs::FileType::from_raw_mode(st.stx_mode.into())
}

/// What a lookup of `path` (following a link there when `follow`) answers:
/// `is` of the type it found, no where nothing is there, and an error naming
/// `path` for any other failure.
fn looked_up(
    path: &Path,
    follow: bool,
    is: impl FnOnce(rustix::fs::FileType) -> bool,
) -> Result<bool> {
    match nomount::look(path, follow) {
        Ok(st) => Ok(is(type_of(&st))),
        Err(error) if nothing_there(&error) => Ok(false),
        Err(error) => Err(NailsError::io(path, error)),
    }
}

pub(super) fn path_exists(path: &Path) -> Result<bool> {
    looked_up(path, true, |_| true)
}

pub(super) fn is_directory(path: &Path) -> Result<bool> {
    looked_up(path, true, |t| t == rustix::fs::FileType::Directory)
}

pub(super) fn is_regular_file(path: &Path) -> Result<bool> {
    // `statx` reads the type without opening the file: a FIFO cannot block
    // it, and no device is opened.
    looked_up(path, true, |t| t == rustix::fs::FileType::RegularFile)
}

/// The device of the filesystem `path` resolves to, a link at its end
/// followed. An automount point there is not mounted: it reports its own
/// device, and the attach gate refuses a root that is one before it asks.
pub(super) fn device_id(path: &Path) -> Result<u64> {
    nomount::look(path, true)
        .map(|st| rustix::fs::makedev(st.stx_dev_major, st.stx_dev_minor))
        .at_path(path)
}

/// The `f_type` of an autofs in `statfs(2)` (`AUTOFS_SUPER_MAGIC`).
const AUTOFS_SUPER_MAGIC: i128 = 0x0187;

/// What `path` itself is, as one `statx` says that follows no link and
/// triggers no automount there: whether it is the root of a mount is `None`
/// when the kernel does not report the attribute. A kernel without `statx`
/// (before Linux 4.11) is asked with [`mount_root_without_statx`].
///
/// `statx` tells the automount points of NFS, CIFS, AFS and FUSE submounts
/// (`STATX_ATTR_AUTOMOUNT`). autofs, which systemd's automount units and the
/// automounters use, marks its points where `statx` does not look, so at
/// the root of a mount the filesystem on top is asked too ([`on_top`]): an
/// autofs is an automount point nothing is mounted on yet, or the directory
/// of an indirect map.
pub(super) fn mount_root(path: &Path) -> Result<MountRoot> {
    use rustix::fs::{AtFlags, CWD, FileType, StatxAttributes, StatxFlags, statx};

    let plain = || {
        let flags = AtFlags::NO_AUTOMOUNT.union(AtFlags::SYMLINK_NOFOLLOW);
        statx(CWD, path, flags, StatxFlags::TYPE)
    };
    let kept = nails_sys::decoy::look_kept(path, false, StatxFlags::TYPE);
    match kept.unwrap_or_else(plain) {
        Ok(stat) => {
            let says = |attribute| {
                stat.stx_attributes_mask
                    .contains(attribute)
                    .then(|| stat.stx_attributes.contains(attribute))
            };
            place(
                FileType::from_raw_mode(u32::from(stat.stx_mode)) == FileType::Symlink,
                says(StatxAttributes::AUTOMOUNT),
                says(StatxAttributes::MOUNT_ROOT),
                || on_top(path),
            )
        }
        Err(rustix::io::Errno::NOSYS) => mount_root_without_statx(path),
        Err(e) => Err(NailsError::io(path, std::io::Error::from(e))),
    }
}

/// What a place is, from what one `statx` said of it: whether it is a
/// `link`, and its `automount` and `mount_root` attributes, `None` where the
/// kernel does not report one. Only at the root of a mount is `on_top` asked
/// for the type of the filesystem on top there (an `f_type` of `statfs(2)`).
pub(super) fn place(
    link: bool,
    automount: Option<bool>,
    mount_root: Option<bool>,
    on_top: impl FnOnce() -> Result<i128>,
) -> Result<MountRoot> {
    if link {
        Ok(MountRoot::Link)
    } else if automount == Some(true) {
        Ok(MountRoot::Automount)
    } else {
        match mount_root {
            Some(true) if on_top()? == AUTOFS_SUPER_MAGIC => Ok(MountRoot::Automount),
            root => Ok(MountRoot::Entry(root)),
        }
    }
}

/// The type of the filesystem on top at `path` (an `f_type` of
/// `statfs(2)`), as `fstatfs` of an `O_PATH` descriptor says: opened so,
/// without `O_DIRECTORY`, it neither follows a link there nor triggers an
/// automount there, while `statfs` of the path would mount the point.
pub(super) fn on_top(path: &Path) -> Result<i128> {
    use rustix::fs::{CWD, Mode, OFlags, fstatfs, openat};

    let at = |e: rustix::io::Errno| NailsError::io(path, std::io::Error::from(e));
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match nails_sys::decoy::open_kept(path, flags) {
        Some(opened) => opened.map_err(|e| NailsError::io(path, e))?,
        None => openat(CWD, path, flags, Mode::empty()).map_err(at)?,
    };
    Ok(i128::from(fstatfs(&fd).map_err(at)?.f_type))
}

/// What `path` itself is where the kernel has no `statx`, as one `fstatat`
/// says that follows no link and triggers no automount there: a link, or
/// anything else, of which it does not say whether it is the root of a
/// mount or an automount point.
pub(super) fn mount_root_without_statx(path: &Path) -> Result<MountRoot> {
    use rustix::fs::{AtFlags, CWD, FileType, statat};

    match statat(
        CWD,
        path,
        AtFlags::NO_AUTOMOUNT.union(AtFlags::SYMLINK_NOFOLLOW),
    ) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink => {
            Ok(MountRoot::Link)
        }
        Ok(_) => Ok(MountRoot::Entry(None)),
        Err(e) => Err(NailsError::io(path, std::io::Error::from(e))),
    }
}

/// Whether `path` itself is a block or character device node, as one
/// `statx` reads it that follows no link and triggers no automount there.
pub(super) fn is_device_node(path: &Path) -> Result<bool> {
    use rustix::fs::FileType;

    let found = nomount::look(path, false).at_path(path)?;
    Ok(matches!(
        type_of(&found),
        FileType::BlockDevice | FileType::CharacterDevice
    ))
}

pub(super) fn inode(path: &Path) -> Result<Option<u64>> {
    match nomount::look(path, true) {
        Ok(meta) => Ok(Some(meta.stx_ino)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).at_path(path),
    }
}

pub(super) fn is_symlink(path: &Path) -> Result<bool> {
    looked_up(path, false, |t| t == rustix::fs::FileType::Symlink)
}

pub(super) fn change_time(path: &Path) -> Result<std::time::SystemTime> {
    use std::time::{Duration, UNIX_EPOCH};
    let meta = nomount::look(path, false).at_path(path)?;
    // `stx_ctime`: whole seconds from the epoch, which may be before it, and
    // the nanoseconds past them.
    let nanos = Duration::from_nanos(u64::from(meta.stx_ctime.tv_nsec));
    let seconds = Duration::from_secs(meta.stx_ctime.tv_sec.unsigned_abs());
    Ok(if meta.stx_ctime.tv_sec < 0 {
        UNIX_EPOCH - seconds + nanos
    } else {
        UNIX_EPOCH + seconds + nanos
    })
}

pub(super) fn read_link(path: &Path) -> Result<PathBuf> {
    nails_sys::decoy::read_link_kept(path)
        .unwrap_or_else(|| std::fs::read_link(path))
        .at_path(path)
}

pub(super) fn is_overlay_whiteout(path: &Path) -> Result<bool> {
    Ok(nomount::look(path, false).is_ok_and(|meta| {
        type_of(&meta) == rustix::fs::FileType::CharacterDevice
            && (meta.stx_rdev_major, meta.stx_rdev_minor) == (0, 0)
    }))
}

pub(super) fn canonicalize(path: &Path) -> Result<PathBuf> {
    nails_sys::decoy::canonicalize_kept(path)
        .unwrap_or_else(|| std::fs::canonicalize(path))
        .at_path(path)
}

pub(super) fn supports_symlinks(dir: &Path) -> Result<bool> {
    let probe = dir.join(".nails_symlink_probe");
    let _ = std::fs::remove_file(&probe);
    match std::os::unix::fs::symlink(&probe, &probe) {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            Ok(true)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&probe);
            match e.raw_os_error() {
                Some(1) | Some(95) => Ok(false),
                _ => Err(NailsError::io(&probe, e)),
            }
        }
    }
}

pub(super) fn create_symlink(target: &Path, link: &Path) -> Result<()> {
    if matches!(
        nomount::file_type(link, false),
        Ok(Some(rustix::fs::FileType::Symlink))
    ) {
        let existing_target = std::fs::read_link(link).at_path(link)?;
        if existing_target == target {
            return Ok(());
        }
        return Err(NailsError::io(
            link,
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!(
                    "Symlink at {} already exists pointing to a different target",
                    link.display()
                ),
            ),
        ));
    }
    if nomount::exists(link) {
        return Err(NailsError::io(
            link,
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("Path already exists (not a symlink) at {}", link.display()),
            ),
        ));
    }
    std::os::unix::fs::symlink(target, link).at_path(link)
}

pub(super) fn disk_usage(path: &Path) -> Result<DiskUsage> {
    let stat = nix::sys::statvfs::statvfs(path)
        .map_err(|e| NailsError::io(path, std::io::Error::from(e)))?;
    let fragment_size = stat.fragment_size();
    Ok(DiskUsage {
        total: stat.blocks() * fragment_size,
        available: stat.blocks_available() * fragment_size,
    })
}

pub(super) fn create_directory(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path).at_path(path)
}

pub(super) fn set_permissions(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let perms = std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(path, perms).at_path(path)
}

pub(super) fn get_permissions(path: &Path) -> Result<u32> {
    let mode = nomount::look(path, true).at_path(path)?.stx_mode;
    Ok(u32::from(mode) & 0o7777)
}

/// The user id that owns `path` itself, as `lstat(2)` reads it.
pub(super) fn owner(path: &Path) -> Result<u32> {
    Ok(nomount::look(path, false).at_path(path)?.stx_uid)
}

pub(super) fn is_readable(path: &Path) -> Result<bool> {
    Ok(super::noatime::open_noatime(path, super::noatime::OpenKind::File).is_ok())
}

/// Whether this process may write to `path`, as the kernel answers it
/// (`faccessat2(2)` with the effective user): for a directory, whether it may
/// create files in it. A filesystem or a mount that is read-only, and an
/// immutable file, answer no. Nothing is created or opened, so no time and no
/// block changes: the volume may turn out to lie in a file of the decoy.
pub(super) fn is_writable(path: &Path) -> Result<bool> {
    let mut wanted = rustix::fs::Access::WRITE_OK;
    if nomount::is_dir(path) {
        wanted |= rustix::fs::Access::EXEC_OK;
    }
    let effective = rustix::fs::AtFlags::EACCESS;
    Ok(rustix::fs::accessat(rustix::fs::CWD, path, wanted, effective).is_ok())
}

/// Read a file as UTF-8 without updating its access time, so NAILS's own reads
/// of decoy files leave no session-time atime on them (the symlinks a lookup
/// follows on the way are not covered; see the `noatime` module).
pub(super) fn read_file_content(path: &Path) -> Result<String> {
    super::noatime::read_to_string_noatime(path).map_err(|e| {
        NailsError::io(
            path,
            std::io::Error::new(
                e.kind(),
                format!("Failed to read file {}: {}", path.display(), e),
            ),
        )
    })
}

/// Read a file's raw bytes without updating its access time, as
/// [`read_file_content`] reads text.
pub(super) fn read_file_bytes(path: &Path) -> Result<Vec<u8>> {
    super::noatime::read_to_end_noatime(path).map_err(|e| {
        NailsError::io(
            path,
            std::io::Error::new(
                e.kind(),
                format!("Failed to read file {}: {}", path.display(), e),
            ),
        )
    })
}

/// Read the first `limit` bytes of the regular file at `path`, and whether it
/// holds more, as [`read_start_noatime`](super::noatime::read_start_noatime)
/// reads them.
pub(super) fn read_file_start(path: &Path, limit: u64) -> Result<(Vec<u8>, bool)> {
    super::noatime::read_start_noatime(path, super::noatime::OpenKind::File, limit).at_path(path)
}

/// Read `len` bytes from `offset` on of the file at `path`, which must not be
/// a symbolic link (`O_NOFOLLOW`), without updating its access time: fewer
/// where the file ends first.
pub(super) fn read_file_range(path: &Path, offset: u64, len: usize) -> Result<Vec<u8>> {
    use std::os::unix::fs::FileExt;

    let read = || -> std::io::Result<Vec<u8>> {
        let file = std::fs::File::from(super::noatime::open_noatime(
            path,
            super::noatime::OpenKind::FileNoFollow,
        )?);
        // What the file holds of the range; a file that shrinks before the
        // read is an error.
        let held = file.metadata()?.len().saturating_sub(offset);
        let mut bytes = vec![0; usize::try_from(held).unwrap_or(usize::MAX).min(len)];
        file.read_exact_at(&mut bytes, offset)?;
        Ok(bytes)
    };
    read().map_err(|e| {
        NailsError::io(
            path,
            std::io::Error::new(
                e.kind(),
                format!("Failed to read file {}: {}", path.display(), e),
            ),
        )
    })
}

pub(super) fn write_file_content(path: &Path, content: &str) -> Result<()> {
    use std::io::Write;

    let temp_path = path.with_extension("tmp");

    let mut temp_file = std::fs::File::create(&temp_path).map_err(|e| {
        NailsError::io(
            &temp_path,
            std::io::Error::new(
                e.kind(),
                format!("Failed to create temp file {}: {}", temp_path.display(), e),
            ),
        )
    })?;

    temp_file.write_all(content.as_bytes()).map_err(|e| {
        NailsError::io(
            &temp_path,
            std::io::Error::new(
                e.kind(),
                format!(
                    "Failed to write to temp file {}: {}",
                    temp_path.display(),
                    e
                ),
            ),
        )
    })?;

    temp_file.sync_all().map_err(|e| {
        NailsError::io(
            &temp_path,
            std::io::Error::new(
                e.kind(),
                format!("Failed to sync temp file {}: {}", temp_path.display(), e),
            ),
        )
    })?;

    std::fs::rename(&temp_path, path).map_err(|e| {
        NailsError::io(
            &temp_path,
            std::io::Error::new(
                e.kind(),
                format!(
                    "Failed to rename {} to {}: {}",
                    temp_path.display(),
                    path.display(),
                    e
                ),
            ),
        )
    })?;

    Ok(())
}

/// Overwrite an existing file's contents in place on the same inode.
///
/// See [`crate::filesystem::Filesystem::overwrite_file_in_place`] for the
/// contract. The parent directory is resolved through [`SafeRoot`] (symlink
/// resolution disabled), the file is opened `O_RDWR | O_NOFOLLOW` without
/// `O_CREAT` — a missing file is reported rather than created — truncated to
/// zero, and rewritten. No temp file and no rename, so the inode, owner and mode
/// are preserved and the old content is not left behind under a sibling name.
pub(super) fn overwrite_file_in_place(path: &Path, content: &str) -> Result<()> {
    use std::io::Write;

    let parent = path.parent().ok_or_else(|| {
        NailsError::io(
            path,
            std::io::Error::other(format!(
                "Refusing to overwrite a file with no parent directory: {}",
                path.display()
            )),
        )
    })?;
    let file_name = path.file_name().ok_or_else(|| {
        NailsError::io(
            path,
            std::io::Error::other(format!(
                "Refusing to overwrite a path with no file name: {}",
                path.display()
            )),
        )
    })?;

    // Open the existing file beneath the symlink-safe parent root without
    // `O_CREAT`: a missing file is reported rather than created, so the opt-in
    // edit never plants a decoy history file that was not already there. The
    // existing inode, owner and mode are preserved, and `O_NOFOLLOW` refuses a
    // symlink planted at the final component.
    let root = crate::filesystem::SafeRoot::open(parent)?;
    let mut file = root.open_rw_existing(Path::new(file_name))?;

    // Truncate on the same inode, then rewrite — no temp file, no rename.
    file.set_len(0).map_err(|e| {
        NailsError::io(
            path,
            std::io::Error::new(
                e.kind(),
                format!("Failed to truncate {}: {}", path.display(), e),
            ),
        )
    })?;
    file.write_all(content.as_bytes()).map_err(|e| {
        NailsError::io(
            path,
            std::io::Error::new(
                e.kind(),
                format!("Failed to rewrite {}: {}", path.display(), e),
            ),
        )
    })?;
    file.sync_all().map_err(|e| {
        NailsError::io(
            path,
            std::io::Error::new(
                e.kind(),
                format!("Failed to sync {}: {}", path.display(), e),
            ),
        )
    })?;

    Ok(())
}

/// A process-unique temp file name. The write path creates it with `O_EXCL`, so
/// a residual collision only costs a retry; uniqueness here just keeps retries
/// rare and the name unpredictable.
///
/// Shared with [`crate::filesystem::safe_path`], whose atomic write under the
/// hidden root uses the same `O_EXCL`-guarded temp-then-rename pattern.
pub(crate) fn unique_temp_name() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!(".nails-tmp.{}.{}.{}", std::process::id(), nanos, seq)
}

pub(super) fn find_files_with_pattern(
    fs: &RealFilesystem,
    dir: &Path,
    pattern: &str,
) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    if nomount::is_dir(dir) {
        let mut walk = BoundedWalk::default();
        find_files_below(fs, dir, &pattern.to_lowercase(), 0, &mut walk, &mut found)?;
    }
    Ok(found)
}

/// Collect into `found` the files below the directory `dir`, `depth`
/// directories below the top of `walk`, whose lowercased names contain
/// `pattern`.
fn find_files_below(
    fs: &RealFilesystem,
    dir: &Path,
    pattern: &str,
    depth: usize,
    walk: &mut BoundedWalk,
    found: &mut Vec<PathBuf>,
) -> Result<()> {
    let entries = super::noatime::read_dir_noatime(dir).map_err(|e| {
        NailsError::io(
            dir,
            std::io::Error::new(
                e.kind(),
                format!("Failed to read directory {}: {}", dir.display(), e),
            ),
        )
    })?;

    for entry in entries {
        let path = dir.join(&entry.name);

        if nomount::is_dir(&path) {
            match walk.step(fs, &path, depth + 1)? {
                Step::Enter => find_files_below(fs, &path, pattern, depth + 1, walk, found)?,
                Step::Leave => {}
                Step::TooDeep => return Err(too_deep(&path)),
            }
        } else if nomount::is_file(&path)
            && let Some(filename) = path.file_name()
            && filename.to_string_lossy().to_lowercase().contains(pattern)
        {
            found.push(path);
        }
    }

    Ok(())
}

pub(super) fn scan_files_with_pattern(dir: &Path, pattern: &str) -> Result<PatternScan> {
    let mut scan = PatternScan::default();
    scan_files_tolerant(dir, &pattern.to_lowercase(), &mut scan);
    Ok(scan)
}

/// Walk `dir` recursively, collecting everything but links whose name contains
/// `pattern`, directories and sockets too, and recording directories that
/// cannot be read instead of failing on them.
///
/// `pattern` is already lowercased by the caller. A directory that cannot be
/// opened (permission denied, or a race that removes it mid-walk) is appended to
/// [`PatternScan::unreadable`] and skipped, so an unprivileged scan of `/tmp`
/// never aborts on a `systemd-private-*` directory owned by another service.
fn scan_files_tolerant(dir: &Path, pattern: &str, scan: &mut PatternScan) {
    if !nomount::is_dir(dir) {
        return;
    }

    let entries = match super::noatime::read_dir_noatime(dir) {
        Ok(entries) => entries,
        Err(_) => {
            scan.unreadable.push(dir.to_path_buf());
            return;
        }
    };

    for entry in entries {
        let path = dir.join(&entry.name);
        let named = path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().to_lowercase().contains(pattern));
        // The entry type comes from `d_type` (an `lstat` only when the filesystem
        // leaves it unknown) and does not follow symlinks, so a symlinked
        // directory is never recursed into.
        match entry.resolved_type(dir) {
            Ok(EntryType::Directory) => {
                if named {
                    scan.matches.push(path.clone());
                }
                scan_files_tolerant(&path, pattern, scan);
            }
            Ok(EntryType::File | EntryType::Other) if named => scan.matches.push(path),
            _ => {}
        }
    }
}

pub(super) fn file_size(path: &Path) -> Result<u64> {
    let metadata = nomount::look(path, true).map_err(|e| {
        NailsError::io(
            path,
            std::io::Error::new(
                e.kind(),
                format!("Failed to get file size for {}: {}", path.display(), e),
            ),
        )
    })?;
    Ok(metadata.stx_size)
}

pub(super) fn rename_file(from: &Path, to: &Path) -> Result<()> {
    std::fs::rename(from, to).map_err(|e| {
        NailsError::io(
            from,
            std::io::Error::new(
                e.kind(),
                format!(
                    "Failed to rename {} to {}: {}",
                    from.display(),
                    to.display(),
                    e
                ),
            ),
        )
    })
}

pub(super) fn remove_file(path: &Path) -> Result<()> {
    std::fs::remove_file(path).map_err(|e| {
        NailsError::io(
            path,
            std::io::Error::new(
                e.kind(),
                format!("Failed to remove file {}: {}", path.display(), e),
            ),
        )
    })
}

pub(super) fn remove_directory(path: &Path) -> Result<()> {
    std::fs::remove_dir(path).map_err(|e| {
        NailsError::io(
            path,
            std::io::Error::new(
                e.kind(),
                format!("Failed to remove directory {}: {}", path.display(), e),
            ),
        )
    })
}

pub(super) fn remove_dir_all(path: &Path) -> Result<()> {
    std::fs::remove_dir_all(path).map_err(|e| {
        NailsError::io(
            path,
            std::io::Error::new(
                e.kind(),
                format!("Failed to remove directory {}: {}", path.display(), e),
            ),
        )
    })
}
