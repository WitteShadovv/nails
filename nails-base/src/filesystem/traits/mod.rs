// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Filesystem trait definition and helper functions

use crate::Result;
use crate::filesystem::MountEntry;
use crate::target_user::TargetUser;
use std::path::{Path, PathBuf};

/// What a path itself is, as [`Filesystem::mount_root`] gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountRoot {
    /// A symbolic link.
    Link,
    /// An automount point nothing is mounted on yet: looking at anything
    /// below it mounts it. The root of an autofs, which systemd's automount
    /// units and the automounters mount, is one, or the directory of an
    /// indirect map, whose names are its points.
    Automount,
    /// Anything else: the root of a mount or not, or `None` where the kernel
    /// does not say (before Linux 5.8).
    Entry(Option<bool>),
}

/// What the loop driver recorded of the file a loop device is bound to, as
/// [`Filesystem::loop_record`] gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoopRecord {
    /// The device the file is on (its `st_dev`, `lo_device`).
    pub device: u64,
    /// The file's inode number on that device (its `st_ino`, `lo_inode`).
    pub inode: u64,
    /// The device the file is, when it is a block device node (its
    /// `st_rdev`, `lo_rdevice`); 0 for a regular file.
    pub rdevice: u64,
}

/// Total and available space for a filesystem, taken from a single `statvfs`
/// call so the status path never has to walk directories to report usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskUsage {
    /// Total size of the filesystem in bytes.
    pub total: u64,
    /// Space available to the caller in bytes (unprivileged availability).
    pub available: u64,
}

impl DiskUsage {
    /// Bytes in use: `total` minus `available`, saturating so a filesystem that
    /// reports more reserved-for-root space than free never underflows.
    pub fn used(&self) -> u64 {
        self.total.saturating_sub(self.available)
    }
}

/// How the kernel and udev name the device a mount is backed by.
///
/// Returned by [`Filesystem::mount_source`] for a single mount point. Every
/// field is optional because a bind mount, a pseudo-filesystem or an unlabelled
/// device supplies only some of them. The names matter on their own: a mapper
/// name, a filesystem label or a mount path that reads as "hidden" survives in
/// the leftover mount-point directory, in generated systemd unit names, in
/// `/dev/disk/by-label` and in kernel and sudo journal lines, so preflight scans
/// them for words that would betray hidden storage to anyone who reads them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MountSource {
    /// The mount source as it appears in `/proc/self/mountinfo`
    /// (`/dev/mapper/data`, `/dev/dm-2`, `/dev/sdb1`, a bind source, ...).
    pub device: Option<String>,
    /// The device-mapper name behind the source, when the source is a dm device
    /// (`/dev/mapper/<name>`, or `/dev/dm-N` resolved via
    /// `/sys/block/dm-N/dm/name`).
    pub dm_name: Option<String>,
    /// The filesystem label, from udev's record of the source device, or,
    /// without one, from the `/dev/disk/by-label` symlink that resolves to it.
    pub label: Option<String>,
}

/// The result of a permission-tolerant recursive file scan.
///
/// Unlike a plain `Vec<PathBuf>`, this separates the matched files from the
/// directories that could not be read, so a caller (verify) can report an
/// unreadable directory as information rather than letting an `EACCES` abort the
/// whole walk. An unprivileged `verify --deep` over `/tmp` therefore never fails
/// on a `systemd-private-*` directory it is not allowed to enter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PatternScan {
    /// Files, directories and sockets whose name contains the pattern, never
    /// a link.
    pub matches: Vec<PathBuf>,
    /// Directories that existed but could not be read (permission denied).
    pub unreadable: Vec<PathBuf>,
}

/// One process whose command line references NAILS, classified by how strong the
/// match is.
///
/// A plain substring match ("nails" anywhere in the command line) is weak: it
/// also fires on `sed`, `tee` or an editor operating on a config file, so it is
/// only ever reported as information. A strong match means the process is really
/// the NAILS binary — its `/proc/<pid>/exe` shares an inode with the running
/// binary, or its `argv[0]` basename is exactly `nails` — and warrants a critical
/// finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessMatch {
    /// The process id.
    pub pid: u32,
    /// Whether this is a strong (binary identity) match rather than a weak
    /// (substring) one.
    pub strong: bool,
    /// A short human-readable description of what matched.
    pub detail: String,
}

// ============================================================================
// Core Filesystem Trait
// ============================================================================

/// Filesystem operations abstraction
///
/// This trait defines all filesystem and NixOS operations needed by NAILS.
/// Implementations can use real syscalls (RealFilesystem) or in-memory state (MockFilesystem).
///
/// # Trait Bounds
///
/// - **Send:** Required for thread-safe parallel testing
/// - **Sync:** Required for sharing between threads
/// - **Clone:** Required for passing to multiple managers
/// - **'static:** Implementations own their state (no borrowed filesystems), so
///   platform backends, config layers and progress reporters can be handed out
///   as trait objects that outlive a borrow of the manager
///
/// # Whether something is there
///
/// [`path_exists`](Self::path_exists), [`is_directory`](Self::is_directory),
/// [`is_regular_file`](Self::is_regular_file) and
/// [`is_symlink`](Self::is_symlink) answer `Ok(false)` only where nothing is
/// there: no entry on the way (`ENOENT`), or a component on the way that is no
/// directory (`ENOTDIR`), below which nothing can be. Any other failure, such
/// as no permission to search a directory on the way, an I/O error, a loop of
/// links or a name too long, is an error that names the path, so a caller can
/// tell "not there" from "cannot tell". The first three follow links, so a
/// link to nothing is no entry to them; `is_symlink` looks at the link itself.
pub trait Filesystem: Send + Sync + Clone + 'static {
    // ------------------------------------------------------------------------
    // Mount Queries
    // ------------------------------------------------------------------------
    //
    // Every query answers for the mount a lookup of the path reaches (see
    // `nails_sys::mountinfo::top_mount_at`): the last of several mounts
    // stacked on one point, and no mount at all where a later mount on a
    // parent directory covers the path.
    //
    // `MockFilesystem` answers so only from an explicit table
    // (`mock_set_mount_table`). Without one, each query reads what a test set
    // for that path, while `mount_table` renders `/` and every mounted path
    // with defaults for what the test left unset, so the two can disagree: the
    // rendered table lists `/`, which `is_mounted` denies unless a test marked
    // it. A test of code that reads the table and a query together sets a
    // table.

    /// The mount table of this process's mount namespace, in the order
    /// `/proc/self/mountinfo` lists it.
    fn mount_table(&self) -> Result<Vec<MountEntry>>;

    /// Whether a mount is visible at `target`.
    fn is_mounted(&self, target: &Path) -> Result<bool>;

    /// The filesystem type of the mount visible at `target`; `None` when
    /// `target` is not a mount point.
    fn get_filesystem_type(&self, target: &Path) -> Result<Option<String>>;

    /// Whether the mount visible at `target` is mounted read-only.
    ///
    /// NAILS keeps the hidden volume writable (the overlay uppers live on it), so
    /// a read-only hidden root is how a backend failure shows up: on an I/O error
    /// the kernel remounts the filesystem read-only while its dentry cache still
    /// answers directory reads, so a cache-served `list_directory` keeps
    /// succeeding. The backend watcher reads this to notice a device that failed in
    /// place. Defaults to `false` (writable) for filesystems that do not track
    /// per-mount flags.
    fn is_mount_read_only(&self, _target: &Path) -> Result<bool> {
        Ok(false)
    }

    /// Identify the device, device-mapper name and filesystem label backing the
    /// mount visible at `mount_point`.
    ///
    /// Returns `Ok(None)` when `mount_point` is not itself a mount point. This is
    /// a read-only query used to warn about names that hint at hidden storage; a
    /// missing optional attribute (no dm layer, no label) is left `None` rather
    /// than reported as an error.
    fn mount_source(&self, mount_point: &Path) -> Result<Option<MountSource>>;

    // ------------------------------------------------------------------------
    // File System Operations
    // ------------------------------------------------------------------------

    /// Whether anything is at `path` once its symlinks are followed, as
    /// `stat(2)` sees it. `Ok(false)` only where nothing is there; any other
    /// failed lookup is an error that names the path (see
    /// [whether something is there](Filesystem#whether-something-is-there)).
    fn path_exists(&self, path: &Path) -> Result<bool>;

    /// Whether `path` is a directory once its symlinks are followed, as
    /// `stat(2)` sees it, with the errors of
    /// [`path_exists`](Self::path_exists).
    fn is_directory(&self, path: &Path) -> Result<bool>;

    /// Whether `path` is a regular file once its symlinks are followed, as
    /// `stat(2)` sees it, with the errors of
    /// [`path_exists`](Self::path_exists). A directory, a FIFO, a socket or a
    /// device node is not one: reading a FIFO can block, and reading a device
    /// can go on without end.
    fn is_regular_file(&self, path: &Path) -> Result<bool>;

    /// The id of the device that holds `path` (the `st_dev` of its inode).
    ///
    /// Two paths share a device id only when they sit on the same mounted
    /// filesystem. The attach gate ([`crate::hidden_root::HiddenRoot::assess`])
    /// compares the hidden root against `/` as a backstop, after the mount
    /// table has shown a volume mounted there.
    fn device_id(&self, path: &Path) -> Result<u64>;

    /// The inode number of the file `path` names, its symlinks followed as
    /// `stat` follows them, or `None` when nothing is there.
    ///
    /// A lookup that fails for any reason but a missing path is an error, one
    /// through a file among them, so a caller that must fail closed can tell
    /// "not there" from "cannot tell". The namespace files of two processes,
    /// such as `/proc/<pid>/ns/mnt`, give one inode exactly when the two
    /// share that namespace.
    fn inode(&self, path: &Path) -> Result<Option<u64>>;

    /// Who holds a record lock (`fcntl(2)`, a POSIX or an open file
    /// description lock) on the file `path` names that a write lock over the
    /// whole file would conflict with, as the kernel answers `F_GETLK`:
    /// `None` when no lock would, else the PID of the holder of one such
    /// lock in the caller's PID namespace, -1 for an open file description
    /// lock and 0 for a holder that namespace does not show. The kernel
    /// answers from its locks at that moment, which the caller's own POSIX
    /// locks are not among.
    ///
    /// The file is opened read-only, without following a link at `path`,
    /// without blocking and without updating its access time, and closed
    /// again, which, as closing any descriptor of the file does, releases
    /// any POSIX lock the caller holds on it: no lock is taken, and nothing
    /// is read or written. An error when it cannot be opened (a link, a
    /// missing path, a file the caller may not read) or is no regular file.
    fn record_lock_holder(&self, path: &Path) -> Result<Option<i32>>;

    /// What the loop driver recorded of the file the loop device `node` is
    /// bound to when the file was attached (`LOOP_GET_STATUS64`).
    ///
    /// The path in `loop/backing_file` is only a name: a filesystem mounted
    /// over a folder on that path later leads a lookup elsewhere, and a block
    /// device node outside `/dev` reads as a file by its path. The record is
    /// what the file really is and is on. Reading it opens the device node,
    /// which most systems let only root and the `disk` group do.
    fn loop_record(&self, node: &Path) -> Result<LoopRecord>;

    /// What `path` itself is, as one `statx` says that neither follows a
    /// symbolic link there nor triggers an automount: a link, an automount
    /// point nothing is mounted on yet, or anything else, with whether it is
    /// the root of a mount (`STATX_ATTR_MOUNT_ROOT`, Linux 5.8; a bind mount
    /// counts, as it does in the mount table). `statx` tells the automount
    /// points of NFS, CIFS, AFS and FUSE submounts; autofs marks its own
    /// where `statx` does not look, so at the root of a mount the filesystem
    /// on top is asked as well, in a way that triggers no automount either,
    /// and an autofs there is an automount point. An error when the path
    /// cannot be looked up, one that does not exist among them. Looking it
    /// up changes no access time of the path itself, but a link on the way
    /// to it is followed, and its access time changes, and an automount
    /// point on the way is mounted: a caller that must do neither looks at
    /// each directory on the way first.
    fn mount_root(&self, path: &Path) -> Result<MountRoot>;

    /// Whether `path` itself is a block or character device node, as
    /// `lstat(2)` reads it: a symbolic link there is not followed, so a link
    /// is none, and an automount point there is not mounted. An error when
    /// the path cannot be looked up, one that does not exist among them. As
    /// with [`mount_root`](Self::mount_root), a link or an automount point on
    /// the way to it is not spared: a caller that must spare them looks at
    /// each directory on the way first.
    fn is_device_node(&self, path: &Path) -> Result<bool>;

    /// Whether `path` itself is a symbolic link, as `lstat(2)` sees it: a link
    /// on the way is followed, the last one is not. `Ok(false)` only where
    /// nothing is there; any other failed lookup is an error that names the
    /// path (see [whether something is there](Filesystem#whether-something-is-there)).
    fn is_symlink(&self, path: &Path) -> Result<bool>;

    /// Whether anything is at `path` itself, a link to nothing included.
    /// [`is_symlink`](Self::is_symlink) is asked first, so a link counts
    /// whatever it leads to: one whose target is missing, or cannot be looked
    /// up (a loop of links), counts without an error.
    fn entry_exists(&self, path: &Path) -> Result<bool> {
        Ok(self.is_symlink(path)? || self.path_exists(path)?)
    }

    /// What the symbolic link `path` names, as `readlink(2)` reads it: the
    /// link is not followed, so nothing it leads to is looked up. As in any
    /// lookup, a link on the way to it is followed. An error when `path` is
    /// no link or cannot be looked up.
    fn read_link(&self, path: &Path) -> Result<PathBuf>;

    /// Whether `path` itself (never a symlink's target) is an overlayfs
    /// whiteout: a character device with device number 0:0, which an overlay's
    /// upper holds where the merged view deleted a file of a lower layer. A path
    /// that is missing or cannot be inspected is not one.
    fn is_overlay_whiteout(&self, path: &Path) -> Result<bool>;

    /// Resolve every symlink in `path` and return the absolute result, like
    /// `realpath(3)`.
    ///
    /// Fails with an `IoError` of kind `NotFound` when a component does not
    /// exist, so callers that resolve paths created later can walk up to the
    /// deepest existing ancestor.
    fn canonicalize(&self, path: &Path) -> Result<PathBuf>;

    /// `path`, an absolute path of the system whose root is the folder
    /// `root`, as it resolves inside `root`: each symlink on the way is
    /// followed inside it, an absolute one and `..` included, so no link
    /// leads out of `root` (`openat2` with `RESOLVE_IN_ROOT`), and a trailing
    /// part that does not exist is appended to as much as does. The result is
    /// absolute, as seen from `root`. `None` where `path` does not resolve
    /// inside `root`, through a loop of links or where the kernel refuses the
    /// lookup: `root` joined with `path` would follow the links of `root` on
    /// this machine, out of it, so a caller reads nothing through it. The
    /// default, for a filesystem that records no links, is `path` itself.
    fn resolve_in_root(&self, root: &Path, path: &Path) -> Option<PathBuf> {
        let _ = root;
        Some(path.to_path_buf())
    }

    /// The text of the file `path` of the system whose root is `root`, its
    /// links followed inside `root` as
    /// [`resolve_in_root`](Self::resolve_in_root) follows them, read
    /// without updating its access time. The default reads `path` below
    /// `root` with [`read_file_content`](Self::read_file_content).
    fn read_file_in_root(&self, root: &Path, path: &Path) -> Result<String> {
        self.read_file_content(&root.join(path.strip_prefix("/").unwrap_or(path)))
    }

    /// Create a symbolic link at `link` pointing to `target` (idempotent).
    fn create_symlink(&self, target: &Path, link: &Path) -> Result<()>;

    /// Get total and available space for the filesystem holding `path`.
    ///
    /// Both figures come from one `statvfs` call, so callers that need free
    /// space and callers that report usage share a single syscall and never
    /// walk the tree.
    fn disk_usage(&self, path: &Path) -> Result<DiskUsage>;

    /// Create a directory (and parents).
    fn create_directory(&self, path: &Path) -> Result<()>;

    /// Create `relative` and any missing parents, resolved strictly beneath
    /// `hidden_root`.
    ///
    /// This is the symlink- and traversal-safe way to create directories *on the
    /// hidden volume*. Unlike [`create_directory`](Self::create_directory), which
    /// takes an absolute path and follows symlinks the way `std::fs` does, a
    /// symlink or `..` planted under `hidden_root` cannot redirect the creation
    /// outside it. The default implementation joins the paths and defers to
    /// [`create_directory`](Self::create_directory) for the in-memory test
    /// double; the real filesystem overrides it with an `openat2` resolution
    /// (see [`crate::filesystem::SafeRoot`]) that fails closed on a kernel
    /// without `openat2`.
    fn create_hidden_dir_all(&self, hidden_root: &Path, relative: &Path) -> Result<()> {
        self.create_directory(&hidden_root.join(relative))
    }

    /// Atomically write `content` to `relative`, resolved strictly beneath
    /// `hidden_root`, with the given permission `mode`.
    ///
    /// This is the symlink- and traversal-safe way to write a file *on the hidden
    /// volume*. Unlike [`write_file_content`](Self::write_file_content), which
    /// takes an absolute path and follows a symlink planted at the final
    /// component, a symlink or `..` planted under `hidden_root` cannot redirect
    /// the write outside it. The default implementation joins the paths and
    /// defers to [`write_file_content`](Self::write_file_content) for the
    /// in-memory test double; the real filesystem overrides it with an `openat2`
    /// resolution (see [`crate::filesystem::SafeRoot`]) that fails closed on a
    /// kernel without `openat2`. The default drops `mode`, which the mock does not
    /// track.
    fn write_hidden_file_atomic(
        &self,
        hidden_root: &Path,
        relative: &Path,
        content: &str,
        mode: u32,
    ) -> Result<()> {
        let _ = mode;
        self.write_file_content(&hidden_root.join(relative), content)
    }

    /// Set Unix permissions on a path.
    fn set_permissions(&self, path: &Path, mode: u32) -> Result<()>;

    /// Get Unix permissions on a path (masked to 0o7777).
    fn get_permissions(&self, path: &Path) -> Result<u32>;

    /// The user id that owns `path` itself (`st_uid`), as `lstat(2)` reads
    /// it: a link at `path` is not followed; a link on the way to it is. It
    /// changes no access time. An error when `path` cannot be looked up, a
    /// missing one included.
    fn owner(&self, path: &Path) -> Result<u32>;

    /// Check if a path is readable.
    fn is_readable(&self, path: &Path) -> Result<bool>;

    /// Check if a path is writable, changing nothing there: for a directory,
    /// whether files can be created in it.
    fn is_writable(&self, path: &Path) -> Result<bool>;

    // ------------------------------------------------------------------------
    // Process and File Reading Operations (for verify command)
    // ------------------------------------------------------------------------

    /// Enumerate the running processes whose command line references NAILS,
    /// classified by match strength (see [`ProcessMatch`]).
    ///
    /// The caller's own process and its ancestors are excluded.
    fn nails_process_matches(&self) -> Result<Vec<ProcessMatch>>;

    /// Read the contents of a text file.
    fn read_file_content(&self, path: &Path) -> Result<String>;

    /// Read the contents of a file that need not be text, such as the
    /// kernel's gzip-compressed `/proc/config.gz`, as raw bytes.
    ///
    /// The default reads the file as text, so an implementation that holds
    /// only text answers as [`read_file_content`](Self::read_file_content)
    /// does.
    fn read_file_bytes(&self, path: &Path) -> Result<Vec<u8>> {
        self.read_file_content(path).map(String::into_bytes)
    }

    /// Read the first `limit` bytes of the regular file at `path`, links
    /// followed, and whether it holds more, without updating its access time
    /// where the implementation reads a disk. `/dev/null` holds none. A FIFO,
    /// a device or anything else there is an error, so the read neither blocks
    /// nor goes on without end.
    ///
    /// The default reads the whole file with
    /// [`read_file_bytes`](Self::read_file_bytes) and takes its start.
    fn read_file_start(&self, path: &Path, limit: u64) -> Result<(Vec<u8>, bool)> {
        let mut bytes = self.read_file_bytes(path)?;
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let more = bytes.len() > limit;
        bytes.truncate(limit);
        Ok((bytes, more))
    }

    /// Read `len` bytes from `offset` on of the file at `path`, which must
    /// not be a symbolic link, without updating its access time where the
    /// implementation reads a disk. Fewer bytes come back only where the file
    /// ends first.
    ///
    /// The default reads the whole file with
    /// [`read_file_bytes`](Self::read_file_bytes) and takes the range.
    fn read_file_range(&self, path: &Path, offset: u64, len: usize) -> Result<Vec<u8>> {
        let bytes = self.read_file_bytes(path)?;
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        let end = start.saturating_add(len).min(bytes.len());
        Ok(bytes[start..end].to_vec())
    }

    /// Find files matching a pattern in a directory (recursive), links
    /// followed within the bounds of [`bounded_walk`](super::bounded_walk).
    fn find_files_with_pattern(&self, dir: &Path, pattern: &str) -> Result<Vec<PathBuf>>;

    /// Recursively find files matching a pattern, tolerating directories that
    /// cannot be read.
    ///
    /// Behaves like [`find_files_with_pattern`](Self::find_files_with_pattern)
    /// but, instead of aborting on a directory that returns `EACCES`, records it
    /// in [`PatternScan::unreadable`] and continues. The default implementation
    /// delegates to [`find_files_with_pattern`](Self::find_files_with_pattern)
    /// and reports nothing unreadable, so an implementation that cannot tell the
    /// difference degrades gracefully.
    fn scan_files_with_pattern(&self, dir: &Path, pattern: &str) -> Result<PatternScan> {
        Ok(PatternScan {
            matches: self.find_files_with_pattern(dir, pattern)?,
            unreadable: Vec::new(),
        })
    }

    /// Write content to a file atomically (write to temp, then rename).
    fn write_file_content(&self, path: &Path, content: &str) -> Result<()>;

    /// Write a file on behalf of an unprivileged user with symlink-safe opens
    /// and correct numeric ownership.
    ///
    /// This is the write to use for any file NAILS creates inside a user-owned,
    /// overlaid home path (shell rc files, the XDG autostart entry, and similar).
    /// Unlike [`write_file_content`](Self::write_file_content) it never opens a
    /// predictable sibling temp name, never follows a symlink at the destination
    /// or in its parent chain, and leaves the result owned by the target user
    /// rather than root.
    ///
    /// Contract:
    ///
    /// * Missing parent directories are created and owned by `user`.
    /// * A **new** file is created with `user`'s numeric uid/gid and
    ///   `default_mode` (e.g. `0o600` or `0o644`).
    /// * An **existing** file keeps its current owner and mode; only its content
    ///   is replaced.
    /// * The write is atomic (unique temp opened `O_CREAT | O_EXCL | O_NOFOLLOW`
    ///   relative to a directory fd resolved with the symlinks-disallowed flags,
    ///   then renamed over the destination), so a pre-planted `<path>.tmp` or a
    ///   symlinked parent cannot redirect it (CWE-59).
    /// * An ownership failure is surfaced as an error, never silently ignored.
    fn write_user_file(
        &self,
        path: &Path,
        content: &str,
        user: &TargetUser,
        default_mode: u32,
    ) -> Result<()>;

    /// Overwrite an existing file's contents in place, on the SAME inode.
    ///
    /// Unlike [`write_file_content`](Self::write_file_content) and
    /// [`write_user_file`](Self::write_user_file), which stage a temporary file
    /// and rename it over the destination, this opens the existing file
    /// `O_RDWR | O_NOFOLLOW`, truncates it, and rewrites it. The inode number,
    /// owner and mode are preserved, so no new inode is allocated and the removed
    /// lines are not left behind in the old inode's freed blocks under a fresh
    /// name.
    ///
    /// This is the write used for the opt-in decoy history edit, where leaving the
    /// pre-edit content recoverable in freed blocks (the temp+rename failure mode)
    /// matters more than crash atomicity. The trade-off is explicit: a crash
    /// part-way through can leave a truncated file, because there is no atomic
    /// rename to fall back on.
    ///
    /// The file must already exist; a missing file is an error (callers resolve
    /// and existence-check the path first). A symlink at the path is refused
    /// (`O_NOFOLLOW`).
    fn overwrite_file_in_place(&self, path: &Path, content: &str) -> Result<()>;

    // ------------------------------------------------------------------------
    // Directory Listing Operations (Log Cleanup)
    // ------------------------------------------------------------------------

    /// List files and directories in a directory (non-recursive).
    fn list_directory(&self, dir: &Path) -> Result<Vec<PathBuf>>;

    // ------------------------------------------------------------------------
    // File Size and Rename Operations (Log Rotation)
    // ------------------------------------------------------------------------

    /// Get the size of a file in bytes.
    fn file_size(&self, path: &Path) -> Result<u64>;

    /// Rename a file atomically. Overwrites destination if it exists.
    fn rename_file(&self, from: &Path, to: &Path) -> Result<()>;

    // ------------------------------------------------------------------------
    // File Removal Operations (Temporary Files Cleanup)
    // ------------------------------------------------------------------------

    /// Remove a single file.
    fn remove_file(&self, path: &Path) -> Result<()>;

    /// Remove an empty directory.
    fn remove_directory(&self, path: &Path) -> Result<()>;

    /// Remove a directory and all its contents recursively.
    fn remove_dir_all(&self, path: &Path) -> Result<()>;

    // ------------------------------------------------------------------------
    // Secure Deletion Operations (Anti-forensics)
    // ------------------------------------------------------------------------

    /// Securely delete a file (overwrite zeros, random, zeros, then remove).
    fn secure_delete(&self, path: &Path) -> Result<()>;

    /// Securely delete a directory and all contents recursively.
    fn secure_delete_dir_all(&self, path: &Path) -> Result<()>;

    // ------------------------------------------------------------------------
    // Directory Operations (Log Rotation)
    // ------------------------------------------------------------------------

    /// Check if a directory's filesystem supports symbolic links.
    fn supports_symlinks(&self, dir: &Path) -> Result<bool>;

    /// Get the modification time of a file.
    fn modified_time(&self, path: &Path) -> Result<std::time::SystemTime>;

    /// The status change time (`st_ctime`) of `path` itself, as `lstat(2)`
    /// reads it: when its inode last changed, by a write, a rename, a link
    /// made or removed, or a change of its owner or mode. A link at `path` is
    /// not followed; a link on the way to it is. Unlike the modification
    /// time, which `touch -d` sets and dpkg sets to a file's time in its
    /// package, nothing but a change of the system clock sets it back. An
    /// error when `path` cannot be looked up, a missing one included.
    fn change_time(&self, path: &Path) -> Result<std::time::SystemTime>;

    // ------------------------------------------------------------------------
    // Copy Operations
    // ------------------------------------------------------------------------

    /// Recursively copy a directory tree preserving all attributes.
    fn copy_tree(&self, src: &Path, dst: &Path) -> Result<()>;

    /// Copy a single regular file's bytes from `src` to `dst`, replacing `dst`.
    ///
    /// Unlike [`write_file_content`](Self::write_file_content) this copies raw
    /// bytes, so it is the right call for a binary (the running executable copied
    /// into the runtime directory). The caller sets the mode afterwards with
    /// [`set_permissions`](Self::set_permissions); the copy itself makes no
    /// promise about the destination mode.
    fn copy_file(&self, src: &Path, dst: &Path) -> Result<()>;
}
