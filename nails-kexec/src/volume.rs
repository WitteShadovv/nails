// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The volume `activate` enters: the mount that holds the program's own
//! file, read before the copy in RAM runs (the copy is told the file's path
//! and checks it holds its own bytes). That mount must be a whole file
//! system of its own, not `/`, and the device it is mounted from is the top
//! of the crypt stack. `nails-init` is the file beside the program, and the
//! volume's settings are its `etc/nails/kexec.conf`.

use crate::Refusal;
use nails_enter::drive::SETTINGS;
use nails_enter::kernel::open_in;
use nails_fence::sysfs::DevNum;
use nails_sys::mountinfo::MountEntry;
use rustix::fd::{BorrowedFd, OwnedFd};
use rustix::fs::{OFlags, StatVfsMountFlags};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// The volume as the mount table shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Volume {
    /// Where it is mounted.
    pub root: PathBuf,
    /// The device it is mounted from.
    pub dev: DevNum,
}

fn refused(text: &str) -> Refusal {
    Refusal::new("volume-mount", text)
}

/// What `nails-init` can mount, which mounts the volume as ext4: that driver
/// takes ext2 and ext3 too.
const MOUNTED: [&str; 3] = ["ext2", "ext3", "ext4"];

/// The mount of `entries` that holds `file`, whose device is `dev`: the
/// deepest mount point above it, the last one mounted there. Its file system
/// must be one of [`MOUNTED`].
pub fn find(entries: &[MountEntry], file: &Path, dev: DevNum) -> Result<Volume, Refusal> {
    let above = |entry: &&MountEntry| file.starts_with(&entry.mount_point);
    let deepest = entries.iter().filter(above).map(|entry| entry.mount_point.components().count());
    let depth = deepest.max().ok_or_else(|| refused("no mount holds the program"))?;
    let entry = entries
        .iter()
        .filter(above)
        .rfind(|entry| entry.mount_point.components().count() == depth)
        .ok_or_else(|| refused("no mount holds the program"))?;
    let mounted =
        DevNum::parse(&entry.dev).map_err(|_| refused("the program's mount has no device"))?;
    let systems = entry.mount_point == Path::new("/") || entry.root != Path::new("/");
    // Before the numbers are compared: btrfs gives a file another one than its
    // mount has, and the refusal is to name the file system. Whether this mount
    // is the volume is not known here: it may be a disk with the user's files.
    // So the text never tells to make a new file system on it.
    if !systems && !MOUNTED.contains(&entry.fstype.as_str()) {
        own_place(&entry.mount_point)?;
        let (at, kind) = (entry.mount_point.display(), entry.fstype.escape_debug());
        let text = format!(
            "the program runs from {at}, where the file system is {kind}, and a volume needs \
             ext4 (ext2 and ext3 work too): mount the volume and run the program from it ({} \
             says how to make one)",
            crate::cli::INSTALL
        );
        return Err(Refusal::new("volume-filesystem", text));
    }
    if mounted != dev {
        return Err(refused("the program's file is not on the mount that holds its path"));
    }
    if systems {
        return Err(refused("run the program from the volume's own mount, not from this system's"));
    }
    Ok(Volume { root: entry.mount_point.clone(), dev })
}

/// The volume that holds the file at `origin`, as this system mounts it.
pub fn of_program(origin: &Path) -> Result<Volume, Refusal> {
    let unreadable = |e: io::Error| refused(&format!("cannot read the mount table: {e}"));
    let entries = nails_sys::mountinfo::read_mountinfo().map_err(unreadable)?;
    let stat = rustix::fs::stat(origin).map_err(|e| unreadable(e.into()))?;
    find(&entries, origin, DevNum::from_raw(stat.st_dev))
}

/// Where a system keeps its own file systems, by the hierarchy every
/// distribution follows. A volume mounted there is one of them.
const SYSTEM_PLACES: [&str; 20] = [
    "/bin",
    "/boot",
    "/boot/efi",
    "/efi",
    "/etc",
    "/home",
    "/nix",
    "/nix/store",
    "/opt",
    "/root",
    "/run",
    "/srv",
    "/tmp",
    "/usr",
    "/usr/local",
    "/var",
    "/var/home",
    "/var/lib",
    "/var/log",
    "/var/tmp",
];

/// Refuse to set up a volume mounted at `root` where the system keeps a
/// file system of its own: at one of [`SYSTEM_PLACES`], or at a user's home
/// (`/home/<name>`, where systemd-homed mounts one). `init` writes a whole
/// system onto the volume, and a program unpacked on an encrypted `/home`
/// would take that for it.
pub fn own_place(root: &Path) -> Result<(), Refusal> {
    let home = root.parent() == Some(Path::new("/home"));
    if home || SYSTEM_PLACES.iter().any(|place| root == Path::new(place)) {
        return Err(refused(&format!(
            "{} is one of this system's own places: put this program on the volume, mount the \
             volume at a place of its own such as /run/data, and run it from there",
            root.display()
        )));
    }
    Ok(())
}

/// Refuse a volume at `root` that is mounted read-only, by what statvfs(2)
/// says: nothing is written.
fn writable(root: &Path) -> Result<(), Refusal> {
    let refused = |text: String| Err(Refusal::new("init-write", text));
    match rustix::fs::statvfs(root) {
        Err(e) => refused(format!("cannot look at the volume's mount: {e}")),
        Ok(stat) if stat.f_flag.contains(StatVfsMountFlags::RDONLY) => refused(format!(
            "the volume is mounted read-only: run mount -o remount,rw {} and try again",
            root.display()
        )),
        Ok(_) => Ok(()),
    }
}

/// [`of_program`] for `init`, which writes a system there: [`own_place`] and
/// [`writable`] too, before it asks or copies anything.
pub fn to_set_up(origin: &Path) -> Result<Volume, Refusal> {
    let volume = of_program(origin)?;
    own_place(&volume.root)?;
    writable(&volume.root)?;
    Ok(volume)
}

/// The `nails-init` beside the program at `origin`, read whole. It must be
/// a regular file: looked at through O_PATH|O_NOFOLLOW first, so neither a
/// link (which could lead to the decoy's files) nor a FIFO (which would
/// block) is opened, then read with O_NOFOLLOW, O_NONBLOCK and O_NOATIME and
/// looked at again.
pub fn init_beside(origin: &Path) -> Result<Vec<u8>, Refusal> {
    let path = origin.with_file_name("nails-init");
    let missing = |e: io::Error| {
        let guide = crate::cli::MIGRATION;
        let text = format!(
            "cannot read the init program: {e}; a volume set up for the soft-reboot engine has none, {guide} says how to set it up for this one"
        );
        Refusal::new("init-missing", text)
    };
    let regular = |flags: OFlags| -> Result<OwnedFd, Refusal> {
        let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = rustix::fs::open(&path, flags, rustix::fs::Mode::empty())
            .map_err(|e| missing(e.into()))?;
        let stat = rustix::fs::fstat(&fd).map_err(|e| missing(e.into()))?;
        if rustix::fs::FileType::from_raw_mode(stat.st_mode) != rustix::fs::FileType::RegularFile {
            return Err(Refusal::new("init-missing", "the init program is no regular file"));
        }
        Ok(fd)
    };
    regular(OFlags::PATH)?;
    let fd = regular(OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOATIME)?;
    let mut bytes = Vec::new();
    File::from(fd).read_to_end(&mut bytes).map_err(missing)?;
    Ok(bytes)
}

/// The text of the volume's settings file; empty when it has none. Opened with
/// O_NONBLOCK and only a regular file read: a FIFO there would block for good.
pub fn settings(root: BorrowedFd<'_>) -> Result<String, Refusal> {
    let unreadable = |e: io::Error| {
        Refusal::new("settings-unreadable", format!("cannot read the volume's settings: {e}"))
    };
    let mut file = match open_in(root, SETTINGS, OFlags::RDONLY | OFlags::NONBLOCK) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(String::new()),
        file => File::from(file.map_err(unreadable)?),
    };
    if !file.metadata().map_err(unreadable)?.is_file() {
        return Err(unreadable(io::Error::other("they are no regular file")));
    }
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(unreadable)?;
    Ok(text)
}

#[cfg(test)]
#[path = "volume_tests.rs"]
mod tests;
