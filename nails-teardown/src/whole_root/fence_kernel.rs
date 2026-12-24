// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The running kernel's side of the write fence ([`KERNEL`]): the
//! [`FenceKernel`] the entry's check and its transition use.

use crate::crash_store;
use crate::mountinfo::{MountEntry, read_mountinfo_at, unescape_octal};
use crate::whole_root::disk_guard::{self, DevNum, Sysfs, block_device};
use crate::whole_root::fence::{Device, FenceKernel, Rules, Superblock, Swap};
use crate::whole_root::{fence_bpf, nextroot};
use rustix::mount::{FsPickFlags, MountFlags, UnmountFlags};
use std::io;
use std::path::{Path, PathBuf};

/// The running kernel.
pub static KERNEL: RealKernel = RealKernel {
    proc: "/proc",
    sys: "/sys",
    run: "/run",
};

/// The drop-in, below the runtime directory, that keeps a later
/// `modprobe pstore` or `modprobe efi_pstore` in the session muted
/// ([`MODPROBE_TEXT`]).
const MODPROBE_DROPIN: &str = "modprobe.d/50-overlay-runtime.conf";
/// pstore's `kmsg_bytes` 0, `efi_pstore`'s `pstore_disable` and the IPMI
/// handler's `panic_op` `none`, for a module loaded after the mute: a pstore
/// built in keeps the value the mute set, and a handler there already reads
/// `none` or refuses ([`crash_store::keeps`]).
const MODPROBE_TEXT: &str = "options pstore kmsg_bytes=0\noptions efi_pstore pstore_disable=Y\n\
    options ipmi_msghandler panic_op=none\n";

/// Device-mapper's control node, which answers `DM_TABLE_STATUS`.
const DM_CONTROL: &str = "/dev/mapper/control";
/// `sizeof(struct dm_ioctl)`, where a reply's targets start.
pub(crate) const DM_IOCTL_SIZE: usize = 312;
/// `_IOWR(DM_IOCTL, DM_TABLE_STATUS_CMD, struct dm_ioctl)`.
pub(crate) const DM_TABLE_STATUS: u32 =
    (3 << 30) | ((DM_IOCTL_SIZE as u32) << 16) | (0xfd << 8) | 12;
/// Ask for the table rather than the targets' status.
const DM_STATUS_TABLE_FLAG: u32 = 1 << 4;
/// The reply did not fit the buffer.
const DM_BUFFER_FULL_FLAG: u32 = 1 << 8;
/// The buffer a table is first asked for in.
const DM_FIRST_BUFFER: usize = 16 * 1024;
/// The largest buffer a table is asked for in: a table that does not fit it
/// counts as one that does not read.
const DM_LAST_BUFFER: usize = 16 * 1024 * 1024;

/// A device number as `struct dm_ioctl` carries it, the kernel's
/// `huge_encode_dev`: the minor's low byte, the major above it, and the
/// minor's other bits above both.
pub(crate) fn dm_encode(dev: DevNum) -> u64 {
    u64::from(dev.minor & 0xff) | (u64::from(dev.major) << 8) | (u64::from(dev.minor & !0xff) << 12)
}

/// A `DM_TABLE_STATUS` request for the live table of `dev`, in a buffer of
/// `size` bytes, the rest of which is left for the reply: the interface
/// version 4, the buffer's size, where the reply's data starts, the flag
/// that asks for the table, and the device.
pub(crate) fn dm_status_request(dev: DevNum, size: usize) -> Vec<u8> {
    let mut buf = vec![0u8; size.max(DM_IOCTL_SIZE)];
    let data_size = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    buf[0..4].copy_from_slice(&4u32.to_ne_bytes());
    buf[12..16].copy_from_slice(&data_size.to_ne_bytes());
    buf[16..20].copy_from_slice(&(DM_IOCTL_SIZE as u32).to_ne_bytes());
    buf[28..32].copy_from_slice(&DM_STATUS_TABLE_FLAG.to_ne_bytes());
    buf[40..48].copy_from_slice(&dm_encode(dev).to_ne_bytes());
    buf
}

/// The buffer to ask again with after a reply in a buffer of `size` bytes
/// that came back with `flags`: none where the reply fit, four times the
/// size where it did not, and an error where it did not fit the largest
/// buffer, so that a table cut short is never read as the whole.
pub(crate) fn dm_next_size(size: usize, flags: u32) -> io::Result<Option<usize>> {
    if flags & DM_BUFFER_FULL_FLAG == 0 {
        return Ok(None);
    }
    if size >= DM_LAST_BUFFER {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the device-mapper table does not fit 16 MiB",
        ));
    }
    Ok(Some(size * 4))
}

/// The target types of the live table of the device-mapper device `dev`
/// (`DM_TABLE_STATUS` on its number, as `dmsetup table -j -m` asks).
#[allow(unsafe_code)]
fn dm_table_targets(dev: DevNum) -> io::Result<Vec<String>> {
    use std::os::fd::AsRawFd;
    let control = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(DM_CONTROL)?;
    let mut size = DM_FIRST_BUFFER;
    loop {
        let mut buf = dm_status_request(dev, size);
        // SAFETY: `buf` is a `struct dm_ioctl` followed by room for the reply,
        // `data_size` says how much, and it outlives the call.
        let ret =
            unsafe { libc::ioctl(control.as_raw_fd(), DM_TABLE_STATUS as _, buf.as_mut_ptr()) };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        let flags = u32::from_ne_bytes(buf[28..32].try_into().unwrap_or([0; 4]));
        match dm_next_size(size, flags)? {
            Some(next) => size = next,
            None => {
                return crate::whole_root::fence_stack::parse_targets(&buf)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e));
            }
        }
    }
}

/// The running kernel, through the procfs, sysfs and runtime directory it
/// names and the system calls. [`KERNEL`] names `/proc`, `/sys` and `/run`;
/// a test names trees of its own.
#[derive(Debug, Clone, Copy)]
pub struct RealKernel {
    /// The procfs.
    pub proc: &'static str,
    /// The sysfs.
    pub sys: &'static str,
    /// The runtime directory.
    pub run: &'static str,
}

impl RealKernel {
    /// The mount table this process sees.
    fn mounts(&self) -> io::Result<Vec<MountEntry>> {
        read_mountinfo_at(&Path::new(self.proc).join("self/mountinfo"))
    }
}

fn to_io(e: rustix::io::Errno) -> io::Error {
    io::Error::from_raw_os_error(e.raw_os_error())
}

/// Reconfigure the superblock of the mount at `path` read-only without
/// touching any mount's own flags (`fspick`, the new mount API), as a legacy
/// remount would.
fn reconfigure_at(path: &Path) -> io::Result<()> {
    let fs = rustix::mount::fspick(
        rustix::fs::CWD,
        path,
        FsPickFlags::FSPICK_CLOEXEC
            | FsPickFlags::FSPICK_NO_AUTOMOUNT
            | FsPickFlags::FSPICK_SYMLINK_NOFOLLOW,
    )
    .map_err(to_io)?;
    rustix::mount::fsconfig_set_flag(&fs, "ro").map_err(to_io)?;
    rustix::mount::fsconfig_reconfigure(&fs).map_err(to_io)
}

/// A mount of `sb` that a lookup of its mount point reaches.
fn visible_mount<'a>(mounts: &'a [MountEntry], sb: &Superblock) -> Option<&'a MountEntry> {
    mounts
        .iter()
        .find(|m| m.dev == sb.sb_dev && nextroot::reaches(&m.mount_point, m.mount_id))
}

/// The node a superblock's device is reached through now: its recorded node
/// while that is still the device, else `/dev/block/major:minor`.
fn node_now(device: &Device) -> PathBuf {
    if block_device(&device.node) == Some(device.dev) {
        return device.node.clone();
    }
    PathBuf::from(format!("/dev/block/{}", device.dev.text()))
}

impl FenceKernel for RealKernel {
    fn sync(&self) {
        rustix::fs::sync();
    }

    fn swaps(&self) -> Vec<Swap> {
        let text = std::fs::read_to_string(Path::new(self.proc).join("swaps")).unwrap_or_default();
        text.lines()
            .skip(1)
            .filter_map(|line| line.split_whitespace().next())
            .filter_map(|name| {
                let path = PathBuf::from(unescape_octal(name));
                // A swap file lies on the decoy's filesystem.
                let meta = crate::nomount::look(&path, true).ok()?;
                let on = rustix::fs::makedev(meta.stx_dev_major, meta.stx_dev_minor);
                Some(match block_device(&path) {
                    Some(dev) => Swap::Device(dev),
                    None => Swap::File(DevNum::from_raw(on).text()),
                })
            })
            .collect()
    }

    fn reconfigure(&self, sb: &Superblock, scratch: &Path) -> io::Result<()> {
        let mounts = self.mounts()?;
        if let Some(mount) = visible_mount(&mounts, sb) {
            return reconfigure_at(&mount.mount_point).map_err(|e| {
                if e.raw_os_error() == Some(libc::EBUSY) {
                    let ids: Vec<i32> = mounts
                        .iter()
                        .filter(|m| m.dev == sb.sb_dev)
                        .map(|m| m.mount_id)
                        .collect();
                    let held = holders(Path::new(self.proc), &ids);
                    if !held.is_empty() {
                        return io::Error::new(
                            e.kind(),
                            format!("{e} (held: {})", held.join("; ")),
                        );
                    }
                }
                e
            });
        }
        // No mount shows it: mount it for a moment as it is now, which shares
        // the superblock and changes nothing, and reconfigure through that.
        let Some(device) = &sb.device else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no mount shows {}", sb.sb_dev),
            ));
        };
        let dir = scratch.join(sb.sb_dev.replace(':', "-"));
        std::fs::create_dir_all(&dir)?;
        let flags = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
        let mounted = rustix::mount::mount(
            node_now(device),
            &dir,
            sb.fstype.as_str(),
            flags,
            None::<&std::ffi::CStr>,
        )
        .map_err(to_io)
        .and_then(|()| {
            let done = reconfigure_at(&dir);
            let _ = rustix::mount::unmount(&dir, UnmountFlags::DETACH);
            done
        });
        let _ = std::fs::remove_dir(&dir);
        mounted
    }

    fn superblock_read_only(&self, sb: &Superblock) -> Option<bool> {
        let mounts = self.mounts().ok()?;
        let mount = mounts.iter().find(|m| m.dev == sb.sb_dev)?;
        Some(mount.super_opts.split(',').next() == Some("ro"))
    }

    fn device_read_only(&self, device: &Device) -> bool {
        Sysfs {
            root: PathBuf::from(self.sys),
        }
        .is_read_only(device.dev)
    }

    fn set_read_only(&self, device: &Device) -> io::Result<()> {
        disk_guard::set_read_only(&node_now(device), true)
    }

    fn discard_max(&self, queue: &Path) -> io::Result<u64> {
        std::fs::read_to_string(queue)?
            .trim()
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e}")))
    }

    fn discard_off(&self, queue: &Path) -> io::Result<()> {
        std::fs::write(queue, "0\n")
    }

    fn attach(&self, rules: &Rules) -> io::Result<()> {
        fence_bpf::attach(rules, &cgroup_root_of(&self.mounts()?)?)
    }

    fn crash_store(&self) -> io::Result<crash_store::Facts> {
        crash_store::read(Path::new(self.sys), Path::new(self.proc))
    }

    fn mute_crash_store(&self) -> io::Result<crash_store::Facts> {
        let dropin = Path::new(self.run).join(MODPROBE_DROPIN);
        if let Some(dir) = dropin.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&dropin, MODPROBE_TEXT)?;
        crash_store::mute(Path::new(self.sys), Path::new(self.proc))
    }

    fn dm_targets(&self, dev: DevNum) -> io::Result<Vec<String>> {
        dm_table_targets(dev)
    }

    fn probe(&self, rules: &Rules) -> io::Result<()> {
        cgroup_root_of(&self.mounts()?)?;
        fence_bpf::load(rules).map(drop)
    }
}

/// What keeps a filesystem from going read-only, under the procfs at
/// `proc`: each process with a file open for writing on one of the mounts
/// `mount_ids`, and each with a deleted file open or mapped (a deleted
/// inode in use blocks the remount whichever mount it is on), as
/// `pid comm: path`, at most eight.
pub fn holders(proc: &Path, mount_ids: &[i32]) -> Vec<String> {
    let mut found = Vec::new();
    let Ok(dir) = std::fs::read_dir(proc) else {
        return found;
    };
    for entry in dir.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let base = proc.join(pid.to_string());
        let comm = std::fs::read_to_string(base.join("comm")).unwrap_or_default();
        let comm = comm.trim();
        for fd in std::fs::read_dir(base.join("fd"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let target = std::fs::read_link(fd.path()).unwrap_or_default();
            let target = target.to_string_lossy();
            let info = std::fs::read_to_string(base.join("fdinfo").join(fd.file_name()))
                .unwrap_or_default();
            let field = |key: &str| {
                info.lines()
                    .find_map(|l| l.strip_prefix(key))
                    .map(|v| v.trim().to_string())
            };
            let on_it = field("mnt_id:")
                .and_then(|v| v.parse::<i32>().ok())
                .is_some_and(|id| mount_ids.contains(&id));
            let writing = field("flags:")
                .and_then(|v| u32::from_str_radix(&v, 8).ok())
                .is_some_and(|flags| flags & 3 != 0);
            if on_it && (writing || target.ends_with(" (deleted)")) {
                found.push(format!("{pid} {comm}: {target}"));
            }
        }
        let maps = std::fs::read_to_string(base.join("maps")).unwrap_or_default();
        let mut seen = std::collections::BTreeSet::new();
        for line in maps.lines().filter(|l| l.ends_with(" (deleted)")) {
            if let Some(path) = line.split_whitespace().nth(5)
                && path.starts_with('/')
                && !path.starts_with("/memfd:")
                && !path.starts_with("/dev/")
                && seen.insert(path.to_string())
            {
                found.push(format!("{pid} {comm}: {path} (deleted, mapped)"));
            }
        }
        if found.len() >= 8 {
            found.truncate(8);
            break;
        }
    }
    found
}

/// Where the root of the cgroup2 hierarchy is mounted, from the mount table
/// `mounts`: `/sys/fs/cgroup` on a unified host, `/sys/fs/cgroup/unified` on
/// a hybrid one, and no mount whose root is a cgroup below the hierarchy's
/// (a container's view). A host without cgroup2 cannot have the fence.
pub fn cgroup_root_of(mounts: &[MountEntry]) -> io::Result<PathBuf> {
    mounts
        .iter()
        .filter(|m| m.fstype == "cgroup2" && m.root == Path::new("/"))
        .map(|m| m.mount_point.clone())
        .min_by_key(|p| p != Path::new("/sys/fs/cgroup"))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no cgroup2 hierarchy is mounted"))
}

#[cfg(test)]
#[path = "fence_kernel_tests.rs"]
mod tests;
