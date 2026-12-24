// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The decoy disk read-only in the kernel for the whole hidden session.
//!
//! The entry transition puts up a fence around every disk the decoy mounted
//! at entry ([`spec`], [`targets`]) before PID 1 switches root, so that a
//! program of the hidden session that writes there, one NAILS knows of or
//! not, gets an error instead of leaving a trace. A hidden session never goes
//! back to the decoy's kernel ([`crate::whole_root::session_end`]): the fence
//! stays up until the power-off ends it, and nothing here takes it down.
//!
//! The read-only flag of the block layer alone is no fence: the kernel only
//! warns about a write bio to a read-only device and lets it through
//! (`bio_check_ro`), so a mounted filesystem, device-mapper, md and swap
//! write on. The fence is five layers, each closing what the others leave
//! open ([`apply`]):
//!
//! 1. every decoy filesystem still alive at the switch is reconfigured
//!    read-only, after a `sync`: what refuses file writes (`EROFS`) and keeps
//!    the filesystem itself from writing (journal, metadata, access times;
//!    XFS pushes and covers its log there); efivarfs and pstore as well.
//!    The disks it is on include those its options name and an ext3 or ext4
//!    journal on a device of its own, which jbd2 names;
//! 2. `BLKROSET` on every decoy disk, each partition of it and every device
//!    stacked on them (the decoy's LUKS and linear or striped LVM; a stack
//!    that writes on its own is refused, [`crate::whole_root::fence_stack`]), but the hidden volume's own
//!    top device: writes through a device node, read-write mounts and
//!    remounts (but a btrfs's, which skips the check), and the journal or log
//!    replay of a new mount are refused. The hidden volume's writes to a
//!    fenced device below it pass, as the kernel only warns about them;
//! 3. discard turned off on those devices (`queue/discard_max_bytes` 0): the
//!    kernel then fails every discard to them, which a read-only ext4 or
//!    btrfs would still send for `fstrim`;
//! 4. a device-cgroup program on the root cgroup ([`crate::whole_root::fence_bpf`])
//!    that denies every open of those devices and of the character devices
//!    that reach the same hardware (sg, bsg, the NVMe controllers and their
//!    generic nodes): no process can open them, so none can send SCSI or NVMe
//!    commands past the block layer;
//! 5. the kernel's crash stores muted ([`crate::crash_store`]): pstore
//!    keeps the kernel log of every oops and panic of the session in its
//!    backend (an EFI variable, which `efi_pstore` writes itself past
//!    efivarfs, or RAM that a warm reboot keeps), and the decoy's next boot
//!    copies the record onto its disk (`systemd-pstore`). The fence sets
//!    pstore's `kmsg_bytes` to 0, so a dump writes nothing, and
//!    `efi_pstore`'s `pstore_disable` where the module has it; a later load
//!    of either module in the session stays so.
//!
//! The entry refuses at activation what the fence cannot cover ([`check`]):
//! no decoy disk found, a decoy filesystem whose device or journal cannot be
//! found, a decoy ZFS dataset (its pool writes to its disks on its own), a
//! decoy filesystem or swap area on a device whose data the fence cannot
//! follow to a disk (a ZFS volume, `nbd`, `ublk`; `zram`, RAM disks and loop
//! devices bound to a file keep their data in RAM or in a file), a hidden
//! root that shares a filesystem with the decoy (a folder or subvolume of a
//! decoy filesystem, a container file on one), a hidden filesystem straight
//! on a decoy disk with no mapping between (its own device would read
//! read-only, which a filesystem does not keep writing through whole), a
//! stacked device that writes on its own (md, device-mapper's raid, mirror,
//! cache, thin and the like, bcache, a writable loop device over a decoy
//! file), a crash store the mute does not reach (a `ramoops` console region,
//! which a warm reboot keeps, and every backend but `efi_pstore` and
//! `ramoops`), and a kernel that does not load the device program. A step
//! that fails at the switch ends the session there ([`FenceError`]); the
//! caller powers off with what is up of the fence, which nothing undoes.
//! Everything here is kernel state in RAM: nothing of the fence reaches a
//! disk, and a power-off ends it.
//!
//! **Not closed**, and said so in the threat model: a root user of the hidden
//! session who sets out to undo it (detach the program, clear the flag,
//! remount), a read-write remount of a decoy btrfs through a mount the
//! session sees, disks the decoy did not mount at entry, and stores that are
//! not block devices (the TPM, firmware logs, a RAM crash log across a warm
//! reboot).

use crate::crash_store::{self, Keeps};
use crate::mountinfo::MountEntry;
use crate::whole_root::disk_guard::{DevNum, Sysfs, block_device, mount_device, node_of};
use crate::whole_root::fence_stack;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

/// The directory in the runtime directory where a superblock no mount shows
/// is mounted for a moment to be reconfigured.
pub const SCRATCH_NAME: &str = "ro";
/// The major number of the SCSI generic driver (`/dev/sg*`).
pub const SG_MAJOR: u32 = 21;

/// What the entry records for the fence, before the decoy's shutdown
/// unmounts what the fstab policy masked.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FenceSpec {
    /// The decoy's disks: the whole hardware disks below every block-backed
    /// mount of its tree at entry but the hidden storage's, below its swap
    /// areas, and below the other devices its filesystems keep data on (a
    /// multi-device btrfs, an external journal or log).
    pub disks: Vec<DevNum>,
    /// The hidden volume's own top device (its device-mapper mapping, md or
    /// loop device), which keeps writing: never set read-only, never denied,
    /// nor anything stacked on it. Empty where that device is the decoy's
    /// own too.
    #[serde(default)]
    pub kept_devices: Vec<DevNum>,
    /// The superblocks (`major:minor` as the mount table shows it) that hold
    /// the hidden storage: the filesystem at the hidden root, and the one that
    /// holds the backing file of a loop device in its stack. They stay
    /// read-write.
    #[serde(default)]
    pub kept_superblocks: Vec<String>,
    /// The superblocks that hold the hidden storage and that the decoy mounts
    /// too, which the fence cannot make read-only: the entry refuses them
    /// ([`check`]).
    #[serde(default)]
    pub shared_superblocks: Vec<String>,
    /// What of the decoy's storage the fence cannot reach, each a clause that
    /// names it: a block filesystem whose device cannot be told, an ext3 or
    /// ext4 journal that cannot be told, a ZFS dataset, and a filesystem or
    /// swap area on a device whose data the fence cannot follow to a disk (a
    /// ZFS volume, `nbd`, `ublk`). The entry refuses them ([`check`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unfound: Vec<String>,
}

/// A block device of the fence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    /// Its number.
    pub dev: DevNum,
    /// The node it is reached through.
    pub node: PathBuf,
}

/// A superblock of the fence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Superblock {
    /// Its device number, as the mount table shows it.
    pub sb_dev: String,
    /// Its filesystem type.
    pub fstype: String,
    /// The block device it is on, `None` for efivarfs and pstore.
    pub device: Option<Device>,
    /// Whether it was read-write when the fence found it.
    pub read_write: bool,
}

/// What the device program denies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rules {
    /// Block devices, every access.
    pub block: Vec<DevNum>,
    /// Character devices, every access.
    pub chars: Vec<DevNum>,
    /// Every SCSI generic node ([`SG_MAJOR`]): a fenced disk is a SCSI device,
    /// and its node may appear later under a minor no one can know now.
    pub sg: bool,
}

/// What the fence covers at the switch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Targets {
    /// The superblocks to make read-only.
    pub superblocks: Vec<Superblock>,
    /// The block devices to set read-only.
    pub devices: Vec<Device>,
    /// The `discard_max_bytes` files to set to 0.
    pub queues: Vec<PathBuf>,
    /// What the device program denies.
    pub rules: Rules,
}

/// An active swap area, as `/proc/swaps` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Swap {
    /// A block device.
    Device(DevNum),
    /// A file, on the superblock `major:minor`.
    File(String),
}

/// The kernel operations of the fence; tests replace them.
pub trait FenceKernel: std::fmt::Debug + Send + Sync {
    /// Flush every filesystem.
    fn sync(&self);
    /// The active swap areas.
    fn swaps(&self) -> Vec<Swap>;
    /// Reconfigure `sb` read-only, through a mount of it the mount table
    /// shows, else one made below `scratch` for the moment.
    fn reconfigure(&self, sb: &Superblock, scratch: &Path) -> io::Result<()>;
    /// Whether the mount table shows `sb` read-only, `None` when it shows no
    /// mount of it.
    fn superblock_read_only(&self, sb: &Superblock) -> Option<bool>;
    /// Whether the kernel reports the device read-only.
    fn device_read_only(&self, device: &Device) -> bool;
    /// `BLKROSET` on the device.
    fn set_read_only(&self, device: &Device) -> io::Result<()>;
    /// The value of a `discard_max_bytes` file.
    fn discard_max(&self, queue: &Path) -> io::Result<u64>;
    /// Set a `discard_max_bytes` file to 0.
    fn discard_off(&self, queue: &Path) -> io::Result<()>;
    /// Load the device program for `rules` and attach it to the root cgroup.
    fn attach(&self, rules: &Rules) -> io::Result<()>;
    /// What the kernel's crash stores are now, muting nothing
    /// ([`crash_store::read`]): the entry's check.
    fn crash_store(&self) -> io::Result<crash_store::Facts>;
    /// Mute the kernel's crash stores for the session, and keep a later load
    /// of pstore or `efi_pstore` muted ([`crash_store::mute`]); the facts
    /// read back. The fence calls it whatever the backend.
    fn mute_crash_store(&self) -> io::Result<crash_store::Facts>;
    /// The target types of the live table of the device-mapper device `dev`,
    /// in order (`linear`, `crypt`, `raid`).
    fn dm_targets(&self, dev: DevNum) -> io::Result<Vec<String>>;
    /// Load the device program for `rules` and let it go again, attaching
    /// nothing: the entry's early check that the fence can be put up.
    fn probe(&self, rules: &Rules) -> io::Result<()>;
}

/// Why the fence could not be put up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FenceError {
    /// The step that failed.
    pub step: &'static str,
    /// What the kernel said.
    pub detail: String,
}

impl std::fmt::Display for FenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the decoy disk could not be made read-only ({}): {}",
            self.step, self.detail
        )
    }
}

impl std::error::Error for FenceError {}

fn fail(step: &'static str, detail: impl std::fmt::Display) -> FenceError {
    FenceError {
        step,
        detail: detail.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Which devices and superblocks

impl Sysfs {
    /// The devices stacked on this one (`holders/`).
    pub(crate) fn holders(&self, dev: DevNum) -> Vec<DevNum> {
        let Some(dir) = self.dir(dev) else {
            return Vec::new();
        };
        let mut found: Vec<DevNum> = std::fs::read_dir(dir.join("holders"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| Self::dev_in(&e.path()))
            .collect();
        found.sort();
        found
    }

    /// The partitions of a whole disk.
    // /dev and sysfs hold no automount points.
    #[allow(clippy::disallowed_methods)]
    pub(crate) fn partitions(&self, disk: DevNum) -> Vec<DevNum> {
        let Some(dir) = self.dir(disk) else {
            return Vec::new();
        };
        let mut found: Vec<DevNum> = std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().join("partition").is_file())
            .filter_map(|e| Self::dev_in(&e.path()))
            .collect();
        found.sort();
        found
    }

    /// Where procfs is beside this sysfs: `/proc` for the real `/sys`.
    fn proc_root(&self) -> PathBuf {
        if self.root == Path::new("/sys") {
            PathBuf::from("/proc")
        } else {
            self.root.join("proc")
        }
    }

    /// The device of the journal of the ext3 or ext4 filesystem on `dev`,
    /// where that journal is on a device of its own: `Ok(None)` for one inside
    /// the filesystem or none, `Err` with what could not be read. jbd2 names
    /// the thread that writes a journal `jbd2/<journal>`, `<device>-<inode>`
    /// for one inside a filesystem, and ext4 shows that thread as its
    /// `journal_task`.
    fn ext4_journal(&self, dev: DevNum) -> Result<Option<DevNum>, String> {
        let name = self.name(dev).ok_or_else(|| dev.text())?;
        let task = self.root.join("fs/ext4").join(&name).join("journal_task");
        let text = std::fs::read_to_string(&task).map_err(|_| task.display().to_string())?;
        let text = text.trim();
        if text == "<none>" {
            return Ok(None);
        }
        let pid: u32 = text.parse().map_err(|_| task.display().to_string())?;
        let comm = self.proc_root().join(pid.to_string()).join("comm");
        let journal = std::fs::read_to_string(&comm)
            .ok()
            .and_then(|c| {
                c.trim_end_matches('\n')
                    .strip_prefix("jbd2/")
                    .map(str::to_string)
            })
            .ok_or_else(|| comm.display().to_string())?;
        let inside = journal
            .strip_prefix(&name)
            .and_then(|rest| rest.strip_prefix('-'))
            .is_some_and(|ino| !ino.is_empty() && ino.bytes().all(|b| b.is_ascii_digit()));
        if inside {
            return Ok(None);
        }
        self.by_name(&journal)
            .map(Some)
            .ok_or_else(|| format!("the journal device {journal}"))
    }

    /// The kernel name of a device (`sda1`, `dm-0`).
    pub(crate) fn name(&self, dev: DevNum) -> Option<String> {
        Some(self.dir(dev)?.file_name()?.to_string_lossy().into_owned())
    }

    /// The device of a kernel name (`sda1`).
    pub(crate) fn by_name(&self, name: &str) -> Option<DevNum> {
        Self::dev_in(&self.root.join("class/block").join(name))
    }

    /// The file a loop device is bound to.
    pub(crate) fn loop_backing(&self, dev: DevNum) -> Option<PathBuf> {
        let text = std::fs::read_to_string(self.dir(dev)?.join("loop/backing_file")).ok()?;
        let path = text.trim_end_matches('\n');
        (!path.is_empty()).then(|| PathBuf::from(path))
    }

    /// Every device of the btrfs that `dev` is one device of
    /// (`/sys/fs/btrfs/<fsid>/devices`), `dev` included; just `dev` for any
    /// other device.
    // /dev and sysfs hold no automount points.
    #[allow(clippy::disallowed_methods)]
    fn btrfs_devices(&self, dev: DevNum) -> Vec<DevNum> {
        let Some(name) = self.name(dev) else {
            return vec![dev];
        };
        for fs in std::fs::read_dir(self.root.join("fs/btrfs"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let devices = fs.path().join("devices");
            if !devices.join(&name).exists() {
                continue;
            }
            let mut found: Vec<DevNum> = std::fs::read_dir(&devices)
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| self.by_name(&e.file_name().to_string_lossy()))
                .collect();
            found.sort();
            found.dedup();
            if !found.is_empty() {
                return found;
            }
        }
        vec![dev]
    }

    /// The `discard_max_bytes` file of a device that has a queue of its own
    /// (a whole disk, device-mapper, md); `None` for a partition.
    // /dev and sysfs hold no automount points.
    #[allow(clippy::disallowed_methods)]
    fn discard_queue(&self, dev: DevNum) -> Option<PathBuf> {
        let file = self.dir(dev)?.join("queue/discard_max_bytes");
        file.is_file().then_some(file)
    }

    /// The character devices below the hardware a disk sits on (sg, bsg, an
    /// NVMe controller and its generic nodes), and whether the disk is a SCSI
    /// device. For an NVMe multipath head, whose `device` is its virtual
    /// subsystem (the head's generic node lies there), the controllers come
    /// from the link the subsystem keeps to each of them by its name
    /// (`nvme0`), as every kernel makes it; the paths a head lists under
    /// `multipath/` exist only from Linux 6.15 on. The walk follows no other
    /// link and goes at most three levels down.
    // /dev and sysfs hold no automount points.
    #[allow(clippy::disallowed_methods)]
    fn hardware_nodes(&self, disk: DevNum) -> (Vec<DevNum>, bool) {
        let Some(dir) = self.dir(disk) else {
            return (Vec::new(), false);
        };
        let mut starts: Vec<PathBuf> = std::fs::canonicalize(dir.join("device"))
            .into_iter()
            .collect();
        let controllers: Vec<PathBuf> = starts
            .iter()
            .filter(|s| {
                std::fs::read_link(s.join("subsystem"))
                    .is_ok_and(|l| l.file_name().is_some_and(|n| n == "nvme-subsystem"))
            })
            .flat_map(|s| std::fs::read_dir(s).into_iter().flatten().flatten())
            .filter(|e| {
                e.file_type().is_ok_and(|t| t.is_symlink())
                    && numbered(&e.file_name().to_string_lossy(), "nvme")
            })
            .filter_map(|e| std::fs::canonicalize(e.path()).ok())
            .collect();
        starts.extend(controllers);
        let scsi = starts.iter().any(|s| s.join("scsi_device").is_dir());
        let mut found = Vec::new();
        let mut stack: Vec<(PathBuf, usize)> = starts.into_iter().map(|s| (s, 0)).collect();
        while let Some((dir, depth)) = stack.pop() {
            let is_block = std::fs::read_link(dir.join("subsystem"))
                .ok()
                .and_then(|l| l.file_name().map(|n| n == "block"))
                .unwrap_or(false);
            if !is_block && let Some(dev) = Self::dev_in(&dir) {
                found.push(dev);
            }
            if depth == 3 {
                continue;
            }
            for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    stack.push((entry.path(), depth + 1));
                }
            }
        }
        found.sort();
        found.dedup();
        (found, scsi)
    }

    /// Whether hardware sits below the device, as [`Sysfs::is_hardware`]
    /// tells, or it is an NVMe multipath head with paths.
    // /dev and sysfs hold no automount points.
    #[allow(clippy::disallowed_methods)]
    fn is_disk_hardware(&self, dev: DevNum) -> bool {
        self.is_hardware(dev) || self.dir(dev).is_some_and(|d| d.join("multipath").is_dir())
    }

    /// Whether a whole device with no hardware and no other device below it
    /// keeps its data in RAM or in a file: a `zram` device that writes no
    /// page back to a device (`backing_dev` reads `none`, or its kernel has
    /// no writeback), a RAM disk (`ram<N>`), and a loop device bound to a
    /// file, not to a device node. RAM ends at the power-off, and a file lies
    /// in a filesystem the fence makes read-only or in RAM. Any other such
    /// device, a ZFS volume, `nbd` or `ublk` among them, keeps its data where
    /// the fence does not reach.
    fn is_ram_or_file_backed(&self, dev: DevNum) -> bool {
        let (Some(dir), Some(name)) = (self.dir(dev), self.name(dev)) else {
            return false;
        };
        if numbered(&name, "zram") {
            return match std::fs::read_to_string(dir.join("backing_dev")) {
                Ok(text) => text.trim_end_matches('\n') == "none",
                Err(e) => e.kind() == io::ErrorKind::NotFound,
            };
        }
        if numbered(&name, "ram") {
            return true;
        }
        if !crate::nomount::is_dir(&dir.join("loop")) {
            return false;
        }
        self.loop_backing(dev).is_some_and(|file| {
            let file = file
                .to_str()
                .and_then(|f| f.strip_suffix(" (deleted)"))
                .map_or(file.clone(), PathBuf::from);
            // A file gone since (deleted, or out of this namespace's reach)
            // is still a file.
            match crate::nomount::file_type(&file, true) {
                Ok(Some(kind)) => kind == rustix::fs::FileType::RegularFile,
                Ok(None) | Err(_) => true,
            }
        })
    }
}

/// Whether a kernel name is `prefix` followed by a number (`zram0`, `nvme1`).
fn numbered(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|rest| rest.parse::<u32>().is_ok())
}

/// What lies below a device: the whole hardware disks it is on (itself for a
/// disk, the disk of a partition, those below every device it is stacked
/// on), and the whole devices at the bottom of its stack that are no
/// hardware disk and keep their data where the fence does not reach
/// ([`Sysfs::is_ram_or_file_backed`] tells the others).
fn below(sys: &Sysfs, dev: DevNum) -> (BTreeSet<DevNum>, BTreeSet<DevNum>) {
    let mut disks = BTreeSet::new();
    let mut untraced = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut todo = vec![dev];
    while let Some(dev) = todo.pop() {
        if !seen.insert(dev) {
            continue;
        }
        let slaves = sys.slaves(dev);
        if !slaves.is_empty() {
            todo.extend(slaves);
        } else if let Some(disk) = sys.parent(dev) {
            todo.push(disk);
        } else if sys.is_disk_hardware(dev) {
            disks.insert(dev);
        } else if !sys.is_ram_or_file_backed(dev) {
            untraced.insert(dev);
        }
    }
    (disks, untraced)
}

/// The devices other than its source a filesystem keeps data on, named in its
/// options: an XFS log or realtime device, an ext4 journal by path, a btrfs
/// `device=`.
fn option_devices(mount: &MountEntry, sys: &Sysfs) -> Vec<DevNum> {
    mount
        .super_opts
        .split(',')
        .chain(mount.mount_opts.split(','))
        .filter_map(|opt| {
            let (key, value) = opt.split_once('=')?;
            if !["logdev", "rtdev", "journal_path", "device"].contains(&key) {
                return None;
            }
            let path = Path::new(value);
            block_device(path).or_else(|| by_kernel_name(path, sys))
        })
        .collect()
}

/// The device a path in `/dev` names by its kernel name (`/dev/sdb1`), as
/// sysfs knows it: a source the mount table shows that the caller's `/dev`
/// does not have, the kernel's `/dev/root` aside.
fn by_kernel_name(path: &Path, sys: &Sysfs) -> Option<DevNum> {
    sys.by_name(&path.file_name()?.to_string_lossy())
}

/// The block device a mount is of: [`mount_device`], or its source by its
/// kernel name.
pub(crate) fn device_of(mount: &MountEntry, sys: &Sysfs) -> Option<DevNum> {
    mount_device(mount).or_else(|| by_kernel_name(&mount.source, sys))
}

/// The filesystem types that live on a block device, whose device the
/// entry must find to fence it.
const BLOCK_FILESYSTEMS: [&str; 12] = [
    "ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "vfat", "exfat", "ntfs3", "jfs", "bcachefs",
    "nilfs2",
];

/// The filesystem types whose data lies in a pool that writes to its disks
/// on its own, past any read-only flag of theirs: a ZFS dataset (a snapshot,
/// as an auto-snapshot timer takes, an export, a scrub), whatever device its
/// name may resemble.
const POOL_FILESYSTEMS: [&str; 1] = ["zfs"];

/// What [`FenceSpec::unfound`] says of a filesystem or swap area (`what`)
/// that keeps its data on `end`, a device whose data the fence cannot follow
/// to a disk.
fn untraced(what: &str, end: DevNum, sys: &Sysfs) -> String {
    format!(
        "{what} lies on {}, whose data NAILS cannot follow to a disk it can make read-only",
        sys.name(end)
            .unwrap_or_else(|| format!("{}, a device that is gone", end.text()))
    )
}

/// The fence's record of the decoy at entry. `mounts` is the decoy's mount
/// table, `swaps` the active swap areas, `root` the decoy root (`/`) and
/// `hidden_root` the hidden volume's root; only mounts at or below `root`
/// count, and the disks below a swap area on a device count as the decoy's
/// too.
pub fn spec(
    mounts: &[MountEntry],
    swaps: &[Swap],
    root: &Path,
    hidden_root: &Path,
    sys: &Sysfs,
) -> FenceSpec {
    let canonical = std::fs::canonicalize(hidden_root).unwrap_or_else(|_| hidden_root.into());
    // The mount a lookup of the hidden root ends on: its own, or for a root
    // that is a folder, the mount of the filesystem it is a folder of.
    let hidden = canonical
        .ancestors()
        .find_map(|at| crate::mountinfo::top_mount_at(mounts, at));
    let decoy_mounts: Vec<&MountEntry> = mounts
        .iter()
        .filter(|m| {
            let point = &m.mount_point;
            point.starts_with(root)
                && !point.starts_with(&canonical)
                && !point.starts_with(hidden_root)
        })
        .collect();
    let mut kept_devices = BTreeSet::new();
    let mut kept_superblocks = BTreeSet::new();
    if let Some(mount) = hidden {
        kept_superblocks.insert(mount.dev.clone());
        if let Some(top) = mount_device(mount) {
            // The hidden volume's own top device stays writable, unless the
            // decoy mounts it too (a folder of a decoy filesystem).
            let decoy_uses = decoy_mounts.iter().any(|m| mount_device(m) == Some(top));
            if !sys.is_hardware(top) && !decoy_uses {
                kept_devices.insert(top);
            }
            // A container file: the filesystem it lies on holds the storage.
            let mut todo = vec![top];
            let mut seen = BTreeSet::new();
            while let Some(dev) = todo.pop() {
                if !seen.insert(dev) || sys.is_hardware(dev) {
                    continue;
                }
                if let Some(file) = sys.loop_backing(dev)
                    && let Ok(meta) = crate::nomount::look(&file, true)
                {
                    let raw = rustix::fs::makedev(meta.stx_dev_major, meta.stx_dev_minor);
                    kept_superblocks.insert(DevNum::from_raw(raw).text());
                }
                todo.extend(sys.slaves(dev));
            }
        }
    }
    let mut disks = BTreeSet::new();
    let mut unfound = Vec::new();
    for mount in &decoy_mounts {
        let what = format!(
            "the {} filesystem at {} (from {})",
            mount.fstype,
            mount.mount_point.display(),
            mount.source.display()
        );
        if POOL_FILESYSTEMS.contains(&mount.fstype.as_str()) {
            unfound.push(format!(
                "{what} lies in a ZFS pool, which writes to its disks on its own past a \
                 read-only flag"
            ));
            continue;
        }
        // A btrfs mount shows an anonymous device number; its source names
        // one member, which sysfs also knows by its kernel name.
        let found = device_of(mount, sys);
        if found.is_none() && BLOCK_FILESYSTEMS.contains(&mount.fstype.as_str()) {
            unfound.push(format!("{what}, whose device cannot be found"));
        }
        let mut devices: Vec<DevNum> = found.into_iter().collect();
        if mount.fstype == "btrfs"
            && let Some(dev) = found
        {
            devices = sys.btrfs_devices(dev);
        }
        if (mount.fstype == "ext3" || mount.fstype == "ext4")
            && let Some(dev) = found
        {
            match sys.ext4_journal(dev) {
                Ok(journal) => devices.extend(journal),
                Err(unread) => unfound.push(format!(
                    "the journal of the {} filesystem at {} ({unread} cannot be read)",
                    mount.fstype,
                    mount.mount_point.display()
                )),
            }
        }
        devices.extend(option_devices(mount, sys));
        for dev in devices {
            if kept_devices.contains(&dev) {
                continue;
            }
            let (on, ends) = below(sys, dev);
            disks.extend(on);
            unfound.extend(ends.into_iter().map(|end| untraced(&what, end, sys)));
        }
    }
    for swap in swaps {
        if let Swap::Device(dev) = swap
            && !kept_devices.contains(dev)
        {
            let (on, ends) = below(sys, *dev);
            disks.extend(on);
            unfound.extend(
                ends.into_iter()
                    .map(|end| untraced("a swap area", end, sys)),
            );
        }
    }
    let shared_superblocks = decoy_mounts
        .iter()
        .filter(|m| kept_superblocks.contains(&m.dev) && mount_device(m).is_some())
        .map(|m| m.dev.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    FenceSpec {
        disks: disks.into_iter().collect(),
        kept_devices: kept_devices.into_iter().collect(),
        kept_superblocks: kept_superblocks.into_iter().collect(),
        shared_superblocks,
        unfound,
    }
}

/// The superblocks that are no block device but keep firmware state: EFI
/// variables, and the kernel's crash records (whose removal by
/// `systemd-pstore` erases them from the firmware).
const FIRMWARE_FILESYSTEMS: [&str; 2] = ["efivarfs", "pstore"];

/// The character devices that reach the firmware past efivarfs, which the
/// device program denies where they exist.
const FIRMWARE_NODES: [&str; 2] = ["efi_test", "efi_capsule_loader"];

/// What the fence covers now, from the entry's record, the live mount table
/// and sysfs.
pub fn targets(spec: &FenceSpec, mounts: &[MountEntry], sys: &Sysfs) -> Targets {
    let kept: BTreeSet<DevNum> = spec.kept_devices.iter().copied().collect();
    let mut fenced = BTreeSet::new();
    let mut todo: Vec<DevNum> = Vec::new();
    for &disk in &spec.disks {
        todo.push(disk);
        todo.extend(sys.partitions(disk));
    }
    while let Some(dev) = todo.pop() {
        if kept.contains(&dev) || !fenced.insert(dev) {
            continue;
        }
        todo.extend(sys.holders(dev));
    }
    let devices: Vec<Device> = fenced
        .iter()
        .filter_map(|&dev| {
            let node = node_of(sys, &sys.name(dev)?);
            Some(Device { dev, node })
        })
        .collect();
    let queues = fenced
        .iter()
        .filter_map(|&dev| sys.discard_queue(dev))
        .collect();
    let mut superblocks: Vec<Superblock> = Vec::new();
    for mount in mounts {
        if superblocks.iter().any(|sb| sb.sb_dev == mount.dev)
            || spec.kept_superblocks.contains(&mount.dev)
        {
            continue;
        }
        let read_write = mount.super_opts.split(',').next() == Some("rw");
        let device = if FIRMWARE_FILESYSTEMS.contains(&mount.fstype.as_str()) {
            None
        } else {
            match device_of(mount, sys) {
                Some(dev) if fenced.contains(&dev) => Some(
                    devices
                        .iter()
                        .find(|d| d.dev == dev)
                        .cloned()
                        .unwrap_or(Device {
                            dev,
                            node: mount.source.clone(),
                        }),
                ),
                _ => continue,
            }
        };
        superblocks.push(Superblock {
            sb_dev: mount.dev.clone(),
            fstype: mount.fstype.clone(),
            device,
            read_write,
        });
    }
    let mut chars = BTreeSet::new();
    let mut sg = false;
    for &disk in &spec.disks {
        let (nodes, scsi) = sys.hardware_nodes(disk);
        chars.extend(nodes);
        sg |= scsi;
    }
    // The firmware's own doors past efivarfs: EFI runtime calls, a
    // SetVariable among them (`efi_test`), and capsule updates.
    for misc in FIRMWARE_NODES {
        chars.extend(Sysfs::dev_in(&sys.root.join("class/misc").join(misc)));
    }
    Targets {
        superblocks,
        rules: Rules {
            block: fenced.into_iter().collect(),
            chars: chars.into_iter().collect(),
            sg,
        },
        devices,
        queues,
    }
}

/// The superblocks of the hidden storage that lie straight on a device the
/// fence sets read-only, each once as `major:minor (type) at <mount point>`:
/// a hidden filesystem on a partition of a decoy disk, or on the whole of
/// one, with no mapping between. Such a device cannot stay writable, as the
/// whole disk's read-only flag covers each of its partitions, and a
/// filesystem whose own device reads read-only stops writing parts of itself
/// (XFS its log's unmount record, f2fs every checkpoint) and refuses a
/// remount that names `rw`.
fn hidden_on_fence(
    spec: &FenceSpec,
    mounts: &[MountEntry],
    targets: &Targets,
    sys: &Sysfs,
) -> Vec<String> {
    let mut seen = BTreeSet::new();
    mounts
        .iter()
        .filter(|m| spec.kept_superblocks.contains(&m.dev))
        .filter(|m| device_of(m, sys).is_some_and(|dev| targets.rules.block.contains(&dev)))
        .filter(|m| seen.insert(m.dev.clone()))
        .map(|m| format!("{} ({}) at {}", m.dev, m.fstype, m.mount_point.display()))
        .collect()
}

// ---------------------------------------------------------------------------
// Putting it up

/// The swap area that writes past the fence, if one is active: on a fenced
/// device, or a file on a fenced superblock.
fn swap_past(targets: &Targets, swaps: &[Swap]) -> Option<String> {
    swaps.iter().find_map(|swap| match swap {
        Swap::Device(dev) if targets.rules.block.contains(dev) => {
            Some(format!("swap is on {}", dev.text()))
        }
        Swap::File(sb) if targets.superblocks.iter().any(|s| &s.sb_dev == sb) => {
            Some(format!("a swap file is on the filesystem {sb}"))
        }
        _ => None,
    })
}

/// Why what the kernel's crash store could still keep ([`Keeps`]) keeps the
/// fence from going up: a report of the session where the decoy's next boot
/// finds it.
fn crash_store_refusal(kept: &Keeps) -> String {
    match kept {
        Keeps::Unmuted => "pstore's kmsg_bytes does not read 0 after the mute, so a crash of \
                           the session would still write its kernel log"
            .to_string(),
        Keeps::EfiOn => {
            "pstore's EFI backend does not read switched off after the mute".to_string()
        }
        Keeps::RamoopsConsole => "the kernel keeps its console log in ramoops, which a warm \
                                  reboot keeps, and a panic in the session reboots at once"
            .to_string(),
        // pstore's dumps into ERST are muted as into the EFI backend, but on
        // a fatal machine check the kernel writes the check's record, with
        // the time, into ERST itself (`apei_write_mce`), past pstore.
        Keeps::Backend(erst) if erst == "erst" => "the kernel keeps its crash records in the \
                                                   firmware's ERST, where it also writes the \
                                                   record of a fatal machine check itself, \
                                                   past the mute; boot the decoy with \
                                                   erst_disable on its kernel command line"
            .to_string(),
        Keeps::Backend(other) => format!(
            "the kernel keeps its crash records in {other}, which NAILS cannot mute for the \
             session; boot the decoy with pstore.backend=none on its kernel command line"
        ),
    }
}

/// Put the fence up. On failure the error says which step failed. Nothing is
/// undone: the caller ends the session with what is up of the fence.
pub fn apply(
    targets: &Targets,
    kernel: &dyn FenceKernel,
    scratch: &Path,
) -> Result<(), FenceError> {
    kernel.sync();
    if let Some(why) = swap_past(targets, &kernel.swaps()) {
        return Err(fail("swap", why));
    }
    for sb in targets.superblocks.iter().filter(|sb| sb.read_write) {
        kernel.reconfigure(sb, scratch).map_err(|e| {
            let why = if e.kind() == io::ErrorKind::ResourceBusy {
                ": a program still holds a file of it open for writing, or a deleted file \
                 open, as one does after a package update until the next boot; reboot the \
                 decoy and activate again"
            } else {
                ""
            };
            fail(
                "read-only filesystem",
                format!("{} ({}): {e}{why}", sb.sb_dev, sb.fstype),
            )
        })?;
        // At the switch every fenced superblock has a mount the table shows;
        // where none does, the reconfigure's own answer stands.
        if kernel.superblock_read_only(sb) == Some(false) {
            return Err(fail(
                "read-only filesystem",
                format!("{} ({}) still reads read-write", sb.sb_dev, sb.fstype),
            ));
        }
    }
    // Every time, whatever the backend: a later load of pstore or
    // `efi_pstore` in the session stays muted too.
    let store = kernel
        .mute_crash_store()
        .map_err(|e| fail("crash log", e))?;
    if let Some(kept) = crash_store::keeps(&store) {
        return Err(fail("crash log", crash_store_refusal(&kept)));
    }
    for device in &targets.devices {
        if kernel.device_read_only(device) {
            continue;
        }
        kernel.set_read_only(device).map_err(|e| {
            fail(
                "read-only device",
                format!("{}: {e}", device.node.display()),
            )
        })?;
    }
    for queue in &targets.queues {
        let bytes = kernel
            .discard_max(queue)
            .map_err(|e| fail("discard", format!("{}: {e}", queue.display())))?;
        if bytes != 0 {
            kernel
                .discard_off(queue)
                .map_err(|e| fail("discard", format!("{}: {e}", queue.display())))?;
        }
    }
    kernel
        .attach(&targets.rules)
        .map_err(|e| fail("device access", e))?;
    Ok(())
}

/// Put the fence up at the switch from the entry's record. `runtime_dir`
/// holds the scratch directory.
pub fn put_up(
    spec: &FenceSpec,
    mounts: &[MountEntry],
    sys: &Sysfs,
    kernel: &dyn FenceKernel,
    runtime_dir: &Path,
) -> Result<(), FenceError> {
    if !spec.shared_superblocks.is_empty() {
        return Err(fail(
            "hidden storage",
            "the hidden root shares a filesystem with the decoy",
        ));
    }
    if !spec.unfound.is_empty() {
        return Err(fail("decoy disks", spec.unfound.join("; ")));
    }
    if spec.disks.is_empty() {
        return Err(fail(
            "decoy disks",
            "the entry found no disk the decoy mounts",
        ));
    }
    let targets = targets(spec, mounts, sys);
    let bare = hidden_on_fence(spec, mounts, &targets, sys);
    if !bare.is_empty() {
        return Err(fail(
            "hidden storage",
            format!("{} lies straight on a decoy disk", bare.join(", ")),
        ));
    }
    let active = fence_stack::active_stacks(&targets, sys, kernel);
    if !active.is_empty() {
        return Err(fail(
            "stacked devices",
            format!("{} write to the decoy disk on their own", active.join(", ")),
        ));
    }
    apply(&targets, kernel, &runtime_dir.join(SCRATCH_NAME))?;
    // Whatever the mount table shows of a fenced device is read-only now.
    for mount in mounts {
        let Some(dev) = device_of(mount, sys) else {
            continue;
        };
        if !targets.rules.block.contains(&dev) {
            continue;
        }
        let sb = Superblock {
            sb_dev: mount.dev.clone(),
            fstype: mount.fstype.clone(),
            device: None,
            read_write: true,
        };
        if kernel.superblock_read_only(&sb) == Some(false) {
            return Err(fail(
                "read-only filesystem",
                format!(
                    "{} ({}) at {} is on a fenced device and still reads read-write",
                    mount.dev,
                    mount.fstype,
                    mount.mount_point.display()
                ),
            ));
        }
    }
    Ok(())
}

/// The entry's check, at activation, that the fence can go up at the switch:
/// a decoy disk was found, the hidden root shares no filesystem with the
/// decoy, every decoy filesystem's device and journal was found, no
/// superblock of the hidden storage lies straight on a device the fence sets
/// read-only (a partition of a decoy disk with no mapping between), no stacked
/// device on a decoy disk writes on its own and no writable loop device is
/// bound to a decoy file ([`crate::whole_root::fence_stack`]), the mute
/// reaches the kernel's crash store ([`crash_store::backend_keeps`]; it is
/// muted only at the switch), and the kernel loads the device program for the devices it
/// would deny (a cgroup2 hierarchy, `CONFIG_CGROUP_BPF`, no policy that
/// denies it). What only the switch can find (a filesystem still busy) the
/// transition refuses there.
pub fn check(
    spec: FenceSpec,
    mounts: &[MountEntry],
    sys: &Sysfs,
    kernel: &dyn FenceKernel,
) -> Result<FenceSpec, String> {
    if !spec.shared_superblocks.is_empty() {
        return Err(format!(
            "the hidden root shares a filesystem with the decoy ({}): a folder or subvolume \
             of a decoy filesystem, or a container file on a disk filesystem mounted now (a \
             drive of its own counts too), which the session would have to keep writable; \
             put the hidden volume on a partition or a whole drive",
            spec.shared_superblocks.join(", ")
        ));
    }
    if !spec.unfound.is_empty() {
        return Err(format!(
            "the decoy disk cannot be made read-only for the session: {}",
            spec.unfound.join("; ")
        ));
    }
    if spec.disks.is_empty() {
        return Err(
            "no disk the decoy mounts was found, so the decoy disk cannot be made \
             read-only for the session"
                .to_string(),
        );
    }
    let targets = targets(&spec, mounts, sys);
    let bare = hidden_on_fence(&spec, mounts, &targets, sys);
    if !bare.is_empty() {
        return Err(format!(
            "the hidden volume's filesystem {} lies straight on a decoy disk, with no mapping \
             between: the fence sets that disk read-only for the session, and a filesystem on \
             a read-only device stops writing parts of itself; put the hidden volume behind a \
             LUKS or VeraCrypt mapping, or on a disk of its own",
            bare.join(", ")
        ));
    }
    let active = fence_stack::active_stacks(&targets, sys, kernel);
    if !active.is_empty() {
        return Err(format!(
            "the decoy disk cannot be made read-only for the session: {} on it {} to the \
             disk on {} own past a read-only flag; only linear, striped and crypt \
             mappings can be fenced",
            active.join(", "),
            if active.len() == 1 { "writes" } else { "write" },
            if active.len() == 1 { "its" } else { "their" },
        ));
    }
    let loops = fence_stack::writable_loops(&targets, mounts, sys, &spec.kept_devices);
    if !loops.is_empty() {
        return Err(format!(
            "the decoy disk cannot be made read-only for the session: the writable loop \
             device {} is bound to a file on a decoy filesystem",
            loops.join(", ")
        ));
    }
    let store = kernel.crash_store().map_err(|e| {
        format!(
            "the decoy disk cannot be made read-only for the session: the kernel's crash \
             store does not read ({e})"
        )
    })?;
    if let Some(kept) = crash_store::backend_keeps(&store) {
        return Err(format!(
            "the decoy disk cannot be made read-only for the session: {}",
            crash_store_refusal(&kept)
        ));
    }
    kernel.probe(&targets.rules).map_err(|e| {
        format!(
            "the decoy disk cannot be made read-only for the session: the kernel does not \
                 load the device program that keeps its devices closed ({e})"
        )
    })?;
    Ok(spec)
}

#[cfg(test)]
#[path = "fence_tests.rs"]
mod tests;
