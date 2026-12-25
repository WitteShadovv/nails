// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The judge's inputs, read through the [`Filesystem`] trait.
//!
//! `<etc_root>/etc/fstab`, `<etc_root>/etc/crypttab` and
//! `<etc_root>/etc/crypttab.initramfs` (read with `O_NOATIME` by the real
//! filesystem), and from the running system the block
//! devices in `/sys/class/block`, their stacks, the btrfs filesystems in
//! `/sys/fs/btrfs`, the names in `/dev/disk`, the drivers `/proc/devices`
//! lists and the ext3 and ext4 journals jbd2 lists in `/proc/fs/jbd2`, with
//! the threads that write them. `etc_root` is `/` for the running decoy;
//! another root lets an offline scan judge a decoy's files.
//!
//! The fstab and the crypttab are read with each of their lines that is not
//! plain (see the `plain` module). The paths they name, a bind line's source,
//! the path of a swap or image file, of what a FUSE program reads and of a FUSE
//! program named by its path, and a crypttab source that is no tag and no
//! device's path in `/dev`, and so a crypttab line's key file, its header and
//! what its boot mounts for one of these, and a path an option of a line names
//! (see the `reads` module), are read below `etc_root` as they are written, one
//! part at a time, with no link in them followed (see the `paths` module), once
//! the block devices are known, which tell the folders of its lines whose mount
//! is not there now, and which device's paths in `/dev` no block device answers
//! to; of each that is there, one `stat` reads the file it names, its device
//! and inode. The path of a swap or image file or of a crypttab line's file is
//! never resolved as the name of a device, and neither is a bind line's source
//! that is an absolute path outside `/dev`. A tag or a device's path in `/dev`
//! that a line names, an fstab line's first field, a crypttab line's source and
//! its mapping, what a crypttab line reads besides and the device an option of
//! an fstab line names, such as ext4's `journal_path=`, is resolved to the
//! block device it leads to, only through links that stay in `/dev` (see
//! [`follow_in_dev`](crate::blockdev::follow_in_dev)): a udev link, a link in
//! `/dev/block`, a volume group's link and a path with `.` or a doubled `/` in
//! it. A path `/dev/block/<major>:<minor>` that leads to no block device now,
//! as before udev has made that link, names the device with that number
//! (`unlinked_number`), which the boot finds by it. A FUSE line names a device
//! by the source it gives its program, the part after the `#` of a `fuse`
//! line's first field.
//!
//! A file that does not exist is empty: a system without a crypttab opens no
//! encrypted volume at boot. A file that exists but cannot be read is listed as
//! unreadable and never taken as empty: init and check run without root, some
//! distributions keep crypttab readable by root only, and an unread entry
//! could hide the decoy's claim on the hidden root's device.
//! `/sys/class/block` is listed as unreadable when it cannot be listed or is
//! missing (no sysfs, as in some containers): every block device is listed
//! there, so without it no claim can be followed to a device. So is a
//! device node or `/dev/disk` link that a line of fstab or crypttab, or the
//! mount table, names and that is there but cannot be resolved, or the
//! `dev` of the device it leads to: it may name the hidden root's device.
//!
//! The filesystem that holds a loop device's backing file is found by the
//! device the loop driver recorded for it (see [`FileHolder`]): a mount with
//! that `major:minor`, or, on btrfs, whose files report a subvolume's own
//! device that no mount line shows, the mount the path leads to when the file
//! there is on that device. The record names the file itself too, by that
//! device and its inode, as `stat` names a file. A loop whose record cannot be
//! read (its node is readable by root only) is marked so, and only counts when
//! the hidden root's data reaches it. A record that shows the file is a block
//! device node, which its path outside `/dev` does not tell, puts that device
//! below the loop device, and a loop device whose record names a device sysfs
//! does not show is [`Untraced::NotFound`].
//!
//! A whole disk with nothing below it in sysfs is told apart by the driver
//! `/proc/devices` lists for its major number: `nbd` is a network block
//! device and `zvol` a ZFS volume ([`Served`], [`Untraced`]). A userspace
//! block device takes its number from the range the kernel shares between
//! drivers, so only the name its driver gives it, `ublkb<N>`, tells it; the
//! names `nbd<N>` and `zd<N>` count as well. A disk whose major number no
//! driver is listed for is untraced, and so is one on the shared range that
//! sits below no other device (in `/sys/devices/virtual/block`) and is no
//! ublk disk, as a zoned loop device (`zloop<N>`), which keeps its zones in
//! files, is. One whose number or list cannot be read is unidentified: like
//! an unread loop record, that only counts when
//! the hidden root's data reaches the disk. So is a loop device that shows no
//! file (one bound to none, which nothing reaches, or one whose file's path
//! the kernel cannot show), and a device whose `slaves/` is there but cannot
//! be listed. A zram device lies on the device it writes pages back to
//! (`backing_dev`), when it names one; it is unidentified when that
//! attribute cannot be read, and not found when it names no device here. A
//! device whose `partition` cannot be read is still a partition of the disk
//! whose sysfs directory holds it. A btrfs filesystem whose devices cannot be
//! listed is listed as unreadable, since it could be any root's.
//!
//! What a mounted filesystem keeps data on besides the device it is mounted
//! from, an XFS log or realtime device, an ext3 or ext4 journal on a device
//! of its own or the other devices of a bcachefs filesystem, is read last
//! (see the `extra` module).

#[cfg(test)]
#[path = "collect_tests.rs"]
mod tests;

use super::{CRYPTTABS, RootPlace, read_crypttab, read_fstab, root_place};
use super::{DeviceMap, NamedPaths, SYS_CLASS_BLOCK, Served, UnplainLines, Untraced};
use super::{FileHolder, FileId, FileIds, Judgement, LoopFile, Node, NodeKind, Scene, judge};
use crate::Filesystem;
use crate::blockdev::{self, DmKind, Layer, LoopBacking, LoopFollow};
use crate::crypttab::CrypttabEntry;
use crate::filesystem::LoopRecord;
use crate::filesystem::mountinfo::MountEntry;
use crate::fstab::FstabEntry;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

/// Everything the judge reads besides the mount table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Collected {
    /// The parsed fstab.
    pub fstab: Vec<FstabEntry>,
    /// The parsed crypttab, then the one for the initramfs.
    pub crypttab: Vec<CrypttabEntry>,
    /// How many of the last entries of `crypttab` are the initramfs's.
    pub initramfs_lines: usize,
    /// The block devices and the names that lead to them.
    pub devices: DeviceMap,
    /// Inputs that exist but could not be read.
    pub unreadable: Vec<PathBuf>,
    /// The paths the fstab names, as they read.
    pub paths: NamedPaths,
    /// The file each of these paths names, where it is there.
    pub files: FileIds,
    /// The lines of the fstab that are not plain, by the index of their
    /// entry in `fstab`.
    pub unplain: UnplainLines,
    /// The lines of the crypttab that are not plain, by the index of their
    /// entry in `crypttab`.
    pub unplain_crypttab: UnplainLines,
}

impl Collected {
    /// The judge's view of these inputs and `mounts`.
    pub fn scene<'a>(&'a self, mounts: &'a [MountEntry]) -> Scene<'a> {
        Scene {
            mounts,
            fstab: &self.fstab,
            crypttab: &self.crypttab,
            initramfs_lines: self.initramfs_lines,
            devices: &self.devices,
            unreadable: &self.unreadable,
            paths: &self.paths,
            files: &self.files,
            unplain: &self.unplain,
            unplain_crypttab: &self.unplain_crypttab,
        }
    }
}

/// Judge where `hidden`, the mount at the hidden root, lives: collect the
/// inputs (none for a RAM filesystem, which is separate) and [`judge`].
pub fn judge_storage<F: Filesystem>(
    fs: &F,
    mounts: &[MountEntry],
    hidden: &MountEntry,
    etc_root: &Path,
) -> Judgement {
    judge_storage_placing(fs, mounts, hidden, etc_root).0
}

/// [`judge_storage`], and from the same inputs the root's place in a
/// filesystem the decoy uses that the judgement makes it a folder or a
/// subvolume of ([`root_place`]).
pub fn judge_storage_placing<F: Filesystem>(
    fs: &F,
    mounts: &[MountEntry],
    hidden: &MountEntry,
    etc_root: &Path,
) -> (Judgement, Option<RootPlace>) {
    let collected = if super::judge::is_ram(&hidden.fstype) {
        Collected::default()
    } else {
        collect(fs, mounts, etc_root)
    };
    let scene = collected.scene(mounts);
    let judgement = judge(&scene, hidden);
    let place = root_place(&scene, hidden, &judgement);
    (judgement, place)
}

/// Collect the judge's inputs. See the module docs.
pub fn collect<F: Filesystem>(fs: &F, mounts: &[MountEntry], etc_root: &Path) -> Collected {
    let mut collected = Collected::default();
    let fstab_path = etc_root.join("etc/fstab");
    if let Some(text) = read_optional(fs, &fstab_path, &mut collected.unreadable) {
        (collected.fstab, collected.unplain) = read_fstab(&text);
    }
    for file in CRYPTTABS {
        let path = etc_root.join(file.trim_start_matches('/'));
        let text = read_optional(fs, &path, &mut collected.unreadable);
        let (entries, unplain) = read_crypttab(&text.unwrap_or_default());
        let before = collected.crypttab.len();
        let unplain = unplain.into_iter().map(|(at, line)| (before + at, line));
        collected.unplain_crypttab.extend(unplain);
        collected.initramfs_lines = entries.len();
        collected.crypttab.extend(entries);
    }

    let devices = &mut collected.devices;
    let majors = blockdev::block_majors(fs);
    // Without the list of block devices no claim can be followed to a device,
    // so a missing list is as unreadable as one that cannot be listed.
    let class = Path::new(SYS_CLASS_BLOCK);
    match fs.list_directory(class) {
        Ok(entries) => {
            for entry in entries {
                for layer in blockdev::stack(fs, &entry, LoopFollow::BlockDevices) {
                    add_layer(fs, mounts, majors.as_ref(), devices, &layer);
                }
            }
        }
        Err(_) => collected.unreadable.push(class.to_path_buf()),
    }

    // The names the files and the mount table use for devices, a FUSE
    // line's by the source it gives its program, and those that what a
    // crypttab line reads and the options of an fstab line name. The path of
    // a file the fstab names or a crypttab line opens is no name of one:
    // resolved whole, its links would be read, and a `..` leads out of
    // `/dev`.
    let specs = collected
        .fstab
        .iter()
        .filter(|entry| !super::paths::names_a_file(entry))
        .filter_map(|entry| super::plain::source(entry).map(str::to_string))
        .chain(collected.crypttab.iter().flat_map(|entry| {
            let source = (!super::paths::opens_a_file(entry)).then(|| entry.source.clone());
            source
                .into_iter()
                .chain([format!("/dev/mapper/{}", entry.name)])
        }))
        .chain(
            super::paths::crypttab_reads(&collected.crypttab)
                .chain(super::paths::fstab_option_reads(&collected.fstab))
                .filter(|spec| !super::paths::is_file_path(spec))
                .map(str::to_string),
        )
        .chain(
            mounts
                .iter()
                .filter_map(|m| m.source.to_str().map(str::to_string)),
        )
        .collect::<Vec<String>>();
    // A source that is not valid UTF-8 text cannot be looked up as a name,
    // and no lookup may rest on a replaced byte. Where the mount's number
    // shows no device (btrfs gives an anonymous one), a source that would
    // name one is unreadable, as one whose link cannot be resolved is.
    // Whether it would is told by its first bytes (`/dev/`, `UUID=`, ...),
    // which the replacement of other bytes leaves as they are.
    for mount in mounts {
        if mount.source.to_str().is_none()
            && !devices.by_dev.contains_key(&mount.dev)
            && crate::fstab::spec_device(&mount.source.to_string_lossy()).is_some()
            && !collected.unreadable.contains(&mount.source)
        {
            collected.unreadable.push(mount.source.clone());
        }
    }
    resolve_names(fs, specs, devices, &mut collected.unreadable);

    // A btrfs filesystem whose devices cannot be listed could be any root's,
    // with devices nothing here names.
    match blockdev::btrfs_filesystems(fs) {
        Ok(filesystems) => {
            devices.btrfs = filesystems
                .into_iter()
                .map(|members| members.into_iter().collect::<BTreeSet<String>>())
                .filter(|members| members.iter().any(|name| devices.nodes.contains_key(name)))
                .collect();
        }
        Err(unread) => collected.unreadable.push(unread),
    }
    collected.devices.extra = super::extra::extra_devices(fs, mounts, &collected.devices);
    collected.paths = super::paths::read_all(
        fs,
        mounts,
        etc_root,
        &collected.fstab,
        &collected.crypttab,
        &collected.devices,
    );
    collected.files = super::paths::identify(fs, etc_root, &mut collected.paths);
    collected
}

/// Add to `devices` the device each of `specs` leads to. A name whose link or
/// device cannot be resolved may lead to the hidden root's device: it lands in
/// `unreadable`, never as a name of no device.
pub(super) fn resolve_names<F: Filesystem>(
    fs: &F,
    specs: Vec<String>,
    devices: &mut DeviceMap,
    unreadable: &mut Vec<PathBuf>,
) {
    for spec in specs {
        if devices.by_spec.contains_key(&spec) {
            continue;
        }
        match blockdev::resolve_spec_or_unread(fs, &spec) {
            Ok(dir) => {
                if let Some(name) = dir
                    .as_deref()
                    .and_then(file_name)
                    .or_else(|| devices.by_dev.get(&unlinked_number(fs, &spec)?).cloned())
                {
                    devices.by_spec.insert(spec, name);
                }
            }
            Err(place) => {
                if !unreadable.contains(&place) {
                    unreadable.push(place);
                }
            }
        }
    }
}

/// The contents of `path`; `None` when it does not exist, and also when it
/// cannot be read, which lands in `unreadable`.
pub(super) fn read_optional<F: Filesystem>(
    fs: &F,
    path: &Path,
    unreadable: &mut Vec<PathBuf>,
) -> Option<String> {
    match fs.path_exists(path) {
        Ok(false) => return None,
        Ok(true) => {}
        Err(_) => {
            unreadable.push(path.to_path_buf());
            return None;
        }
    }
    match fs.read_file_content(path) {
        Ok(text) => Some(text),
        Err(_) => {
            unreadable.push(path.to_path_buf());
            None
        }
    }
}

/// Where sysfs keeps the block devices that sit below no other device.
const VIRTUAL_BLOCK: &str = "/sys/devices/virtual/block";

/// Record one device of a walked stack. `majors` are the drivers
/// `/proc/devices` lists, `None` when it cannot be read.
fn add_layer<F: Filesystem>(
    fs: &F,
    mounts: &[MountEntry],
    majors: Option<&BTreeMap<u32, String>>,
    devices: &mut DeviceMap,
    layer: &Layer,
) {
    let name = file_name(&layer.sysfs).unwrap_or_else(|| layer.name.clone());
    if devices.nodes.contains_key(&name) {
        return;
    }
    let mut below = layer.slaves.clone();
    if let Some(dm) = &layer.dm {
        devices
            .by_spec
            .insert(format!("/dev/mapper/{}", dm.name), name.clone());
    }
    let kind = if layer.slaves_unread {
        // Nothing shows what lies below it.
        NodeKind::Unidentified(layer.sysfs.join("slaves"))
    } else if let Some(dm) = &layer.dm {
        match &dm.kind {
            DmKind::Crypt(format) => NodeKind::Crypt {
                name: dm.name.clone(),
                luks: format.starts_with("LUKS"),
            },
            DmKind::CryptSubdev | DmKind::VeraCrypt => NodeKind::Crypt {
                name: dm.name.clone(),
                luks: false,
            },
            _ => NodeKind::Mapper {
                name: dm.name.clone(),
            },
        }
    } else if let Some(loop_device) = &layer.loop_device {
        match &loop_device.backing {
            LoopBacking::File(file) => {
                let node = Path::new("/dev").join(&name);
                match fs.loop_record(&node) {
                    // A block device node outside /dev, which its path does
                    // not tell: the loop device reads that device.
                    Ok(record) if record.rdevice != 0 => {
                        match blockdev::device_numbered(fs, &device_number(record.rdevice)) {
                            Some(backing) => {
                                below.push(backing);
                                NodeKind::Loop { file: None }
                            }
                            None => NodeKind::Untraced(Untraced::NotFound),
                        }
                    }
                    record => NodeKind::Loop {
                        file: Some(LoopFile {
                            path: file.clone(),
                            id: record.as_ref().ok().map(|record| FileId {
                                device: record.device,
                                inode: record.inode,
                            }),
                            holder: file_holder(fs, mounts, file, record.map_err(|_| node)),
                        }),
                    },
                }
            }
            LoopBacking::Block { name: backing, .. } => {
                below.push(backing.clone());
                NodeKind::Loop { file: None }
            }
        }
    } else if let Some(partition) = &layer.partition {
        NodeKind::Partition {
            disk: partition.disk.clone().unwrap_or_default(),
        }
    } else if let Some(disk) = disk_holding(fs, &layer.sysfs) {
        // A partition whose `partition` attribute could not be read.
        NodeKind::Partition { disk }
    } else if below.is_empty() {
        leaf_kind(fs, &name, layer, majors, &mut below)
    } else {
        // An md array: its data lies on the devices below it.
        NodeKind::Disk
    };
    if let Some(dev) = &layer.dev {
        devices.by_dev.insert(dev.clone(), name.clone());
    }
    devices.by_spec.insert(format!("/dev/{name}"), name.clone());
    devices.nodes.insert(name, Node { kind, below });
}

/// What the whole disk `name` (read as `layer`) is, with nothing below it in
/// sysfs: by the driver `majors` names for its major number, and by the name
/// that driver gives its disks (see the module docs). The device a zram
/// device writes pages back to lands in `below`.
fn leaf_kind<F: Filesystem>(
    fs: &F,
    name: &str,
    layer: &Layer,
    majors: Option<&BTreeMap<u32, String>>,
    below: &mut Vec<String>,
) -> NodeKind {
    let Some(majors) = majors else {
        return NodeKind::Unidentified(PathBuf::from(blockdev::PROC_DEVICES));
    };
    let Some(major) = layer.dev.as_deref().and_then(blockdev::major_of) else {
        return NodeKind::Unidentified(layer.sysfs.join("dev"));
    };
    let Some(driver) = majors.get(&major) else {
        return NodeKind::Untraced(Untraced::UnnamedDriver);
    };
    // A disk is known by its driver's name for it as well, which only ever
    // makes the verdict stricter.
    let named = |prefix: &str| {
        name.strip_prefix(prefix)
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    if driver == "zvol" || named("zd") {
        NodeKind::Untraced(Untraced::ZfsVolume)
    } else if driver == "nbd" || named("nbd") {
        NodeKind::Served(Served::Network)
    } else if named("ublkb") {
        NodeKind::Served(Served::Userspace)
    } else if driver == blockdev::SHARED_RANGE && layer.sysfs.starts_with(VIRTUAL_BLOCK) {
        // The shared range names no driver, and a disk on it that sits below
        // no other device is whatever a driver made of it: a zoned loop
        // device keeps its zones in files that sysfs does not show. An NVMe
        // disk sits below its controller, or below its multipath subsystem.
        NodeKind::Untraced(Untraced::UnnamedDriver)
    } else if driver == "loop" || named("loop") {
        // A loop device that shows no file was bound to none when it was
        // read, which nothing can reach, or the kernel could not show its
        // file: a path that does not fit in the page it writes it to, less
        // two bytes, say. Nothing tells what it reads.
        NodeKind::Unidentified(layer.sysfs.join("loop/backing_file"))
    } else if driver == "zram" || named("zram") {
        match zram_backing(fs, layer) {
            Ok(backing) => {
                below.extend(backing);
                NodeKind::Disk
            }
            Err(kind) => kind,
        }
    } else {
        NodeKind::Disk
    }
}

/// The device a zram device writes the pages it holds back to, by kernel
/// name (`backing_dev`): none when it writes none back, or its kernel cannot.
/// The error is what the zram device is when the attribute cannot be read or
/// names no device sysfs shows, since the pages could go anywhere.
fn zram_backing<F: Filesystem>(fs: &F, layer: &Layer) -> Result<Option<String>, NodeKind> {
    let attribute = layer.sysfs.join("backing_dev");
    let unread = || NodeKind::Unidentified(attribute.clone());
    match fs.path_exists(&attribute) {
        Ok(false) => return Ok(None),
        Ok(true) => {}
        Err(_) => return Err(unread()),
    }
    let Ok(text) = fs.read_file_content(&attribute) else {
        return Err(unread());
    };
    let path = text.trim_end_matches('\n');
    if path == "none" {
        return Ok(None);
    }
    blockdev::resolve_spec(fs, path)
        .as_deref()
        .and_then(file_name)
        .map(Some)
        .ok_or(NodeKind::Untraced(Untraced::NotFound))
}

/// The disk whose sysfs directory holds `sysfs`, the directory of a device:
/// only a partition's lies in another block device's.
fn disk_holding<F: Filesystem>(fs: &F, sysfs: &Path) -> Option<String> {
    let parent = sysfs.parent()?;
    let name = file_name(parent)?;
    let listed = fs
        .canonicalize(&Path::new(SYS_CLASS_BLOCK).join(&name))
        .ok()?;
    (listed == parent).then_some(name)
}

/// The filesystem that holds `file`, a loop device's backing file, found by
/// the device the loop driver recorded for it (see the module docs); the
/// error is the loop device's node, whose record could not be read.
fn file_holder<F: Filesystem>(
    fs: &F,
    mounts: &[MountEntry],
    file: &Path,
    record: Result<LoopRecord, PathBuf>,
) -> FileHolder {
    let dev = match record {
        Ok(record) => record.device,
        Err(node) => return FileHolder::Unreadable(node),
    };
    let number = device_number(dev);
    if mounts.iter().any(|m| m.dev == number) {
        return FileHolder::Mount(number);
    }
    match crate::hidden_root::mount_holding(mounts, file) {
        Some(mount) if fs.device_id(file).ok() == Some(dev) => FileHolder::Mount(mount.dev.clone()),
        _ => FileHolder::Unplaced,
    }
}

/// A device number as sysfs and the mount table write it, `major:minor`.
fn device_number(dev: u64) -> String {
    format!("{}:{}", rustix::fs::major(dev), rustix::fs::minor(dev))
}

/// The `major:minor` that `spec` names when it is a path
/// `/dev/block/<major>:<minor>` that leads to no block device now: udev links
/// that path to the block device with that number, and the boot finds the
/// device by it once it has, so it names that device whether or not the link
/// is there yet, or leads elsewhere in `/dev`. One whose link leads out of
/// `/dev`, or that cannot be looked up, is left as it is: where it leads
/// cannot be told (see the `paths` module). `.` and doubled `/` in it are read
/// as a lookup reads them.
fn unlinked_number<F: Filesystem>(fs: &F, spec: &str) -> Option<String> {
    let path = Path::new(spec);
    let parts: Vec<_> = path.components().collect();
    let [
        Component::RootDir,
        Component::Normal(dev),
        Component::Normal(block),
        Component::Normal(number),
    ] = parts.as_slice()
    else {
        return None;
    };
    let number = number.to_str()?;
    let (major, minor) = number.split_once(':')?;
    let canonical = format!(
        "{}:{}",
        major.parse::<u32>().ok()?,
        minor.parse::<u32>().ok()?
    );
    if *dev != "dev" || *block != "block" || canonical != number {
        return None;
    }
    matches!(
        blockdev::follow_in_dev(fs, path),
        Ok(_) | Err(blockdev::OutOfDev::Missing)
    )
    .then_some(canonical)
}

fn file_name(path: &Path) -> Option<String> {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
}
