// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::mountinfo::parse_mountinfo;
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::sync::Mutex;

fn dev(text: &str) -> DevNum {
    DevNum::parse(text).unwrap()
}

/// A fake sysfs:
///
/// - `vda` (252:0, virtio): `vda1` (252:1, the ESP), `vda2` (252:2) under the
///   decoy's LUKS `dm-0` (253:0) with its root LV `dm-2` (253:2) on top, and
///   `vda3` (252:3) under the hidden volume's LUKS `dm-1` (253:1), which has a
///   mapping `dm-3` (253:3) of its own on top;
/// - `sda` (8:0), a SCSI disk mounted whole at /srv, with `sg0` (21:0) and a
///   bsg node (247:0) below its hardware;
/// - `nvme0n1` (259:0) with `nvme0n1p1` (259:1) at /home, below the controller
///   `nvme0` (240:0) and its generic node `ng0n1` (241:0);
/// - `vdb` (252:16), a disk the decoy does not mount;
/// - `loop0` (7:0), bound to `backing` in the fake's directory.
struct Fake {
    dir: tempfile::TempDir,
    sys: Sysfs,
}

impl Fake {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let devices = root.join("devices");
        let class = root.join("class/block");
        let by_dev = root.join("dev/block");
        std::fs::create_dir_all(&class).unwrap();
        std::fs::create_dir_all(&by_dev).unwrap();
        let node = |path: &Path, dev: &str| {
            std::fs::create_dir_all(path).unwrap();
            std::fs::write(path.join("dev"), format!("{dev}\n")).unwrap();
            std::fs::write(path.join("ro"), "0\n").unwrap();
        };
        let block = |rel: &str, dev: &str| {
            let d = devices.join(rel);
            node(&d, dev);
            std::os::unix::fs::symlink(&d, by_dev.join(dev)).unwrap();
            let name = Path::new(rel).file_name().unwrap();
            std::os::unix::fs::symlink(&d, class.join(name)).unwrap();
            std::os::unix::fs::symlink(root.join("class/block"), d.join("subsystem")).unwrap();
            journal_inside(root, &name.to_string_lossy(), dev);
            d
        };
        let queue = |d: &Path| {
            std::fs::create_dir_all(d.join("queue")).unwrap();
            std::fs::write(d.join("queue/discard_max_bytes"), "2147450880\n").unwrap();
        };
        let partition = |d: &Path| std::fs::write(d.join("partition"), "1\n").unwrap();
        let link = |from: &Path, kind: &str, to: &Path| {
            std::fs::create_dir_all(from.join(kind)).unwrap();
            let name = to.file_name().unwrap();
            std::os::unix::fs::symlink(to, from.join(kind).join(name)).unwrap();
        };
        // Hardware.
        let virtio = devices.join("pci0/virtio1");
        std::fs::create_dir_all(&virtio).unwrap();
        let vda = block("pci0/virtio1/block/vda", "252:0");
        std::os::unix::fs::symlink(&virtio, vda.join("device")).unwrap();
        queue(&vda);
        let vda1 = block("pci0/virtio1/block/vda/vda1", "252:1");
        let vda2 = block("pci0/virtio1/block/vda/vda2", "252:2");
        let vda3 = block("pci0/virtio1/block/vda/vda3", "252:3");
        for p in [&vda1, &vda2, &vda3] {
            partition(p);
        }
        let scsi = devices.join("pci1/host0/target0:0:0/0:0:0:0");
        std::fs::create_dir_all(scsi.join("scsi_device/0:0:0:0")).unwrap();
        node(&scsi.join("scsi_generic/sg0"), "21:0");
        node(&scsi.join("bsg/0:0:0:0"), "247:0");
        let sda = block("pci1/host0/target0:0:0/0:0:0:0/block/sda", "8:0");
        std::os::unix::fs::symlink(&scsi, sda.join("device")).unwrap();
        queue(&sda);
        let ctrl = devices.join("pci2/nvme/nvme0");
        node(&ctrl, "240:0");
        node(&ctrl.join("ng0n1"), "241:0");
        let nvme = block("pci2/nvme/nvme0/nvme0n1", "259:0");
        std::os::unix::fs::symlink(&ctrl, nvme.join("device")).unwrap();
        queue(&nvme);
        let nvme_p1 = block("pci2/nvme/nvme0/nvme0n1/nvme0n1p1", "259:1");
        partition(&nvme_p1);
        let other = devices.join("pci3/virtio2");
        std::fs::create_dir_all(&other).unwrap();
        let vdb = block("pci3/virtio2/block/vdb", "252:16");
        std::os::unix::fs::symlink(&other, vdb.join("device")).unwrap();
        // Device mapper.
        let dm0 = block("virtual/block/dm-0", "253:0");
        let dm1 = block("virtual/block/dm-1", "253:1");
        let dm2 = block("virtual/block/dm-2", "253:2");
        let dm3 = block("virtual/block/dm-3", "253:3");
        for d in [&dm0, &dm1, &dm2, &dm3] {
            queue(d);
            std::fs::create_dir_all(d.join("dm")).unwrap();
        }
        link(&dm0, "slaves", &vda2);
        link(&vda2, "holders", &dm0);
        link(&dm2, "slaves", &dm0);
        link(&dm0, "holders", &dm2);
        link(&dm1, "slaves", &vda3);
        link(&vda3, "holders", &dm1);
        link(&dm3, "slaves", &dm1);
        link(&dm1, "holders", &dm3);
        // A hidden LV (dm-4) and a swap LV (dm-5) in the decoy's VG on dm-0.
        let dm4 = block("virtual/block/dm-4", "253:4");
        let dm5 = block("virtual/block/dm-5", "253:5");
        queue(&dm4);
        queue(&dm5);
        std::fs::create_dir_all(dm4.join("dm")).unwrap();
        std::fs::create_dir_all(dm5.join("dm")).unwrap();
        link(&dm4, "slaves", &dm0);
        link(&dm0, "holders", &dm4);
        link(&dm5, "slaves", &dm0);
        link(&dm0, "holders", &dm5);
        // An NVMe multipath head (nvme1n1, 259:2) as Linux 6.15 and later
        // show it: its device is its virtual subsystem, which holds the
        // head's generic node (ng1n1, 241:1) and a link to the controller
        // nvme1 (240:1), whose hidden path the head lists under `multipath/`.
        let subsys = devices.join("virtual/nvme-subsystem/nvme-subsys1");
        std::fs::create_dir_all(&subsys).unwrap();
        std::os::unix::fs::symlink(root.join("class/nvme-subsystem"), subsys.join("subsystem"))
            .unwrap();
        let head = block("virtual/nvme-subsystem/nvme-subsys1/nvme1n1", "259:2");
        std::os::unix::fs::symlink(&subsys, head.join("device")).unwrap();
        node(&subsys.join("ng1n1"), "241:1");
        let ctrl1 = devices.join("pci4/nvme/nvme1");
        node(&ctrl1, "240:1");
        std::os::unix::fs::symlink(&ctrl1, subsys.join("nvme1")).unwrap();
        let path = ctrl1.join("nvme1c1n1");
        std::fs::create_dir_all(&path).unwrap();
        std::os::unix::fs::symlink(root.join("class/block"), path.join("subsystem")).unwrap();
        std::os::unix::fs::symlink(&ctrl1, path.join("device")).unwrap();
        link(&head, "multipath", &path);
        // A btrfs over vdd and vde, two disks the decoy table mounts nowhere.
        let other2 = devices.join("pci5/virtio3");
        std::fs::create_dir_all(&other2).unwrap();
        let vdd = block("pci5/virtio3/block/vdd", "252:48");
        std::os::unix::fs::symlink(&other2, vdd.join("device")).unwrap();
        let other3 = devices.join("pci6/virtio4");
        std::fs::create_dir_all(&other3).unwrap();
        let vde = block("pci6/virtio4/block/vde", "252:64");
        std::os::unix::fs::symlink(&other3, vde.join("device")).unwrap();
        let btrfs = root.join("fs/btrfs/0aa6e2f4/devices");
        std::fs::create_dir_all(&btrfs).unwrap();
        std::os::unix::fs::symlink(&vdd, btrfs.join("vdd")).unwrap();
        std::os::unix::fs::symlink(&vde, btrfs.join("vde")).unwrap();
        // A loop device.
        let loop0 = block("virtual/block/loop0", "7:0");
        std::fs::create_dir_all(loop0.join("loop")).unwrap();
        // Bound read-only, so that the checks pass it wherever the fake is.
        std::fs::write(loop0.join("ro"), "1\n").unwrap();
        std::fs::write(root.join("backing"), "").unwrap();
        std::fs::write(
            loop0.join("loop/backing_file"),
            format!("{}\n", root.join("backing").display()),
        )
        .unwrap();
        let sys = Sysfs {
            root: root.to_path_buf(),
        };
        Fake { dir, sys }
    }

    fn backing_dev(&self) -> String {
        let meta = std::fs::metadata(self.dir.path().join("backing")).unwrap();
        DevNum::from_raw(meta.dev()).text()
    }
}

/// An ext4 on the device `name` (`dev`) whose journal is inside it, as ext4
/// and jbd2 show it: its `journal_task` and that thread's name.
fn journal_inside(root: &Path, name: &str, dev_text: &str) {
    journal_named(root, name, dev_text, &format!("{name}-8"));
}

/// An ext4 on the device `name` whose journal jbd2 calls `journal`.
fn journal_named(root: &Path, name: &str, dev_text: &str, journal: &str) {
    let d = dev(dev_text);
    let pid = 100_000 + d.major * 1000 + d.minor;
    let fs = root.join("fs/ext4").join(name);
    std::fs::create_dir_all(&fs).unwrap();
    std::fs::write(fs.join("journal_task"), format!("{pid}\n")).unwrap();
    let proc = root.join("proc").join(pid.to_string());
    std::fs::create_dir_all(&proc).unwrap();
    std::fs::write(proc.join("comm"), format!("jbd2/{journal}\n")).unwrap();
}

/// Add a stacked device `name` (`dev_text`) on `below` to the fake, its
/// driver's directory `marker` (`dm`, `md`, `bcache`) in its sysfs entry.
fn add_stacked(fake: &Fake, name: &str, dev_text: &str, below: &str, marker: &str) {
    let root = fake.sys.root.clone();
    let d = root.join("devices/virtual/block").join(name);
    std::fs::create_dir_all(d.join("slaves")).unwrap();
    std::fs::create_dir_all(d.join(marker)).unwrap();
    std::fs::write(d.join("dev"), format!("{dev_text}\n")).unwrap();
    std::fs::write(d.join("ro"), "0\n").unwrap();
    std::os::unix::fs::symlink(&d, root.join("dev/block").join(dev_text)).unwrap();
    std::os::unix::fs::symlink(&d, root.join("class/block").join(name)).unwrap();
    let b = std::fs::canonicalize(root.join("class/block").join(below)).unwrap();
    std::os::unix::fs::symlink(&b, d.join("slaves").join(below)).unwrap();
    std::fs::create_dir_all(b.join("holders")).unwrap();
    std::os::unix::fs::symlink(&d, b.join("holders").join(name)).unwrap();
    journal_inside(&root, name, dev_text);
}

/// The decoy's table at entry: the root LV, the ESP, /srv on the SCSI disk,
/// /home on the NVMe partition, the hidden volume at /mnt/data (on dm-1, or
/// another device when given), efivarfs and a tmpfs.
fn decoy_table(hidden: &str) -> Vec<MountEntry> {
    parse_mountinfo(&format!(
        "1 0 253:2 / / rw,relatime - ext4 /nonexistent/mapper/root rw\n\
         2 1 252:1 / /boot rw,relatime - vfat /nonexistent/vda1 rw,fmask=0077\n\
         3 1 8:0 / /srv rw - ext4 /nonexistent/sda rw\n\
         4 1 259:1 / /home rw - btrfs /nonexistent/nvme0n1p1 rw,subvol=/home\n\
         5 1 {hidden} / /mnt/data rw - ext4 /nonexistent/mapper/data rw\n\
         6 1 0:30 / /sys/firmware/efi/efivars rw - efivarfs efivarfs rw\n\
         7 1 0:31 / /tmp rw - tmpfs tmpfs rw\n"
    ))
}

#[test]
fn the_entry_records_the_disks_the_decoy_mounts_and_keeps_the_hidden_volume() {
    let fake = Fake::new();
    let spec = spec(
        &decoy_table("253:1"),
        &[],
        Path::new("/"),
        Path::new("/mnt/data"),
        &fake.sys,
    );
    assert_eq!(
        spec.disks,
        vec![dev("8:0"), dev("252:0"), dev("259:0")],
        "the root's and the ESP's disk, the SCSI disk, the NVMe disk; not vdb"
    );
    assert_eq!(spec.kept_devices, vec![dev("253:1")]);
    assert_eq!(spec.kept_superblocks, vec!["253:1".to_string()]);
    assert!(spec.shared_superblocks.is_empty());
}

#[test]
fn at_the_switch_every_partition_and_decoy_mapping_is_fenced_but_the_hidden_volume() {
    let fake = Fake::new();
    let mounts = decoy_table("253:1");
    let spec = spec(
        &mounts,
        &[],
        Path::new("/"),
        Path::new("/mnt/data"),
        &fake.sys,
    );
    let targets = targets(&spec, &mounts, &fake.sys);
    let fenced: Vec<String> = targets.rules.block.iter().map(|d| d.text()).collect();
    for want in [
        "252:0", "252:1", "252:2", "252:3", "253:0", "253:2", "253:4", "253:5", "8:0", "259:0",
        "259:1",
    ] {
        assert!(fenced.contains(&want.to_string()), "{want}: {fenced:?}");
    }
    // The hidden volume's top device and what is stacked on it; disks the
    // decoy does not mount; the loop device.
    for kept in ["253:1", "253:3", "252:16", "7:0"] {
        assert!(!fenced.contains(&kept.to_string()), "{kept}: {fenced:?}");
    }
    assert_eq!(targets.devices.len(), targets.rules.block.len());
    let vda = targets
        .devices
        .iter()
        .find(|d| d.dev == dev("252:0"))
        .unwrap();
    assert_eq!(vda.node, PathBuf::from("/dev/vda"));
    assert_eq!(
        targets.rules.chars,
        vec![dev("21:0"), dev("240:0"), dev("241:0"), dev("247:0")]
    );
    assert!(targets.rules.sg);
    let queues: Vec<String> = targets
        .queues
        .iter()
        .map(|q| {
            q.strip_prefix(&fake.sys.root)
                .unwrap()
                .display()
                .to_string()
        })
        .collect();
    assert_eq!(queues.len(), 7, "{queues:?}");
    assert!(queues.iter().all(|q| !q.contains("vda1")), "{queues:?}");
    let sbs: Vec<(&str, bool)> = targets
        .superblocks
        .iter()
        .map(|sb| (sb.sb_dev.as_str(), sb.device.is_some()))
        .collect();
    assert_eq!(
        sbs,
        vec![
            ("253:2", true),
            ("252:1", true),
            ("8:0", true),
            ("259:1", true),
            ("0:30", false)
        ]
    );
}

/// The decoy on LUKS with LVM (root LV dm-2, swap LV dm-5 on the LUKS dm-0),
/// and the hidden volume an LV of the same VG (dm-4) at /mnt/data.
fn hidden_lv_table() -> Vec<MountEntry> {
    parse_mountinfo(
        "1 0 253:2 / / rw - ext4 /nonexistent/mapper/root rw\n\
         2 1 252:1 / /boot rw - vfat /nonexistent/vda1 rw\n\
         3 1 253:4 / /mnt/data rw - ext4 /nonexistent/mapper/hidden rw\n",
    )
}

#[test]
fn a_hidden_lv_in_the_decoy_s_vg_leaves_the_decoy_s_luks_and_lvs_fenced() {
    let fake = Fake::new();
    let mounts = hidden_lv_table();
    let spec = spec(
        &mounts,
        &[],
        Path::new("/"),
        Path::new("/mnt/data"),
        &fake.sys,
    );
    assert_eq!(
        spec.kept_devices,
        vec![dev("253:4")],
        "only the hidden LV itself"
    );
    assert!(spec.shared_superblocks.is_empty());
    let targets = targets(&spec, &mounts, &fake.sys);
    let fenced: Vec<String> = targets.rules.block.iter().map(|d| d.text()).collect();
    for want in ["252:2", "253:0", "253:2", "253:5"] {
        assert!(fenced.contains(&want.to_string()), "{want}: {fenced:?}");
    }
    assert!(!fenced.contains(&"253:4".to_string()), "{fenced:?}");
    // The decoy root LV's superblock goes read-only, the hidden LV's does not.
    let sbs: Vec<&str> = targets
        .superblocks
        .iter()
        .map(|sb| sb.sb_dev.as_str())
        .collect();
    assert!(sbs.contains(&"253:2") && !sbs.contains(&"253:4"), "{sbs:?}");
    // A swap LV of the decoy's VG that is on refuses the fence.
    let kernel = Mock::default();
    kernel.state.lock().unwrap().swaps = vec![Swap::Device(dev("253:5"))];
    let error = apply(&targets, &kernel, Path::new("/s")).unwrap_err();
    assert_eq!(error.step, "swap");
}

#[test]
fn a_hidden_root_that_shares_a_decoy_filesystem_is_refused_at_activation() {
    let fake = Fake::new();
    // A folder (or btrfs subvolume) of the decoy root on its LUKS.
    let folder = parse_mountinfo(
        "1 0 253:2 / / rw - ext4 /nonexistent/mapper/root rw\n\
         2 1 252:1 / /boot rw - vfat /nonexistent/vda1 rw\n",
    );
    let folder_spec = spec(
        &folder,
        &[],
        Path::new("/"),
        Path::new("/nonexistent/folder"),
        &fake.sys,
    );
    assert!(
        folder_spec.kept_devices.is_empty(),
        "{:?}",
        folder_spec.kept_devices
    );
    assert_eq!(folder_spec.shared_superblocks, vec!["253:2".to_string()]);
    let fenced = targets(&folder_spec, &folder, &fake.sys);
    assert!(fenced.rules.block.contains(&dev("253:0")));
    assert!(fenced.rules.block.contains(&dev("253:2")));
    let error = check(folder_spec.clone(), &folder, &fake.sys, &Mock::default()).unwrap_err();
    assert!(
        error.contains("shares a filesystem with the decoy"),
        "{error}"
    );
    let runtime = tempfile::tempdir().unwrap();
    let at_switch = put_up(
        &folder_spec,
        &folder,
        &fake.sys,
        &Mock::default(),
        runtime.path(),
    );
    // Its own refusal, not the one of a hidden filesystem straight on a
    // decoy disk, which this layout meets later under the same step.
    assert_eq!(
        at_switch.unwrap_err(),
        FenceError {
            step: "hidden storage",
            detail: "the hidden root shares a filesystem with the decoy".to_string(),
        }
    );

    // A container file on a decoy filesystem, through a loop device.
    let backing = fake.backing_dev();
    let container = parse_mountinfo(&format!(
        "1 0 253:2 / / rw - ext4 /nonexistent/mapper/root rw\n\
         2 1 {backing} / /srv rw - ext4 /nonexistent/srv rw\n\
         3 1 7:0 / /mnt/data rw - ext4 /nonexistent/loop0 rw\n"
    ));
    let container_spec = spec(
        &container,
        &[],
        Path::new("/"),
        Path::new("/mnt/data"),
        &fake.sys,
    );
    assert_eq!(container_spec.kept_devices, vec![dev("7:0")]);
    // The fake's backing file lies where the test runs: on a disk, the decoy
    // mount of that filesystem is shared and refused; on a RAM filesystem
    // (tmpfs, as the distro suites keep the hidden root's file), which shows
    // no device, it is not the decoy's storage.
    if dev(&backing).major == 0 {
        assert!(container_spec.shared_superblocks.is_empty());
    } else {
        assert_eq!(container_spec.shared_superblocks, vec![backing]);
        let error = check(container_spec, &container, &fake.sys, &Mock::default()).unwrap_err();
        assert!(error.contains("container file"), "{error}");
    }
}

#[test]
fn only_mounts_below_the_decoy_root_count() {
    let fake = Fake::new();
    let spec = spec(
        &decoy_table("253:1"),
        &[],
        Path::new("/srv"),
        Path::new("/mnt/data"),
        &fake.sys,
    );
    assert_eq!(spec.disks, vec![dev("8:0")]);
}

#[test]
fn a_swap_partition_makes_its_disk_a_decoy_disk() {
    let fake = Fake::new();
    let spec = spec(
        &decoy_table("253:1"),
        &[Swap::Device(dev("252:16")), Swap::File("253:2".into())],
        Path::new("/"),
        Path::new("/mnt/data"),
        &fake.sys,
    );
    assert!(spec.disks.contains(&dev("252:16")), "{:?}", spec.disks);
}

#[test]
fn every_device_of_a_multi_device_btrfs_is_a_decoy_disk() {
    let fake = Fake::new();
    let sys = &fake.sys;
    assert_eq!(
        sys.btrfs_devices(dev("252:48")),
        vec![dev("252:48"), dev("252:64")]
    );
    assert_eq!(sys.btrfs_devices(dev("252:16")), vec![dev("252:16")]);
    // A btrfs mount shows an anonymous device; its source names one member.
    let mounts = parse_mountinfo(
        "1 0 253:2 / / rw - ext4 /nonexistent/mapper/root rw\n\
         2 1 0:44 / /data rw - btrfs /nonexistent/vdd rw\n",
    );
    let spec = spec(&mounts, &[], Path::new("/"), Path::new("/mnt/data"), sys);
    // Both members are decoy disks, though the mount names one.
    for disk in ["252:48", "252:64"] {
        assert!(spec.disks.contains(&dev(disk)), "{disk}: {:?}", spec.disks);
    }
}

#[test]
fn an_nvme_multipath_head_is_a_disk_and_its_controllers_are_denied() {
    let fake = Fake::new();
    let mounts = parse_mountinfo("1 0 259:2 / / rw - ext4 /nonexistent/nvme1n1 rw\n");
    let spec = spec(
        &mounts,
        &[],
        Path::new("/"),
        Path::new("/mnt/data"),
        &fake.sys,
    );
    assert_eq!(spec.disks, vec![dev("259:2")]);
    let targets = targets(&spec, &mounts, &fake.sys);
    assert_eq!(targets.rules.chars, vec![dev("240:1"), dev("241:1")]);
}

#[test]
fn an_nvme_multipath_head_before_linux_6_15_has_its_controllers_denied_too() {
    // Linux 6.8 and 6.12 list no paths under a head's `multipath/`: only the
    // subsystem's link by name leads to the controller (nvme2, 240:2). A
    // link of another name there is not followed.
    let fake = Fake::new();
    let root = fake.sys.root.clone();
    let link = |to: &Path, at: &Path| std::os::unix::fs::symlink(to, at).unwrap();
    let node = |at: &Path, dev: &str| {
        std::fs::create_dir_all(at).unwrap();
        std::fs::write(at.join("dev"), format!("{dev}\n")).unwrap();
    };
    let subsys = root.join("devices/virtual/nvme-subsystem/nvme-subsys2");
    std::fs::create_dir_all(&subsys).unwrap();
    link(
        &root.join("class/nvme-subsystem"),
        &subsys.join("subsystem"),
    );
    let head = subsys.join("nvme2n1");
    node(&head, "259:4");
    std::fs::write(head.join("ro"), "0\n").unwrap();
    link(&head, &root.join("dev/block/259:4"));
    link(&head, &root.join("class/block/nvme2n1"));
    link(&root.join("class/block"), &head.join("subsystem"));
    link(&subsys, &head.join("device"));
    journal_inside(&root, "nvme2n1", "259:4");
    node(&subsys.join("ng2n1"), "241:2");
    let ctrl = root.join("devices/pci7/nvme/nvme2");
    node(&ctrl, "240:2");
    std::fs::create_dir_all(ctrl.join("nvme2c2n1")).unwrap();
    link(&root.join("class/block"), &ctrl.join("nvme2c2n1/subsystem"));
    link(&ctrl, &subsys.join("nvme2"));
    let other = root.join("devices/virtual/misc/other");
    node(&other, "10:200");
    link(&other, &subsys.join("nvme-fabrics"));
    let mounts = parse_mountinfo("1 0 259:4 / / rw - ext4 /nonexistent/nvme2n1 rw\n");
    let spec = spec_of(&fake, &mounts);
    assert_eq!(spec.disks, vec![dev("259:4")]);
    let targets = targets(&spec, &mounts, &fake.sys);
    assert_eq!(targets.rules.chars, vec![dev("240:2"), dev("241:2")]);
}

#[test]
fn an_option_that_names_no_block_device_names_no_decoy_disk() {
    // /dev/null is no block device, and sysfs knows no disk of its name: the
    // option names nothing. The disk an XFS log device is on counts as a
    // decoy disk in the_devices_an_xfs_or_btrfs_names_and_an_ext4_s_own_journal_are_decoy_disks.
    let mount = parse_mountinfo("1 0 8:2 / / rw - xfs /nonexistent/x rw,logdev=/dev/null\n");
    assert!(
        option_devices(
            &mount[0],
            &Sysfs {
                root: "/nonexistent".into()
            }
        )
        .is_empty()
    );
}

// ---------------------------------------------------------------------------

/// A kernel that keeps its state in memory and logs every change.
#[derive(Debug, Default)]
struct Mock {
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    sb_ro: BTreeMap<String, bool>,
    dev_ro: BTreeMap<DevNum, bool>,
    discard: BTreeMap<PathBuf, u64>,
    program: Option<u32>,
    log: Vec<String>,
    fail: Option<String>,
    swaps: Vec<Swap>,
    /// A superblock that stays read-write whatever it is told.
    stuck: Option<String>,
    /// The kernel's crash store as it reads now.
    crash: crash_store::Facts,
    /// A crash store the mute does not take.
    crash_stuck: bool,
    /// The rules the probe loaded.
    probed: Option<Rules>,
    /// The device-mapper tables by device; one not listed is `linear`.
    dm_tables: BTreeMap<DevNum, Vec<String>>,
    /// A device-mapper device whose table cannot be read.
    dm_unreadable: Option<DevNum>,
}

impl Mock {
    fn failing(at: &str) -> Self {
        let mock = Mock::default();
        mock.state.lock().unwrap().fail = Some(at.to_string());
        mock
    }

    fn check(&self, what: String) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        if state.fail.as_deref() == Some(what.as_str()) {
            return Err(io::Error::from_raw_os_error(libc::EBUSY));
        }
        state.log.push(what);
        Ok(())
    }

    fn log(&self) -> Vec<String> {
        self.state.lock().unwrap().log.clone()
    }
}

impl FenceKernel for Mock {
    fn sync(&self) {
        self.state.lock().unwrap().log.push("sync".into());
    }
    fn swaps(&self) -> Vec<Swap> {
        self.state.lock().unwrap().swaps.clone()
    }
    fn reconfigure(&self, sb: &Superblock, _: &Path) -> io::Result<()> {
        self.check(format!("ro {}", sb.sb_dev))?;
        let mut state = self.state.lock().unwrap();
        if state.stuck.as_deref() != Some(sb.sb_dev.as_str()) {
            state.sb_ro.insert(sb.sb_dev.clone(), true);
        }
        Ok(())
    }
    fn superblock_read_only(&self, sb: &Superblock) -> Option<bool> {
        Some(
            *self
                .state
                .lock()
                .unwrap()
                .sb_ro
                .get(&sb.sb_dev)
                .unwrap_or(&false),
        )
    }
    fn device_read_only(&self, device: &Device) -> bool {
        *self
            .state
            .lock()
            .unwrap()
            .dev_ro
            .get(&device.dev)
            .unwrap_or(&false)
    }
    fn set_read_only(&self, device: &Device) -> io::Result<()> {
        self.check(format!("setro {}", device.dev.text()))?;
        self.state.lock().unwrap().dev_ro.insert(device.dev, true);
        Ok(())
    }
    fn discard_max(&self, queue: &Path) -> io::Result<u64> {
        Ok(*self
            .state
            .lock()
            .unwrap()
            .discard
            .get(queue)
            .unwrap_or(&512))
    }
    fn discard_off(&self, queue: &Path) -> io::Result<()> {
        self.check(format!("discard off {}", queue.display()))?;
        self.state.lock().unwrap().discard.insert(queue.into(), 0);
        Ok(())
    }
    fn attach(&self, rules: &Rules) -> io::Result<()> {
        self.check(format!("attach {}", rules.block.len()))?;
        self.state.lock().unwrap().program = Some(7);
        Ok(())
    }
    fn crash_store(&self) -> io::Result<crash_store::Facts> {
        Ok(self.state.lock().unwrap().crash.clone())
    }
    fn mute_crash_store(&self) -> io::Result<crash_store::Facts> {
        self.check("mute crash store".into())?;
        let mut state = self.state.lock().unwrap();
        if !state.crash_stuck && state.crash.backend.is_some() {
            state.crash.kmsg_bytes = Some("0".into());
            if state.crash.efi_disable.is_some() {
                state.crash.efi_disable = Some("Y".into());
            }
        }
        Ok(state.crash.clone())
    }
    fn dm_targets(&self, dev: DevNum) -> io::Result<Vec<String>> {
        let state = self.state.lock().unwrap();
        if state.dm_unreadable == Some(dev) {
            return Err(io::Error::from_raw_os_error(libc::ENXIO));
        }
        Ok(state
            .dm_tables
            .get(&dev)
            .cloned()
            .unwrap_or_else(|| vec!["linear".to_string()]))
    }
    fn probe(&self, rules: &Rules) -> io::Result<()> {
        self.check("probe".into())?;
        self.state.lock().unwrap().probed = Some(rules.clone());
        Ok(())
    }
}

fn sample_targets() -> Targets {
    let device = |d: &str, n: &str| Device {
        dev: dev(d),
        node: PathBuf::from(n),
    };
    Targets {
        superblocks: vec![
            Superblock {
                sb_dev: "252:2".into(),
                fstype: "ext4".into(),
                device: Some(device("252:2", "/dev/vda2")),
                read_write: true,
            },
            Superblock {
                sb_dev: "252:1".into(),
                fstype: "vfat".into(),
                device: Some(device("252:1", "/dev/vda1")),
                read_write: false,
            },
            Superblock {
                sb_dev: "0:30".into(),
                fstype: "efivarfs".into(),
                device: None,
                read_write: true,
            },
        ],
        devices: vec![
            device("252:0", "/dev/vda"),
            device("252:1", "/dev/vda1"),
            device("252:2", "/dev/vda2"),
        ],
        queues: vec![PathBuf::from("/q/vda"), PathBuf::from("/q/dm-0")],
        rules: Rules {
            block: vec![dev("252:0"), dev("252:1"), dev("252:2")],
            chars: Vec::new(),
            sg: false,
        },
    }
}

#[test]
fn the_fence_goes_up_filesystems_first_and_the_program_last() {
    let kernel = Mock::default();
    kernel
        .state
        .lock()
        .unwrap()
        .dev_ro
        .insert(dev("252:1"), true);
    kernel
        .state
        .lock()
        .unwrap()
        .discard
        .insert(PathBuf::from("/q/dm-0"), 0);
    apply(&sample_targets(), &kernel, Path::new("/scratch")).unwrap();
    assert_eq!(
        kernel.log(),
        vec![
            "sync",
            "ro 252:2",
            "ro 0:30",
            "mute crash store",
            "setro 252:0",
            "setro 252:2",
            "discard off /q/vda",
            "attach 3",
        ]
    );
}

#[test]
fn a_step_that_fails_stops_the_fence_there_and_undoes_nothing() {
    for (step, done) in [
        ("ro 252:2", 1),
        ("ro 0:30", 2),
        ("mute crash store", 3),
        ("setro 252:0", 4),
        ("setro 252:2", 6),
        ("discard off /q/vda", 7),
        ("attach 3", 9),
    ] {
        let kernel = Mock::failing(step);
        let error = apply(&sample_targets(), &kernel, Path::new("/s")).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("the decoy disk could not be made read-only")
        );
        // What went up stays up for the power-off: nothing is taken down.
        assert_eq!(kernel.log().len(), done, "{step}: {:?}", kernel.log());
        assert!(kernel.state.lock().unwrap().program.is_none(), "{step}");
    }
}

#[test]
fn a_filesystem_that_stays_read_write_refuses_the_fence() {
    let kernel = Mock::default();
    kernel.state.lock().unwrap().stuck = Some("252:2".into());
    let error = apply(&sample_targets(), &kernel, Path::new("/s")).unwrap_err();
    assert_eq!(error.step, "read-only filesystem");
    assert!(error.detail.contains("still reads read-write"), "{error}");
    assert!(!kernel.log().iter().any(|l| l.starts_with("setro")));
}

#[test]
fn a_busy_filesystem_says_what_to_do() {
    let kernel = Mock::failing("ro 252:2");
    let error = apply(&sample_targets(), &kernel, Path::new("/s")).unwrap_err();
    assert!(
        error.detail.contains("reboot the decoy and activate again"),
        "{error}"
    );
}

#[test]
fn swap_on_the_decoy_disk_refuses_the_fence_before_anything_changes() {
    for swap in [Swap::Device(dev("252:2")), Swap::File("252:2".into())] {
        let kernel = Mock::default();
        kernel.state.lock().unwrap().swaps = vec![Swap::Device(dev("251:0")), swap];
        let error = apply(&sample_targets(), &kernel, Path::new("/s")).unwrap_err();
        assert_eq!(error.step, "swap");
        assert_eq!(kernel.log(), vec!["sync"]);
    }
    let kernel = Mock::default();
    kernel.state.lock().unwrap().swaps = vec![Swap::Device(dev("251:0")), Swap::File("0:5".into())];
    assert!(apply(&sample_targets(), &kernel, Path::new("/s")).is_ok());
}

#[test]
fn a_superblock_no_mount_shows_counts_as_done_once_reconfigured() {
    #[derive(Debug, Default)]
    struct Unseen(Mock);
    impl FenceKernel for Unseen {
        fn sync(&self) {}
        fn swaps(&self) -> Vec<Swap> {
            Vec::new()
        }
        fn reconfigure(&self, sb: &Superblock, at: &Path) -> io::Result<()> {
            self.0.reconfigure(sb, at)
        }
        fn superblock_read_only(&self, _: &Superblock) -> Option<bool> {
            None
        }
        fn device_read_only(&self, d: &Device) -> bool {
            self.0.device_read_only(d)
        }
        fn set_read_only(&self, d: &Device) -> io::Result<()> {
            self.0.set_read_only(d)
        }
        fn discard_max(&self, q: &Path) -> io::Result<u64> {
            self.0.discard_max(q)
        }
        fn discard_off(&self, q: &Path) -> io::Result<()> {
            self.0.discard_off(q)
        }
        fn attach(&self, r: &Rules) -> io::Result<()> {
            self.0.attach(r)
        }
        fn crash_store(&self) -> io::Result<crash_store::Facts> {
            Ok(crash_store::Facts::default())
        }
        fn mute_crash_store(&self) -> io::Result<crash_store::Facts> {
            Ok(crash_store::Facts::default())
        }
        fn dm_targets(&self, dev: DevNum) -> io::Result<Vec<String>> {
            self.0.dm_targets(dev)
        }
        fn probe(&self, _: &Rules) -> io::Result<()> {
            Ok(())
        }
    }
    let kernel = Unseen::default();
    assert!(apply(&sample_targets(), &kernel, Path::new("/s")).is_ok());
}

/// pstore with `backend` registered, not muted yet.
fn store(backend: &str) -> crash_store::Facts {
    crash_store::Facts {
        kmsg_bytes: Some("10240\n".into()),
        backend: Some(format!("{backend}\n")),
        console_size: None,
        efi_disable: None,
        erst_open: false,
        ipmi_panic_op: None,
        mtdoops_dev: None,
        hyperv: false,
    }
}

#[test]
fn the_crash_store_is_muted_before_the_devices() {
    let kernel = Mock::default();
    kernel.state.lock().unwrap().crash = crash_store::Facts {
        efi_disable: Some("N\n".into()),
        ..store("efi_pstore")
    };
    apply(&sample_targets(), &kernel, Path::new("/s")).unwrap();
    let muted = kernel.state.lock().unwrap().crash.clone();
    assert_eq!(muted.kmsg_bytes.as_deref(), Some("0"));
    assert_eq!(muted.efi_disable.as_deref(), Some("Y"));
    let log = kernel.log();
    let mute = log.iter().position(|l| l == "mute crash store").unwrap();
    let setro = log.iter().position(|l| l.starts_with("setro")).unwrap();
    assert!(mute < setro, "{log:?}");
}

#[test]
fn a_ramoops_console_or_a_store_the_mute_cannot_reach_refuses_the_fence() {
    // Muted, ramoops keeps no dump; a console region of it, which a warm
    // reboot keeps, and every other backend refuse.
    let kernel = Mock::default();
    kernel.state.lock().unwrap().crash = crash_store::Facts {
        console_size: Some("0\n".into()),
        ..store("ramoops")
    };
    assert!(apply(&sample_targets(), &kernel, Path::new("/s")).is_ok());

    let console = crash_store::Facts {
        console_size: Some("65536\n".into()),
        ..store("ramoops")
    };
    for (facts, named) in [
        (console, "ramoops"),
        (store("erst"), "erst"),
        (store("pstore_blk"), "pstore_blk"),
        (store("mtdoops"), "mtdoops"),
    ] {
        let kernel = Mock::default();
        kernel.state.lock().unwrap().crash = facts;
        let error = apply(&sample_targets(), &kernel, Path::new("/s")).unwrap_err();
        assert_eq!(error.step, "crash log");
        assert!(error.detail.contains(named), "{error}");
        assert!(kernel.state.lock().unwrap().program.is_none());
    }
}

#[test]
fn an_erst_store_is_refused_for_its_machine_check_records_with_the_way_out() {
    // The mute silences pstore's dumps into ERST, as into the EFI backend;
    // what it cannot reach is the record the kernel writes there itself on a
    // fatal machine check. Activation and the switch both say so, and how to
    // boot the decoy without ERST; another backend keeps its own reason.
    let fake = Fake::new();
    let mounts = decoy_table("253:1");
    let spec = spec_of(&fake, &mounts);
    for (backend, way_out) in [("erst", true), ("pstore_blk", false)] {
        let kernel = Mock::default();
        kernel.state.lock().unwrap().crash = store(backend);
        let refused = check(spec.clone(), &mounts, &fake.sys, &kernel).unwrap_err();
        let error = apply(&sample_targets(), &kernel, Path::new("/s")).unwrap_err();
        for text in [refused, error.detail] {
            assert_eq!(text.contains("machine check"), way_out, "{text}");
            assert_eq!(text.contains("erst_disable"), way_out, "{text}");
            assert!(
                text.contains(if way_out { "ERST" } else { backend }),
                "{text}"
            );
        }
    }
}

#[test]
fn a_crash_store_the_mute_does_not_take_refuses_the_fence() {
    let kernel = Mock::default();
    {
        let mut state = kernel.state.lock().unwrap();
        state.crash = store("efi_pstore");
        state.crash_stuck = true;
    }
    let error = apply(&sample_targets(), &kernel, Path::new("/s")).unwrap_err();
    assert_eq!(error.step, "crash log");
    assert!(error.detail.contains("kmsg_bytes"), "{error}");
    assert!(kernel.state.lock().unwrap().program.is_none());
}

#[test]
fn the_switch_refuses_a_fence_with_no_decoy_disk() {
    let fake = Fake::new();
    let runtime = tempfile::tempdir().unwrap();
    let error = put_up(
        &FenceSpec::default(),
        &[],
        &fake.sys,
        &Mock::default(),
        runtime.path(),
    )
    .unwrap_err();
    assert_eq!(error.step, "decoy disks");
}

#[test]
fn the_switch_puts_the_fence_up_over_the_whole_decoy() {
    let fake = Fake::new();
    let mounts = decoy_table("253:1");
    let spec = spec(
        &mounts,
        &[],
        Path::new("/"),
        Path::new("/mnt/data"),
        &fake.sys,
    );
    let runtime = tempfile::tempdir().unwrap();
    let kernel = Mock::default();
    put_up(&spec, &mounts, &fake.sys, &kernel, runtime.path()).unwrap();
    let state = kernel.state.lock().unwrap();
    assert_eq!(state.sb_ro.len(), 5);
    assert_eq!(state.dev_ro.len(), 11);
    assert_eq!(state.program, Some(7));
}

#[test]
fn the_spec_reads_back_from_a_plan_written_without_its_newer_fields() {
    let spec: FenceSpec = serde_json::from_str(r#"{"disks":[{"major":8,"minor":0}]}"#).unwrap();
    assert_eq!(spec.disks, vec![dev("8:0")]);
    assert!(spec.kept_devices.is_empty() && spec.shared_superblocks.is_empty());
}

#[test]
fn activation_refuses_what_the_fence_cannot_cover_and_probes_the_real_program() {
    let fake = Fake::new();
    let mounts = decoy_table("253:1");
    let spec = spec(
        &mounts,
        &[],
        Path::new("/"),
        Path::new("/mnt/data"),
        &fake.sys,
    );
    let kernel = Mock::default();
    assert_eq!(
        check(spec.clone(), &mounts, &fake.sys, &kernel),
        Ok(spec.clone())
    );
    // The probe loads the program the switch would attach, not an empty one.
    let probed = kernel.state.lock().unwrap().probed.clone().unwrap();
    assert_eq!(probed, targets(&spec, &mounts, &fake.sys).rules);

    let none = check(FenceSpec::default(), &mounts, &fake.sys, &Mock::default()).unwrap_err();
    assert!(none.contains("no disk the decoy mounts"), "{none}");
    let denied = check(spec.clone(), &mounts, &fake.sys, &Mock::failing("probe")).unwrap_err();
    assert!(
        denied.contains("does not load the device program"),
        "{denied}"
    );
    let console = crash_store::Facts {
        console_size: Some("4096\n".into()),
        ..store("ramoops")
    };
    for (facts, named) in [
        (store("erst"), "erst"),
        (store("pstore_blk"), "pstore_blk"),
        (console, "ramoops"),
    ] {
        let kernel = Mock::default();
        kernel.state.lock().unwrap().crash = facts;
        let refused = check(spec.clone(), &mounts, &fake.sys, &kernel).unwrap_err();
        assert!(refused.contains(named), "{refused}");
        // The check reads the store; only the switch mutes it.
        assert!(!kernel.log().contains(&"mute crash store".to_string()));
    }
    // An EFI backend, built in or a module, on any kernel: the mute silences
    // it at the switch, so the check lets it pass unmuted.
    let kernel = Mock::default();
    kernel.state.lock().unwrap().crash = crash_store::Facts {
        efi_disable: Some("N\n".into()),
        ..store("efi_pstore")
    };
    assert!(
        check(spec, &mounts, &fake.sys, &kernel).is_ok(),
        "an EFI backend passes"
    );
    assert_eq!(
        kernel.state.lock().unwrap().crash.kmsg_bytes.as_deref(),
        Some("10240\n"),
        "the check mutes nothing"
    );
}

#[test]
fn the_firmware_s_own_nodes_are_denied_where_they_exist() {
    let fake = Fake::new();
    let misc = fake.sys.root.join("class/misc/efi_test");
    std::fs::create_dir_all(&misc).unwrap();
    std::fs::write(misc.join("dev"), "10:120\n").unwrap();
    let mounts = decoy_table("253:1");
    let spec = spec(
        &mounts,
        &[],
        Path::new("/"),
        Path::new("/mnt/data"),
        &fake.sys,
    );
    let targets = targets(&spec, &mounts, &fake.sys);
    assert!(
        targets.rules.chars.contains(&dev("10:120")),
        "{:?}",
        targets.rules.chars
    );
}

/// The decoy root on `top` over the decoy's partitions, with the hidden
/// volume on dm-1 at /mnt/data.
fn root_on(top: &str, source: &str) -> Vec<MountEntry> {
    parse_mountinfo(&format!(
        "1 0 {top} / / rw - ext4 /nonexistent/{source} rw\n\
         2 1 252:1 / /boot rw - vfat /nonexistent/vda1 rw\n\
         3 1 253:1 / /mnt/data rw - ext4 /nonexistent/mapper/data rw\n"
    ))
}

/// Check, and put up at the switch, the fence of `mounts` on `kernel`: the
/// refusals of both, or `None` for each that passes.
fn refusals(fake: &Fake, mounts: &[MountEntry], kernel: &Mock) -> (Option<String>, Option<String>) {
    let spec = spec(
        mounts,
        &[],
        Path::new("/"),
        Path::new("/mnt/data"),
        &fake.sys,
    );
    let checked = check(spec.clone(), mounts, &fake.sys, kernel).err();
    let run = tempfile::tempdir().unwrap();
    kernel.state.lock().unwrap().log.clear();
    let switched = put_up(&spec, mounts, &fake.sys, kernel, run.path())
        .err()
        .map(|e| e.to_string());
    (checked, switched)
}

#[test]
fn a_stack_that_writes_on_its_own_is_refused_and_a_passive_one_is_fenced() {
    // LVM over the decoy's LUKS: dm-6 over dm-0, the decoy root on it.
    let fake = Fake::new();
    add_stacked(&fake, "dm-6", "253:6", "dm-0", "dm");
    let mounts = root_on("253:6", "mapper/vg-root");
    for passive in [
        vec!["linear"],
        vec!["striped"],
        vec!["linear", "linear"],
        vec!["crypt"],
    ] {
        let kernel = Mock::default();
        kernel.state.lock().unwrap().dm_tables.insert(
            dev("253:6"),
            passive.iter().map(|t| t.to_string()).collect(),
        );
        assert_eq!(
            refusals(&fake, &mounts, &kernel),
            (None, None),
            "{passive:?}"
        );
    }
    for active in [
        "raid",
        "mirror",
        "cache",
        "writecache",
        "integrity",
        "thin-pool",
        "thin",
        "vdo",
        "clone",
    ] {
        let kernel = Mock::default();
        kernel
            .state
            .lock()
            .unwrap()
            .dm_tables
            .insert(dev("253:6"), vec!["linear".into(), active.into()]);
        let (checked, switched) = refusals(&fake, &mounts, &kernel);
        let checked = checked.expect(active);
        assert!(
            checked.contains(&format!("dm-6 (device-mapper {active})")),
            "{checked}"
        );
        assert!(switched.expect(active).contains("dm-6"), "{active}");
        assert!(
            kernel.log().is_empty(),
            "the refused switch put up {:?}",
            kernel.log()
        );
    }
    // A table that cannot be read counts as one that writes.
    let kernel = Mock::default();
    kernel.state.lock().unwrap().dm_unreadable = Some(dev("253:6"));
    let (checked, switched) = refusals(&fake, &mounts, &kernel);
    assert!(checked.unwrap().contains("cannot be read"));
    assert!(switched.is_some());
}

#[test]
fn md_bcache_and_any_other_stacked_driver_on_a_decoy_disk_are_refused() {
    for (name, dev_text, below, marker, kind) in [
        ("md0", "9:0", "vda1", "md", "md"),
        ("md1", "9:1", "sda", "md", "md"),
        ("bcache0", "251:0", "vda2", "bcache", "bcache"),
        ("drbd0", "147:0", "sda", "holders", "drbd"),
        ("zz0", "240:9", "vda2", "holders", "a stacked driver"),
    ] {
        let fake = Fake::new();
        add_stacked(&fake, name, dev_text, below, marker);
        let mounts = if below == "vda1" {
            decoy_table("253:1")
        } else {
            root_on(dev_text, name)
        };
        let kernel = Mock::default();
        let (checked, switched) = refusals(&fake, &mounts, &kernel);
        assert!(
            kernel.log().is_empty(),
            "the refused switch put up {:?}",
            kernel.log()
        );
        let checked = checked.unwrap_or_else(|| panic!("{name} passes the check"));
        assert!(checked.contains(&format!("{name} ({kind})")), "{checked}");
        assert!(switched.unwrap_or_default().contains(name), "{name}");
    }
}

#[test]
fn a_writable_loop_device_over_a_decoy_file_is_refused_and_a_read_only_one_is_not() {
    let fake = Fake::new();
    let at = fake.dir.path().join("decoy");
    std::fs::create_dir_all(&at).unwrap();
    let at = std::fs::canonicalize(&at).unwrap();
    std::fs::write(at.join("disk.img"), "").unwrap();
    // A decoy filesystem on the SCSI disk, mounted at the fake's directory.
    let mounts = parse_mountinfo(&format!(
        "1 0 253:2 / / rw - ext4 /nonexistent/mapper/root rw\n\
         5 1 253:1 / /mnt/data rw - ext4 /nonexistent/mapper/data rw\n\
         9 1 8:0 / {} rw - ext4 /nonexistent/sda rw\n",
        at.display()
    ));
    add_stacked(&fake, "loop5", "7:5", "vdb", "loop");
    let loop5 = fake.sys.root.join("devices/virtual/block/loop5");
    std::fs::remove_file(
        fake.sys
            .root
            .join("devices/pci3/virtio2/block/vdb/holders/loop5"),
    )
    .unwrap();
    std::fs::remove_dir_all(loop5.join("slaves")).unwrap();
    std::fs::write(
        loop5.join("loop/backing_file"),
        format!("{}\n", at.join("disk.img").display()),
    )
    .unwrap();
    let spec = spec(
        &mounts,
        &[],
        Path::new("/"),
        Path::new("/mnt/data"),
        &fake.sys,
    );
    let refused = check(spec.clone(), &mounts, &fake.sys, &Mock::default()).unwrap_err();
    assert!(refused.contains("loop device loop5"), "{refused}");
    std::fs::write(loop5.join("ro"), "1\n").unwrap();
    assert_eq!(
        check(spec.clone(), &mounts, &fake.sys, &Mock::default()),
        Ok(spec)
    );
}

#[test]
fn the_devices_an_xfs_or_btrfs_names_and_an_ext4_s_own_journal_are_decoy_disks() {
    let fake = Fake::new();
    let with = |line: &str| {
        let mut mounts = decoy_table("253:1");
        mounts.extend(parse_mountinfo(line));
        spec(
            &mounts,
            &[],
            Path::new("/"),
            Path::new("/mnt/data"),
            &fake.sys,
        )
    };
    for line in [
        "9 1 8:0 / /var rw - xfs /nonexistent/sda rw,logdev=/nonexistent/vdb\n",
        "9 1 8:0 / /var rw - xfs /nonexistent/sda rw,rtdev=/nonexistent/vdb\n",
        "9 1 0:50 / /var rw - btrfs /nonexistent/sda rw,device=/nonexistent/vdb\n",
    ] {
        assert!(with(line).disks.contains(&dev("252:16")), "{line}");
    }
    // An ext4 whose journal is the device vdb, as jbd2 names it.
    let root = fake.sys.root.clone();
    journal_named(&root, "sda", "8:0", "vdb");
    assert!(
        with("").disks.contains(&dev("252:16")),
        "the journal's disk"
    );
    // A journal ext4 does not show cannot be told: refused.
    std::fs::remove_file(root.join("fs/ext4/sda/journal_task")).unwrap();
    let spec = with("");
    let refused = check(spec, &decoy_table("253:1"), &fake.sys, &Mock::default()).unwrap_err();
    assert!(
        refused.contains("the journal of the ext4 filesystem at /srv"),
        "{refused}"
    );
}

#[test]
fn a_decoy_filesystem_whose_device_cannot_be_found_is_refused() {
    let fake = Fake::new();
    let mounts = parse_mountinfo(
        "1 0 0:44 / / rw - btrfs /nonexistent/root rw,subvol=/\n\
         2 1 252:1 / /boot rw - vfat /nonexistent/vda1 rw\n\
         3 1 253:1 / /mnt/data rw - ext4 /nonexistent/mapper/data rw\n",
    );
    let (checked, switched) = refusals(&fake, &mounts, &Mock::default());
    assert!(
        checked
            .unwrap()
            .contains("btrfs filesystem at / (from /nonexistent/root)")
    );
    assert!(switched.is_some());
}

#[test]
fn a_hidden_filesystem_straight_on_a_decoy_disk_is_refused_before_the_fence_goes_up() {
    // The hidden volume an ext4 straight on vda3, a partition of the decoy's
    // disk, with no mapping between, and a second mount of it below the
    // hidden root. The whole disk's read-only flag would cover vda3 too.
    let fake = Fake::new();
    let mut mounts = decoy_table("252:3");
    mounts.extend(parse_mountinfo(
        "8 5 252:3 /sub /mnt/data/sub rw - ext4 /nonexistent/vda3 rw\n",
    ));
    let spec = spec_of(&fake, &mounts);
    assert!(spec.kept_devices.is_empty(), "{:?}", spec.kept_devices);
    assert_eq!(spec.kept_superblocks, vec!["252:3".to_string()]);
    // Never made read-only by the fence, though its device is fenced.
    let fenced = targets(&spec, &mounts, &fake.sys);
    assert!(fenced.rules.block.contains(&dev("252:3")));
    assert!(fenced.superblocks.iter().all(|sb| sb.sb_dev != "252:3"));
    let kernel = Mock::default();
    let (checked, switched) = refusals(&fake, &mounts, &kernel);
    let checked = checked.expect("activation refuses it");
    assert!(
        checked.contains("the hidden volume's filesystem 252:3 (ext4) at /mnt/data lies straight"),
        "{checked}"
    );
    assert_eq!(checked.matches("252:3").count(), 1, "named once: {checked}");
    let switched = switched.expect("the switch refuses it");
    assert!(
        switched.contains("(hidden storage): 252:3 (ext4) at /mnt/data lies straight"),
        "{switched}"
    );
    assert!(
        kernel.log().is_empty(),
        "the switch put up {:?}",
        kernel.log()
    );
    // Behind a mapping of its own on the same partition, or straight on a
    // disk the decoy does not mount, the hidden volume enters.
    for hidden in ["253:1", "252:16"] {
        assert_eq!(
            refusals(&fake, &decoy_table(hidden), &Mock::default()),
            (None, None),
            "{hidden}"
        );
    }
}

#[test]
fn a_decoy_zfs_dataset_is_refused_whatever_device_its_name_resembles() {
    // A dataset shows an anonymous device number and its pool's name; one
    // named like a disk of the fake (`tank/sda`) is refused the same way.
    let fake = Fake::new();
    for line in [
        "9 1 0:40 / /data rw,relatime - zfs tank/data rw,xattr,noacl\n",
        "9 1 0:41 / /pool rw,relatime - zfs tank/sda rw,xattr,noacl\n",
    ] {
        let mut mounts = decoy_table("253:1");
        mounts.extend(parse_mountinfo(line));
        let kernel = Mock::default();
        let (checked, switched) = refusals(&fake, &mounts, &kernel);
        let checked = checked.unwrap_or_else(|| panic!("activation passes {line}"));
        assert!(
            checked.contains("the zfs filesystem at /")
                && checked.contains("lies in a ZFS pool, which writes to its disks on its own"),
            "{checked}"
        );
        assert!(switched.unwrap_or_default().contains("ZFS pool"), "{line}");
        assert!(kernel.log().is_empty(), "{line}: {:?}", kernel.log());
    }
}

/// Add a whole block device `name` (`dev_text`) with nothing below it in
/// sysfs, as a ZFS volume, `nbd`, `ublk`, `zram`, a RAM disk and a loop
/// device show; an ext4 on it keeps its journal inside.
fn add_leaf(fake: &Fake, name: &str, dev_text: &str) -> PathBuf {
    let root = fake.sys.root.clone();
    let d = root.join("devices/virtual/block").join(name);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("dev"), format!("{dev_text}\n")).unwrap();
    std::fs::write(d.join("ro"), "0\n").unwrap();
    std::os::unix::fs::symlink(&d, root.join("dev/block").join(dev_text)).unwrap();
    std::os::unix::fs::symlink(&d, root.join("class/block").join(name)).unwrap();
    journal_inside(&root, name, dev_text);
    d
}

#[test]
fn a_decoy_filesystem_or_swap_the_fence_cannot_follow_to_a_disk_is_refused() {
    let fake = Fake::new();
    add_leaf(&fake, "zd0", "230:0");
    let nbd = add_leaf(&fake, "nbd0", "43:0");
    let part = nbd.join("nbd0p1");
    std::fs::create_dir_all(&part).unwrap();
    std::fs::write(part.join("dev"), "43:1\n").unwrap();
    std::fs::write(part.join("partition"), "1\n").unwrap();
    std::os::unix::fs::symlink(&part, fake.sys.root.join("dev/block/43:1")).unwrap();
    std::os::unix::fs::symlink(&part, fake.sys.root.join("class/block/nbd0p1")).unwrap();
    journal_inside(&fake.sys.root, "nbd0p1", "43:1");
    add_leaf(&fake, "ublkb0", "250:0");
    add_stacked(&fake, "dm-9", "253:9", "zd0", "dm");
    for (name, zram) in [
        ("zram1", Some("none")),
        ("zram2", Some("/dev/vdb")),
        ("zram3", None),
    ] {
        let d = add_leaf(&fake, name, &format!("251:{}", &name[4..]));
        if let Some(backing) = zram {
            std::fs::write(d.join("backing_dev"), format!("{backing}\n")).unwrap();
        }
    }
    add_leaf(&fake, "ram0", "1:0");
    for (name, dev_text, file) in [
        ("loop6", "7:6", "/dev/null".to_string()),
        (
            "loop7",
            "7:7",
            "/nonexistent/gone.img (deleted)".to_string(),
        ),
        (
            "loop8",
            "7:8",
            fake.dir.path().join("backing").display().to_string(),
        ),
    ] {
        let d = add_leaf(&fake, name, dev_text);
        std::fs::create_dir_all(d.join("loop")).unwrap();
        std::fs::write(d.join("loop/backing_file"), format!("{file}\n")).unwrap();
        // Bound read-only, so that only what lies below them counts.
        std::fs::write(d.join("ro"), "1\n").unwrap();
    }
    let on = |dev_text: &str, name: &str| {
        let mut mounts = decoy_table("253:1");
        mounts.extend(parse_mountinfo(&format!(
            "9 1 {dev_text} / /data rw - ext4 /nonexistent/{name} rw\n"
        )));
        refusals(&fake, &mounts, &Mock::default())
    };
    // A ZFS volume, nbd (a partition of it too), ublk, a mapping over a ZFS
    // volume, zram that writes pages back to a device, and a loop device
    // bound to a device node keep their data where the fence does not reach.
    for (dev_text, name, end) in [
        ("230:0", "zd0", "zd0"),
        ("43:1", "nbd0p1", "nbd0"),
        ("250:0", "ublkb0", "ublkb0"),
        ("253:9", "dm-9", "zd0"),
        ("251:2", "zram2", "zram2"),
        ("7:6", "loop6", "loop6"),
    ] {
        let (checked, switched) = on(dev_text, name);
        let checked = checked.unwrap_or_else(|| panic!("{name} passes the check"));
        assert!(
            checked.contains(&format!(
                "the ext4 filesystem at /data (from /nonexistent/{name}) lies on {end}, whose \
                 data NAILS cannot follow to a disk it can make read-only"
            )),
            "{checked}"
        );
        assert!(switched.is_some(), "{name} passes the switch");
    }
    // A stale mount of a disk pulled out: sysfs shows no device of its number.
    let (checked, switched) = on("8:99", "sdz1");
    let checked = checked.expect("a device that is gone passes the check");
    assert!(
        checked.contains(
            "the ext4 filesystem at /data (from /nonexistent/sdz1) lies on 8:99, a device that \
             is gone, whose data NAILS cannot follow to a disk it can make read-only"
        ),
        "{checked}"
    );
    assert!(
        switched.is_some(),
        "a device that is gone passes the switch"
    );
    // zram that writes nothing back, or whose kernel has no writeback, a RAM
    // disk, and a loop device bound to a file, gone since or not, keep their
    // data in RAM or in a file.
    for (dev_text, name) in [
        ("251:1", "zram1"),
        ("251:3", "zram3"),
        ("1:0", "ram0"),
        ("7:7", "loop7"),
        ("7:8", "loop8"),
    ] {
        assert_eq!(on(dev_text, name), (None, None), "{name}");
    }
    // A swap area on a ZFS volume, as one on any such device.
    let mounts = decoy_table("253:1");
    let swapped = spec(
        &mounts,
        &[Swap::Device(dev("230:0"))],
        Path::new("/"),
        Path::new("/mnt/data"),
        &fake.sys,
    );
    let refused = check(swapped, &mounts, &fake.sys, &Mock::default()).unwrap_err();
    assert!(
        refused.contains("a swap area lies on zd0, whose data NAILS cannot follow"),
        "{refused}"
    );
}

#[test]
fn a_filesystem_on_a_fenced_device_still_read_write_after_the_fence_ends_the_switch() {
    let fake = Fake::new();
    // The ESP's superblock read-only already, by its options; the kernel
    // shows it read-write after the fence.
    let mounts = parse_mountinfo(
        "1 0 253:2 / / rw - ext4 /nonexistent/mapper/root rw\n\
         2 1 252:1 / /boot ro - vfat /nonexistent/vda1 ro\n\
         3 1 253:1 / /mnt/data rw - ext4 /nonexistent/mapper/data rw\n",
    );
    let (checked, switched) = refusals(&fake, &mounts, &Mock::default());
    assert_eq!(checked, None);
    let switched = switched.unwrap();
    assert!(switched.contains("252:1 (vfat) at /boot"), "{switched}");
}

#[test]
fn the_crash_store_is_muted_whatever_its_backend() {
    let ramoops = crash_store::Facts {
        console_size: Some("0\n".into()),
        ..store("ramoops")
    };
    for facts in [crash_store::Facts::default(), ramoops, store("efi_pstore")] {
        let kernel = Mock::default();
        kernel.state.lock().unwrap().crash = facts.clone();
        apply(&sample_targets(), &kernel, Path::new("/s")).unwrap();
        assert!(
            kernel.log().contains(&"mute crash store".to_string()),
            "{facts:?}"
        );
    }
}

#[test]
fn only_a_journal_named_for_an_inode_of_the_filesystem_is_inside_it() {
    // jbd2 names a journal inside a filesystem `<device>-<inode>`. A journal
    // whose name starts with the device and a dash but goes on with no inode
    // number is a device of its own: it is looked up, and refused where
    // sysfs has none.
    let fake = Fake::new();
    let root = fake.sys.root.clone();
    journal_named(&root, "sda", "8:0", "sda-x");
    let mounts = decoy_table("253:1");
    let spec = spec(
        &mounts,
        &[],
        Path::new("/"),
        Path::new("/mnt/data"),
        &fake.sys,
    );
    assert!(
        spec.unfound
            .iter()
            .any(|what| what.contains("the journal of the ext4 filesystem at /srv")),
        "{:?}",
        spec.unfound
    );
    journal_named(&root, "sda", "8:0", "sda-");
    let spec = spec_of(&fake, &mounts);
    assert!(!spec.unfound.is_empty(), "an empty inode number");
    journal_named(&root, "sda", "8:0", "sda-1234");
    assert!(spec_of(&fake, &mounts).unfound.is_empty(), "inside");
}

/// The spec of `mounts` on the fake, with no swap and the hidden root at
/// /mnt/data.
fn spec_of(fake: &Fake, mounts: &[MountEntry]) -> FenceSpec {
    spec(
        mounts,
        &[],
        Path::new("/"),
        Path::new("/mnt/data"),
        &fake.sys,
    )
}

#[test]
fn a_swap_area_in_ram_makes_no_decoy_disk() {
    // zram (Fedora's default swap) has no hardware below it and keeps
    // nothing past a power-off: it is no decoy disk, so its active swap
    // does not refuse the fence.
    let fake = Fake::new();
    let root = fake.sys.root.clone();
    let zram = root.join("devices/virtual/block/zram0");
    std::fs::create_dir_all(&zram).unwrap();
    std::fs::write(zram.join("dev"), "251:0\n").unwrap();
    std::fs::write(zram.join("ro"), "0\n").unwrap();
    std::os::unix::fs::symlink(&zram, root.join("dev/block/251:0")).unwrap();
    std::os::unix::fs::symlink(&zram, root.join("class/block/zram0")).unwrap();
    let spec = spec(
        &decoy_table("253:1"),
        &[Swap::Device(dev("251:0"))],
        Path::new("/"),
        Path::new("/mnt/data"),
        &fake.sys,
    );
    assert!(!spec.disks.contains(&dev("251:0")), "{:?}", spec.disks);
    let mounts = decoy_table("253:1");
    let targets = targets(&spec, &mounts, &fake.sys);
    assert!(swap_past(&targets, &[Swap::Device(dev("251:0"))]).is_none());
}

#[test]
fn an_ext3_journal_on_a_device_of_its_own_makes_that_disk_a_decoy_disk() {
    let fake = Fake::new();
    journal_named(&fake.sys.root, "sda", "8:0", "vdb");
    let mounts = parse_mountinfo(
        "1 0 253:2 / / rw - ext4 /nonexistent/mapper/root rw\n\
         3 1 8:0 / /srv rw - ext3 /nonexistent/sda rw\n\
         5 1 253:1 / /mnt/data rw - ext4 /nonexistent/mapper/data rw\n",
    );
    let spec = spec_of(&fake, &mounts);
    assert!(spec.disks.contains(&dev("252:16")), "{:?}", spec.disks);
}

#[test]
fn a_filesystem_mounted_twice_is_made_read_only_once() {
    let fake = Fake::new();
    let mut mounts = decoy_table("253:1");
    // A bind of the root and a second mount of the btrfs at /home.
    mounts.extend(parse_mountinfo(
        "8 1 253:2 /var/lib /srv/lib rw - ext4 /nonexistent/mapper/root rw\n\
         9 1 259:1 / /mnt/home2 rw - btrfs /nonexistent/nvme0n1p1 rw,subvol=/home\n",
    ));
    let spec = spec_of(&fake, &mounts);
    let targets = targets(&spec, &mounts, &fake.sys);
    let mut seen = BTreeSet::new();
    for sb in &targets.superblocks {
        assert!(seen.insert(sb.sb_dev.clone()), "{} twice", sb.sb_dev);
    }
    assert!(seen.contains("253:2") && seen.contains("259:1"), "{seen:?}");
}

#[test]
fn a_filesystem_on_a_disk_outside_the_fence_is_left_as_it_is() {
    // vdb is no decoy disk (the decoy did not mount it at entry); a mount of
    // it at the switch keeps its own mode.
    let fake = Fake::new();
    let spec = spec_of(&fake, &decoy_table("253:1"));
    assert!(!spec.disks.contains(&dev("252:16")));
    let mut mounts = decoy_table("253:1");
    mounts.extend(parse_mountinfo(
        "9 1 252:16 / /media/usb rw - ext4 /nonexistent/vdb rw\n",
    ));
    let targets = targets(&spec, &mounts, &fake.sys);
    assert!(
        targets.superblocks.iter().all(|sb| sb.sb_dev != "252:16"),
        "{:?}",
        targets.superblocks
    );
}

#[test]
fn each_superblock_names_the_device_it_is_on() {
    // The device a superblock names is the one a reconfigure that finds no
    // mount of it mounts for a moment.
    let fake = Fake::new();
    let mounts = decoy_table("253:1");
    let spec = spec_of(&fake, &mounts);
    let targets = targets(&spec, &mounts, &fake.sys);
    let mut named = 0;
    for sb in &targets.superblocks {
        let Some(device) = &sb.device else {
            continue;
        };
        let mount = mounts.iter().find(|m| m.dev == sb.sb_dev).unwrap();
        assert_eq!(Some(device.dev), device_of(mount, &fake.sys), "{sb:?}");
        named += 1;
    }
    assert!(named >= 3, "{:?}", targets.superblocks);
}
