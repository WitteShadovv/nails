// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::fs::symlink;

/// An Identify Controller page with `serial`, `model` and LPA `lpa`.
fn page(serial: &str, model: &str, lpa: u8) -> Vec<u8> {
    let mut page = vec![0u8; 4096];
    page[4..24].copy_from_slice(format!("{serial:<20}").as_bytes());
    page[24..64].copy_from_slice(format!("{model:<40}").as_bytes());
    page[261] = lpa;
    page
}

#[test]
fn identify_names_the_drive_and_its_event_log() {
    let qemu = parse_identify(&page("deadbeef", "QEMU NVMe Ctrl", 0x0e)).expect("a drive");
    assert_eq!(
        qemu,
        Drive { model: "QEMU NVMe Ctrl".into(), serial: "deadbeef".into(), event_log: false }
    );
    let logging =
        parse_identify(&page("S6XXNS0T123456", "Samsung SSD 980 PRO 1TB", 0x1e)).expect("a drive");
    assert!(logging.event_log);
    assert_eq!(logging.serial, "S6XXNS0T123456");
    assert!(parse_identify(&page("deadbeef", "x", 0x10)).expect("a drive").event_log);
}

#[test]
fn a_short_or_unreadable_page_names_no_drive() {
    assert_eq!(parse_identify(&[0u8; 261]), None);
    assert_eq!(parse_identify(&page("", "QEMU NVMe Ctrl", 0)), None);
    let mut bad = page("deadbeef", "QEMU", 0);
    bad[5] = 0xff;
    assert_eq!(parse_identify(&bad), None);
    let mut control = page("deadbeef", "QEMU", 0);
    control[30] = b'\n';
    assert_eq!(parse_identify(&control), None);
}

/// A sysfs tree with an NVMe namespace on its controller, one shared
/// through a subsystem, and a virtio disk.
fn sysfs() -> (tempfile::TempDir, Sysfs) {
    let dir = tempfile::tempdir().expect("a directory");
    let root = dir.path();
    let make = |path: &str, dev: &str| {
        std::fs::create_dir_all(root.join(path)).expect("mkdir");
        std::fs::write(root.join(path).join("dev"), format!("{dev}\n")).expect("write");
    };
    make("devices/pci0/0000:00:05.0/nvme/nvme0", "240:0");
    make("devices/pci0/0000:00:05.0/nvme/nvme0/nvme0n1", "259:0");
    make("devices/pci0/0000:00:06.0/nvme/nvme1", "240:1");
    make("devices/virtual/nvme-subsystem/nvme-subsys1/nvme1n1", "259:1");
    make("devices/pci0/0000:00:04.0/virtio1/block/vda", "253:0");
    let link = |target: &str, at: &str| symlink(root.join(target), root.join(at)).expect("symlink");
    link(
        "devices/pci0/0000:00:05.0/nvme/nvme0",
        "devices/pci0/0000:00:05.0/nvme/nvme0/nvme0n1/device",
    );
    link(
        "devices/virtual/nvme-subsystem/nvme-subsys1",
        "devices/virtual/nvme-subsystem/nvme-subsys1/nvme1n1/device",
    );
    link(
        "devices/pci0/0000:00:06.0/nvme/nvme1",
        "devices/virtual/nvme-subsystem/nvme-subsys1/nvme1",
    );
    link("devices/pci0/0000:00:04.0/virtio1", "devices/pci0/0000:00:04.0/virtio1/block/vda/device");
    std::fs::create_dir_all(root.join("dev/block")).expect("mkdir");
    link("devices/pci0/0000:00:05.0/nvme/nvme0/nvme0n1", "dev/block/259:0");
    link("devices/virtual/nvme-subsystem/nvme-subsys1/nvme1n1", "dev/block/259:1");
    link("devices/pci0/0000:00:04.0/virtio1/block/vda", "dev/block/253:0");
    let sys = Sysfs { root: root.to_path_buf() };
    (dir, sys)
}

#[test]
fn an_nvme_namespace_leads_to_its_controller() {
    let (_dir, sys) = sysfs();
    let dev = |text| DevNum::parse(text).expect("a number");
    let direct = controller(&sys, dev("259:0")).expect("read");
    assert_eq!(direct, Some((PathBuf::from("/dev/nvme0"), dev("240:0"))));
    let shared = controller(&sys, dev("259:1")).expect("read");
    assert_eq!(shared, Some((PathBuf::from("/dev/nvme1"), dev("240:1"))));
    assert_eq!(controller(&sys, dev("253:0")).expect("read"), None);
}

#[test]
fn a_namespace_on_two_controllers_is_an_error() {
    let (dir, sys) = sysfs();
    let root = dir.path();
    std::fs::create_dir_all(root.join("devices/pci0/0000:00:07.0/nvme/nvme2")).expect("mkdir");
    symlink(
        root.join("devices/pci0/0000:00:07.0/nvme/nvme2"),
        root.join("devices/virtual/nvme-subsystem/nvme-subsys1/nvme2"),
    )
    .expect("symlink");
    let shared = DevNum::parse("259:1").expect("a number");
    let error = controller(&sys, shared).expect_err("two controllers").to_string();
    assert!(error.contains("more than one controller or path"), "{error}");
    assert!(hardware_dir(&sys, shared).is_err());
}

/// The disk of native multipath hangs below a virtual device. Its drivers and
/// its IOMMU group are read from its controller up.
#[test]
fn a_multipath_volume_is_judged_from_its_controller_up() {
    let (dir, sys) = sysfs();
    let root = std::fs::canonicalize(dir.path()).expect("a path");
    let dev = |text| DevNum::parse(text).expect("a number");
    let function = root.join("devices/pci0/0000:00:06.0");
    let start = hardware_dir(&sys, dev("259:1")).expect("read");
    assert_eq!(start, function.join("nvme/nvme1"));
    let direct = root.join("devices/pci0/0000:00:05.0/nvme/nvme0");
    assert_eq!(hardware_dir(&sys, dev("259:0")).expect("read"), direct);
    let other = hardware_dir(&sys, dev("253:0")).expect("read");
    assert_eq!(other, sys.dir(dev("253:0")).expect("read"));

    for at in ["module/nvme", "drivers/nvme", "class/iommu/dmar0", "bus/pci/devices"] {
        std::fs::create_dir_all(root.join(at)).expect("mkdir");
    }
    std::fs::write(root.join("module/nvme/initstate"), "live\n").expect("write");
    symlink(root.join("module/nvme"), root.join("drivers/nvme/module")).expect("symlink");
    symlink(root.join("drivers/nvme"), function.join("driver")).expect("symlink");
    let chain = crate::modules::disk_chain(&root.join("devices"), &start).expect("a chain");
    assert_eq!(chain, [("nvme".to_string(), true)]);

    let group = root.join("kernel/iommu_groups/7");
    std::fs::create_dir_all(&group).expect("mkdir");
    symlink(&group, function.join("iommu_group")).expect("symlink");
    for (kind, passes) in [("DMA-FQ", true), ("identity", false)] {
        std::fs::write(group.join("type"), kind).expect("write");
        assert_eq!(crate::iommu::check(&root, &start).is_ok(), passes, "{kind}");
    }
}

#[test]
fn a_disk_without_a_device_is_no_drive_and_an_unreadable_link_is_an_error() {
    let (dir, sys) = sysfs();
    let root = dir.path();
    for (name, dev) in [("zram0", "252:0"), ("loop0", "7:0")] {
        let at = root.join("devices/virtual/block").join(name);
        std::fs::create_dir_all(&at).expect("mkdir");
        std::fs::write(at.join("dev"), format!("{dev}\n")).expect("write");
        symlink(&at, root.join("dev/block").join(dev)).expect("symlink");
    }
    // A link to itself never resolves: no answer, rather than no drive.
    symlink("device", root.join("devices/virtual/block/loop0/device")).expect("symlink");
    let dev = |text| DevNum::parse(text).expect("a number");
    assert_eq!(controller(&sys, dev("252:0")).expect("read"), None);
    assert!(controller(&sys, dev("7:0")).is_err());
}
