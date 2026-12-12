// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

/// A fake sysfs: `disks` are (path below `devices`, `major:minor`, size),
/// each with a `device` link; `files` are (path below `devices`, text).
fn sysfs(disks: &[(&str, &str, u64)], files: &[(&str, &str)]) -> (tempfile::TempDir, Sysfs) {
    let dir = tempfile::tempdir().expect("a directory");
    let root = dir.path();
    for sub in ["dev/block", "class/block"] {
        std::fs::create_dir_all(root.join(sub)).expect("mkdir");
    }
    for (path, dev, size) in disks {
        let at = root.join("devices").join(path);
        std::fs::create_dir_all(at.join("device")).expect("mkdir");
        std::fs::write(at.join("dev"), format!("{dev}\n")).expect("write");
        std::fs::write(at.join("size"), format!("{size}\n")).expect("write");
        std::os::unix::fs::symlink(&at, root.join("dev/block").join(dev)).expect("link");
        let name = Path::new(path).file_name().expect("a name");
        std::os::unix::fs::symlink(&at, root.join("class/block").join(name)).expect("link");
    }
    for (path, text) in files {
        let at = root.join("devices").join(path);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("mkdir");
        std::fs::write(at, format!("{text}\n")).expect("write");
    }
    let sys = Sysfs { root: root.to_path_buf() };
    (dir, sys)
}

fn dev(text: &str) -> DevNum {
    DevNum::parse(text).expect("a device number")
}

const NVME: (&str, &str, u64) =
    ("pci0000:00/0000:00:1d.0/0000:02:00.0/nvme/nvme0/nvme0n1", "259:0", 1000);
const USB: (&str, &str, u64) =
    ("pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0/host0/target0:0:0/0:0:0:0/block/sda", "8:0", 1000);

#[test]
fn the_internal_disk_alone_enters() {
    let (_dir, sys) =
        sysfs(&[NVME], &[("pci0000:00/0000:00:1d.0/0000:02:00.0/removable", "fixed")]);
    check(&sys, dev("259:0")).expect("enters");
}

#[test]
fn a_usb_hidden_disk_beside_the_internal_one_enters() {
    let (_dir, sys) = sysfs(&[NVME, USB], &[]);
    check(&sys, dev("8:0")).expect("enters");
}

#[test]
fn a_usb_disk_beside_the_hidden_one_refuses_by_its_name() {
    let (_dir, sys) = sysfs(&[NVME, USB], &[]);
    let refused = check(&sys, dev("259:0")).expect_err("refused");
    assert_eq!(refused.id, "storage-attached");
    assert!(refused.text.contains("sda"), "{}", refused.text);
}

#[test]
fn an_empty_card_reader_does_not_refuse() {
    let (_dir, sys) = sysfs(&[NVME, (USB.0, USB.1, 0)], &[]);
    check(&sys, dev("259:0")).expect("enters");
}

#[test]
fn removable_media_refuses_but_only_on_the_disk_itself() {
    let sata = ("pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sdb", "8:16", 9);
    let (_dir, sys) = sysfs(&[NVME, sata], &[(&format!("{}/removable", sata.0), "1")]);
    assert_eq!(check(&sys, dev("259:0")).expect_err("refused").id, "storage-attached");
    // A `1` on an ancestor is not a block device's flag.
    let (_dir, sys) = sysfs(&[NVME, sata], &[("pci0000:00/0000:00:17.0/ata1/removable", "1")]);
    check(&sys, dev("259:0")).expect("enters");
}

#[test]
fn an_sd_card_refuses_and_an_emmc_does_not() {
    let card = "pci0000:00/0000:00:1e.0/mmc_host/mmc0/mmc0:aaaa";
    let path = format!("{card}/block/mmcblk0");
    for (kind, refuses) in [("SD", true), ("MMC", false)] {
        let (_dir, sys) = sysfs(&[NVME, (&path, "179:0", 9)], &[(&format!("{card}/type"), kind)]);
        assert_eq!(check(&sys, dev("259:0")).is_err(), refuses, "{kind}");
    }
}

#[test]
fn a_hidden_disk_behind_a_tunnel_refuses() {
    let tb = ("pci0000:00/0000:00:07.0/0000:05:00.0/nvme/nvme1/nvme1n1", "259:1", 1000);
    let (_dir, sys) =
        sysfs(&[NVME, tb], &[("pci0000:00/0000:00:07.0/0000:05:00.0/removable", "removable")]);
    assert!(tunnelled(&sys, dev("259:1")).expect("read"));
    assert!(!tunnelled(&sys, dev("259:0")).expect("read"));
    assert_eq!(check(&sys, dev("259:1")).expect_err("refused").id, "disk-tunnel");
    // Another disk behind the tunnel is unpluggable too.
    assert_eq!(check(&sys, dev("259:0")).expect_err("refused").id, "storage-attached");
}

#[test]
fn a_removable_mark_off_a_pci_function_is_no_tunnel() {
    let (_dir, sys) = sysfs(&[USB], &[("pci0000:00/0000:00:14.0/usb2/2-1/removable", "removable")]);
    assert!(!tunnelled(&sys, dev("8:0")).expect("read"));
}

#[test]
fn an_unreadable_mark_refuses() {
    let (_dir, sys) = sysfs(&[NVME], &[]);
    let at = sys.root.join("devices/pci0000:00/0000:00:1d.0/removable");
    std::fs::create_dir_all(&at).expect("a directory where a file should be");
    assert_eq!(check(&sys, dev("259:0")).expect_err("refused").id, "storage-unreadable");
}

#[test]
fn partitions_and_virtual_devices_are_skipped() {
    let (_dir, sys) = sysfs(&[NVME], &[]);
    let loop0 = sys.root.join("devices/virtual/block/loop0");
    std::fs::create_dir_all(&loop0).expect("mkdir");
    std::fs::write(loop0.join("dev"), "7:0\n").expect("write");
    std::fs::write(loop0.join("size"), "9\n").expect("write");
    std::fs::write(loop0.join("removable"), "1\n").expect("write");
    std::os::unix::fs::symlink(&loop0, sys.root.join("dev/block/7:0")).expect("link");
    std::os::unix::fs::symlink(&loop0, sys.root.join("class/block/loop0")).expect("link");
    check(&sys, dev("259:0")).expect("enters");
}

#[test]
fn pci_names_are_told_exactly() {
    assert!(is_pci(Path::new("/x/0000:00:1d.0")));
    for name in ["0000:00:1d", "000:00:1d.0", "0000:00:1d.00", "usb2", "0000:0g:1d.0"] {
        assert!(!is_pci(Path::new("/x").join(name).as_path()), "{name}");
    }
}

#[test]
fn an_unreadable_card_type_refuses() {
    let card = "pci0000:00/0000:00:1e.0/mmc_host/mmc0/mmc0:aaaa";
    let path = format!("{card}/block/mmcblk0");
    let (_dir, sys) = sysfs(&[NVME, (&path, "179:0", 9)], &[]);
    std::fs::create_dir_all(sys.root.join("devices").join(card).join("type")).expect("mkdir");
    assert_eq!(check(&sys, dev("259:0")).expect_err("refused").id, "storage-unreadable");
}
