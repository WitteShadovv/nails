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

/// An NVMe drive with native multipath: its disk hangs below the virtual
/// subsystem, which links the controller on its PCI function.
#[test]
fn a_multipath_nvme_drive_is_judged_by_its_controllers_place() {
    let function = "pci0000:00/0000:00:1c.0/0000:03:00.0";
    let disk = "virtual/nvme-subsystem/nvme-subsys1/nvme1n1";
    for (mark, unpluggable) in [("fixed", false), ("removable", true)] {
        let (dir, sys) = sysfs(&[NVME], &[(&format!("{function}/removable"), mark)]);
        let devices = dir.path().join("devices");
        let link = std::os::unix::fs::symlink::<PathBuf, PathBuf>;
        let controller = devices.join(function).join("nvme/nvme1");
        std::fs::create_dir_all(&controller).expect("mkdir");
        std::fs::create_dir_all(devices.join(disk)).expect("mkdir");
        for (name, text) in [("dev", "259:1\n"), ("size", "1000\n")] {
            std::fs::write(devices.join(disk).join(name), text).expect("write");
        }
        let subsystem = devices.join("virtual/nvme-subsystem/nvme-subsys1");
        link(subsystem.clone(), devices.join(disk).join("device")).expect("link");
        link(controller, subsystem.join("nvme1")).expect("link");
        link(devices.join(disk), dir.path().join("dev/block/259:1")).expect("link");
        link(devices.join(disk), dir.path().join("class/block/nvme1n1")).expect("link");
        // The path disk behind it, which the kernel hides.
        std::fs::create_dir(dir.path().join("class/block/nvme1c1n1")).expect("mkdir");
        std::fs::write(dir.path().join("class/block/nvme1c1n1/hidden"), "1\n").expect("write");
        assert_eq!(external(&sys, dev("259:1")).expect("reads"), unpluggable, "{mark}");
        // As the volume's disk, and as a disk beside the volume.
        let volume = check(&sys, dev("259:1")).map_err(|refused| refused.id);
        assert_eq!(volume, if unpluggable { Err("disk-tunnel") } else { Ok(()) });
        let beside = check(&sys, dev("259:0")).map_err(|refused| refused.id);
        assert_eq!(beside, if unpluggable { Err("storage-attached") } else { Ok(()) });
    }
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

/// An empty SATA DVD drive as the build server's kernel (6.8) shows it:
/// `sr0`, 2,097,151 sectors whatever its medium, `removable` 1, SCSI type 5.
fn sata_dvd() -> Vec<(String, &'static str)> {
    let at = "pci0000:00/0000:00:17.0/ata2/host1/target1:0:0/1:0:0:0";
    vec![(format!("{at}/block/sr0/removable"), "1"), (format!("{at}/type"), "5")]
}

const SR0: (&str, &str, u64) =
    ("pci0000:00/0000:00:17.0/ata2/host1/target1:0:0/1:0:0:0/block/sr0", "11:0", 2_097_151);

fn with_files(disks: &[(&str, &str, u64)], files: &[(String, &str)]) -> (tempfile::TempDir, Sysfs) {
    let files: Vec<(&str, &str)> = files.iter().map(|(p, t)| (p.as_str(), *t)).collect();
    sysfs(disks, &files)
}

#[test]
fn an_empty_optical_drive_passes_by_its_medium_not_its_size() {
    let (_dir, sys) = with_files(&[NVME, SR0], &sata_dvd());
    // The fixture's `device` link is a directory; point it at the SCSI device.
    let block = sys.root.join("devices").join(SR0.0);
    std::fs::remove_dir(block.join("device")).expect("rmdir");
    std::os::unix::fs::symlink("../..", block.join("device")).expect("link");
    let asked = std::cell::RefCell::new(Vec::new());
    check_with(&sys, dev("259:0"), |name| {
        asked.borrow_mut().push(name.to_string());
        Ok(nails_fence::sys::CDS_NO_DISC)
    })
    .expect("enters");
    assert_eq!(*asked.borrow(), ["sr0"]);
    for status in [0, 2, 3, 4] {
        let refused = check_with(&sys, dev("259:0"), |_| Ok(status)).expect_err("a disc or unsure");
        assert_eq!(refused.id, "storage-attached", "{status}");
        assert!(refused.text.contains("sr0"));
    }
    let refused = check_with(&sys, dev("259:0"), |_| Err(io::Error::other("ENOMEDIUM")));
    assert_eq!(refused.expect_err("refused").id, "storage-unreadable");
}

#[test]
fn a_kvm_virtual_cd_on_usb_is_judged_by_its_medium_too() {
    let at = "pci0000:00/0000:00:14.0/usb1/1-1/1-1:1.0/host2/target2:0:0/2:0:0:0";
    let disk = format!("{at}/block/sr1");
    let files = [(format!("{at}/type"), "5"), (format!("{disk}/removable"), "1")];
    let (_dir, sys) = with_files(&[NVME, (&disk, "11:1", 2_097_151)], &files);
    let block = sys.root.join("devices").join(&disk);
    std::fs::remove_dir(block.join("device")).expect("rmdir");
    std::os::unix::fs::symlink("../..", block.join("device")).expect("link");
    check_with(&sys, dev("259:0"), |_| Ok(nails_fence::sys::CDS_NO_DISC)).expect("ejected");
    assert!(check_with(&sys, dev("259:0"), |_| Ok(4)).is_err(), "an image loaded");
}

#[test]
fn a_disk_below_a_thunderbolt_controller_is_tunnelled_without_any_mark() {
    // A discrete controller: its upstream port 03:00.0, the host interface
    // at 04:00.0 below it, a tunnel's bridge 04:01.0 and an NVMe below that.
    let tb = (
        "pci0000:00/0000:00:1c.0/0000:03:00.0/0000:04:01.0/0000:05:00.0/nvme/nvme1/nvme1n1",
        "259:1",
        1000,
    );
    let (_dir, sys) = sysfs(&[NVME, tb], &[]);
    let nhi = sys.root.join("devices/pci0000:00/0000:00:1c.0/0000:03:00.0/0000:04:00.0/domain0");
    std::fs::create_dir_all(&nhi).expect("mkdir");
    std::fs::create_dir_all(sys.root.join("bus/thunderbolt/devices")).expect("mkdir");
    std::os::unix::fs::symlink(&nhi, sys.root.join("bus/thunderbolt/devices/domain0"))
        .expect("link");
    std::os::unix::fs::symlink(&nhi, sys.root.join("bus/thunderbolt/devices/0-0")).expect("link");
    assert!(tunnelled(&sys, dev("259:1")).expect("read"));
    assert!(!tunnelled(&sys, dev("259:0")).expect("read"));
    assert_eq!(check(&sys, dev("259:1")).expect_err("refused").id, "disk-tunnel");
    // The same disk beside an internal volume is unpluggable.
    let refused = check(&sys, dev("259:0")).expect_err("refused");
    assert_eq!(refused.id, "storage-attached");
    assert!(refused.text.contains("nvme1n1"), "{}", refused.text);
}

#[test]
fn a_removable_function_in_a_five_digit_domain_is_tunnelled() {
    let vmd = (
        "pci0000:00/0000:00:0e.0/pci10000:e0/10000:e0:06.0/10000:e1:00.0/nvme/nvme1/nvme1n1",
        "259:1",
        1000,
    );
    let files = [("pci0000:00/0000:00:0e.0/pci10000:e0/10000:e0:06.0/removable", "removable")];
    let (_dir, sys) = sysfs(&[vmd], &files);
    assert!(tunnelled(&sys, dev("259:1")).expect("read"));
}

#[test]
fn every_card_type_but_mmc_refuses() {
    let card = "pci0000:00/0000:00:1e.0/mmc_host/mmc0/mmc0:aaaa";
    let path = format!("{card}/block/mmcblk0");
    for kind in ["SDcombo", "SDIO", "", "something new"] {
        let (_dir, sys) = sysfs(&[NVME, (&path, "179:0", 9)], &[(&format!("{card}/type"), kind)]);
        assert_eq!(check(&sys, dev("259:0")).expect_err(kind).id, "storage-attached", "{kind}");
    }
    let (_dir, sys) = sysfs(&[NVME, (&path, "179:0", 9)], &[]);
    assert!(check(&sys, dev("259:0")).is_err(), "a card with no type");
}

#[test]
fn a_firewire_disk_refuses() {
    let fw = (
        "pci0000:00/0000:00:1c.3/0000:07:00.0/fw1/fw1.0/host3/target3:0:0/3:0:0:0/block/sdc",
        "8:32",
        9,
    );
    let (_dir, sys) = sysfs(&[NVME, fw], &[]);
    assert_eq!(check(&sys, dev("259:0")).expect_err("refused").id, "storage-attached");
}

#[test]
fn only_domain_entries_name_a_thunderbolt_controller() {
    let (_dir, sys) = sysfs(&[NVME], &[]);
    let bus = sys.root.join("bus/thunderbolt/devices");
    std::fs::create_dir_all(&bus).expect("mkdir");
    // A router entry that is no domain, here linked over the internal disk.
    let router = sys.root.join("devices/pci0000:00/0000:00:1d.0/0000:02:00.0/0-1");
    std::fs::create_dir_all(&router).expect("mkdir");
    std::os::unix::fs::symlink(&router, bus.join("0-1")).expect("link");
    assert!(!tunnelled(&sys, dev("259:0")).expect("read"));
}

#[test]
fn an_unreadable_thunderbolt_bus_refuses() {
    let (_dir, sys) = sysfs(&[NVME], &[]);
    std::fs::create_dir_all(sys.root.join("bus/thunderbolt")).expect("mkdir");
    std::fs::write(sys.root.join("bus/thunderbolt/devices"), "").expect("a file, not a directory");
    assert_eq!(check(&sys, dev("259:0")).expect_err("refused").id, "storage-unreadable");
}

#[test]
fn a_device_that_is_no_optical_drive_does_not_answer() {
    assert!(drive_status("null").is_err(), "ENOTTY");
    assert!(drive_status("no-such-device-here").is_err(), "ENOENT");
}

#[test]
fn the_optical_refusal_says_what_the_drive_answered() {
    let (_dir, sys) = with_files(&[NVME, SR0], &sata_dvd());
    let block = sys.root.join("devices").join(SR0.0);
    std::fs::remove_dir(block.join("device")).expect("rmdir");
    std::os::unix::fs::symlink("../..", block.join("device")).expect("link");
    let text = |status: i32| check_with(&sys, dev("259:0"), |_| Ok(status)).expect_err("no").text;
    assert!(text(2).contains("tray open"), "{}", text(2));
    assert!(text(4).contains("holds a disc"), "{}", text(4));
    for unsure in [0, 3, 99] {
        assert!(text(unsure).contains("does not say"), "{unsure}: {}", text(unsure));
    }
}
