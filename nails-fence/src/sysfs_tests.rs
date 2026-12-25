// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

/// A sysfs tree: a disk `vda` (253:0) with `vda1` (253:1) and `vda2`
/// (253:2), a disk `nvme0n1` (259:0) with no partition, a device-mapper
/// device `dm-0` (254:0) on `vda2`, and a loop device (7:0).
pub(crate) fn sysfs() -> (tempfile::TempDir, Sysfs) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let devices = root.join("devices");
    let node = |path: &str, dev: &str, hardware: bool, partition: Option<u32>| {
        let d = devices.join(path);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("dev"), format!("{dev}\n")).unwrap();
        std::fs::write(d.join("ro"), "0\n").unwrap();
        std::fs::write(d.join("size"), "2048\n").unwrap();
        if hardware {
            std::fs::create_dir_all(d.join("device")).unwrap();
        }
        if let Some(number) = partition {
            std::fs::write(d.join("partition"), format!("{number}\n")).unwrap();
        }
    };
    node("pci0/vda", "253:0", true, None);
    node("pci0/vda/vda1", "253:1", false, Some(1));
    node("pci0/vda/vda2", "253:2", false, Some(2));
    node("pci1/nvme0n1", "259:0", true, None);
    node("virtual/dm-0", "254:0", false, None);
    node("virtual/loop0", "7:0", false, None);
    let by_dev = root.join("dev/block");
    let class = root.join("class/block");
    std::fs::create_dir_all(&by_dev).unwrap();
    std::fs::create_dir_all(&class).unwrap();
    for (dev, path) in [
        ("253:0", "pci0/vda"),
        ("253:1", "pci0/vda/vda1"),
        ("253:2", "pci0/vda/vda2"),
        ("259:0", "pci1/nvme0n1"),
        ("254:0", "virtual/dm-0"),
        ("7:0", "virtual/loop0"),
    ] {
        std::os::unix::fs::symlink(devices.join(path), by_dev.join(dev)).unwrap();
        let name = Path::new(path).file_name().unwrap();
        std::os::unix::fs::symlink(devices.join(path), class.join(name)).unwrap();
    }
    let sys = Sysfs { root: root.to_path_buf() };
    (dir, sys)
}

pub(crate) fn dev(major: u32, minor: u32) -> DevNum {
    DevNum { major, minor }
}

#[test]
fn device_numbers_parse_and_print() {
    assert_eq!(DevNum::parse("8:17").unwrap(), dev(8, 17));
    assert_eq!(DevNum::parse(" 253:0\n").unwrap().to_string(), "253:0");
    for bad in ["x:1", "8", "8:", ":1", "8:1:2", "-1:0", "4294967296:0", ""] {
        assert!(DevNum::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn device_numbers_round_trip_through_the_kernel_s_encodings() {
    for d in [dev(0, 0), dev(8, 1), dev(259, 3), dev(4095, (1 << 20) - 1), dev(7, 256)] {
        assert_eq!(DevNum::from_raw(d.raw()), d);
        assert_eq!(DevNum::decode(d.encode().unwrap()).unwrap(), d);
    }
    // new_encode_dev: the low minor byte, then the major, then the rest.
    assert_eq!(dev(8, 1).encode().unwrap(), 0x801);
    assert_eq!(dev(254, 0x12345).encode().unwrap(), 0x1230_fe45);
    assert!(dev(4096, 0).encode().is_err());
    assert!(dev(0, 1 << 20).encode().is_err());
    assert!(DevNum::decode(1 << 32).is_err());
}

#[test]
fn partitions_lead_to_their_disk_and_disks_to_none() {
    let (_dir, sys) = sysfs();
    assert_eq!(sys.parent(dev(253, 1)).unwrap(), Some(dev(253, 0)));
    assert_eq!(sys.parent(dev(253, 0)).unwrap(), None);
    assert!(sys.parent(dev(9, 9)).is_err(), "an unknown device is an error");
}

#[test]
fn hardware_is_found_below_a_disk_or_its_partition_only() {
    let (_dir, sys) = sysfs();
    for hardware in [dev(253, 0), dev(253, 2), dev(259, 0)] {
        assert!(sys.is_hardware(hardware).unwrap(), "{hardware}");
    }
    for virtual_device in [dev(254, 0), dev(7, 0)] {
        assert!(!sys.is_hardware(virtual_device).unwrap(), "{virtual_device}");
    }
    assert!(sys.is_hardware(dev(9, 9)).is_err());
}

#[test]
fn attributes_read_as_they_are_or_fail() {
    let (dir, sys) = sysfs();
    assert_eq!(sys.number(dev(253, 2), "partition").unwrap(), 2);
    assert_eq!(sys.number(dev(253, 0), "size").unwrap(), 2048);
    assert!(sys.number(dev(253, 0), "partition").is_err());
    assert_eq!(sys.number(dev(253, 0), "ro").unwrap(), 0);
    std::fs::write(dir.path().join("devices/pci0/vda/size"), "many\n").unwrap();
    assert!(sys.number(dev(253, 0), "size").is_err());
}

#[test]
fn the_device_list_comes_sorted() {
    let (_dir, sys) = sysfs();
    let names: Vec<(DevNum, String)> = sys.devices().unwrap();
    assert_eq!(
        names,
        vec![
            (dev(7, 0), "loop0".to_string()),
            (dev(253, 0), "vda".to_string()),
            (dev(253, 1), "vda1".to_string()),
            (dev(253, 2), "vda2".to_string()),
            (dev(254, 0), "dm-0".to_string()),
            (dev(259, 0), "nvme0n1".to_string()),
        ]
    );
}

#[test]
fn a_device_with_a_bad_number_spoils_the_list() {
    let (dir, sys) = sysfs();
    std::fs::write(dir.path().join("devices/virtual/loop0/dev"), "loop\n").unwrap();
    assert!(sys.devices().is_err());
}

/// The path disk of an NVMe drive that native multipath took over has no
/// number and is hidden. Its multipath disk is an ordinary entry.
#[test]
fn only_a_device_the_kernel_hides_may_lack_its_number() {
    let (dir, sys) = sysfs();
    let all = sys.devices().unwrap();
    let path = dir.path().join("class/block/nvme1c1n1");
    std::fs::create_dir(&path).unwrap();
    assert!(sys.devices().is_err(), "no `hidden` file");
    for (hidden, passes) in [("0\n", false), ("\n", false), ("1\n", true)] {
        std::fs::write(path.join("hidden"), hidden).unwrap();
        assert_eq!(sys.devices().is_ok(), passes, "{hidden:?}");
    }
    assert_eq!(sys.devices().unwrap(), all);
    // One with a number is listed, whatever `hidden` says, or spoils the
    // list when the number is bad.
    std::fs::write(path.join("dev"), "259:7\n").unwrap();
    assert_eq!(sys.devices().unwrap().last().unwrap().0, dev(259, 7));
    std::fs::write(path.join("dev"), "none\n").unwrap();
    assert!(sys.devices().is_err());
}

#[test]
fn the_tpm_devices_are_read_from_both_classes_or_fail() {
    let dir = tempfile::tempdir().unwrap();
    let sys = Sysfs { root: dir.path().to_path_buf() };
    // A kernel without TPM classes has none.
    assert_eq!(sys.tpm_devices().unwrap(), []);
    for (class, name, dev) in [("tpm", "tpm0", "10:224\n"), ("tpmrm", "tpmrm0", "253:65536\n")] {
        let at = dir.path().join("class").join(class).join(name);
        std::fs::create_dir_all(&at).unwrap();
        std::fs::write(at.join("dev"), dev).unwrap();
    }
    assert_eq!(sys.tpm_devices().unwrap(), [dev(10, 224), dev(253, 65536)]);
    // A device without its number, or with a bad one, fails.
    let bad = dir.path().join("class/tpm/tpm1");
    std::fs::create_dir_all(&bad).unwrap();
    assert!(sys.tpm_devices().is_err());
    std::fs::write(bad.join("dev"), "tpm\n").unwrap();
    assert!(sys.tpm_devices().is_err());
    std::fs::remove_dir_all(&bad).unwrap();
    // A class that is not a directory fails.
    std::fs::remove_dir_all(dir.path().join("class/tpmrm")).unwrap();
    std::fs::write(dir.path().join("class/tpmrm"), "").unwrap();
    assert!(sys.tpm_devices().is_err());
}
