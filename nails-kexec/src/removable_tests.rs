// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

/// A disk's directory in a temporary sysfs, with its `device` link to the
/// last of `above`: the devices from the top down, each with its bus (""
/// for a device with no `subsystem` link).
fn disk(above: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let mut at = dir.path().join("devices");
    for (name, bus) in above {
        at = at.join(name);
        std::fs::create_dir_all(&at).expect("a device");
        if !bus.is_empty() {
            symlink(dir.path().join("bus").join(bus), at.join("subsystem")).expect("bus");
        }
    }
    let disk = at.join("block/sdx");
    std::fs::create_dir_all(&disk).expect("the disk");
    symlink(&at, disk.join("device")).expect("device");
    (dir, disk)
}

const SCSI: [(&str, &str); 3] = [("host6", "scsi"), ("target6:0:0", "scsi"), ("6:0:0:0", "scsi")];

fn scsi_on(above: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
    above.iter().copied().chain(SCSI).collect()
}

#[test]
fn a_scsi_disk_on_a_usb_interface_is_removable() {
    let chain = scsi_on(&[
        ("pci0000:00", ""),
        ("0000:00:14.0", "pci"),
        ("usb2", "usb"),
        ("2-1:1.0", "usb"),
    ]);
    let (_dir, disk) = disk(&chain);
    assert!(removable(&disk));
}

#[test]
fn a_scsi_disk_on_any_other_device_is_not() {
    let sata = scsi_on(&[("0000:00:17.0", "pci"), ("ata1", "")]);
    let hba = scsi_on(&[("0000:03:00.0", "pci")]);
    let virtio = scsi_on(&[("0000:00:05.0", "pci"), ("virtio2", "virtio")]);
    let firewire = scsi_on(&[("0000:05:00.0", "pci"), ("fw1", "firewire"), ("fw1.0", "firewire")]);
    for chain in [sata, hba, virtio, firewire] {
        let (_dir, disk) = disk(&chain);
        assert!(!removable(&disk), "{chain:?}");
    }
}

#[test]
fn the_first_device_above_the_scsi_devices_decides_not_one_further_up() {
    // A SATA port of a controller that hangs off USB in this tree: the port
    // decides.
    let chain = scsi_on(&[("usb2", "usb"), ("2-1:1.0", "usb"), ("ata1", "")]);
    let (_dir, disk) = disk(&chain);
    assert!(!removable(&disk));
}

#[test]
fn a_name_decides_nothing() {
    // Directories named as a USB port's, with no bus: not read as USB.
    let chain = [("usb2", ""), ("2-1:1.0", ""), ("host6", "scsi"), ("6:0:0:0", "scsi")];
    let (_dir, disk) = disk(&chain);
    assert!(!removable(&disk));
    // A disk whose own device has no bus at all.
    let (_dir, disk) = self::disk(&[("usb2", "usb"), ("2-1:1.0", "usb"), ("6:0:0:0", "")]);
    assert!(!removable(&disk));
}

#[test]
fn only_a_card_of_type_sd_is_removable() {
    let card = [("0000:00:1e.0", "pci"), ("mmc_host", ""), ("mmc0", ""), ("mmc0:aaaa", "mmc")];
    for (kind, wanted) in [("SD", true), ("MMC", false), ("SDIO", false), ("SDcombo", false)] {
        let (_dir, disk) = disk(&card);
        std::fs::write(disk.join("device/type"), format!("{kind}\n")).expect("type");
        assert_eq!(removable(&disk), wanted, "{kind}");
    }
    // A card whose type cannot be read.
    let (_dir, disk) = disk(&card);
    assert!(!removable(&disk));
}

#[test]
fn nvme_virtio_and_a_disk_with_no_device_are_not_removable() {
    let nvme = [("0000:02:00.0", "pci"), ("nvme", ""), ("nvme0", "nvme")];
    let virtio = [("0000:00:04.0", "pci"), ("virtio1", "virtio")];
    for chain in [&nvme[..], &virtio[..]] {
        let (_dir, disk) = disk(chain);
        assert!(!removable(&disk), "{chain:?}");
    }
    let dir = tempfile::tempdir().expect("a temporary directory");
    assert!(!removable(dir.path()), "no device link");
}

#[test]
fn a_usb_disks_serial_number_is_its_usb_devices() {
    let chain =
        scsi_on(&[("0000:00:14.0", "pci"), ("usb2", "usb"), ("2-1", "usb"), ("2-1:1.0", "usb")]);
    let (dir, disk) = disk(&chain);
    assert_eq!(serial(&disk), None, "no serial number");
    let device = dir.path().join("devices/0000:00:14.0/usb2/2-1");
    std::fs::write(device.join("serial"), " 4C530001 \n").expect("serial");
    assert_eq!(serial(&disk).as_deref(), Some("4C530001"));
    std::fs::write(device.join("serial"), "\n").expect("serial");
    assert_eq!(serial(&disk), None, "an empty one is none");
    // The interface's own file of that name is not the device's.
    std::fs::remove_file(device.join("serial")).expect("remove");
    std::fs::write(device.join("2-1:1.0/serial"), "other\n").expect("serial");
    assert_eq!(serial(&disk), None);
}

#[test]
fn a_cards_serial_number_is_its_own_and_other_disks_have_none() {
    let card = [("0000:00:1e.0", "pci"), ("mmc_host", ""), ("mmc0", ""), ("mmc0:aaaa", "mmc")];
    let (_dir, disk) = disk(&card);
    std::fs::write(disk.join("device/serial"), "0x1a2b3c4d\n").expect("serial");
    assert_eq!(serial(&disk).as_deref(), Some("0x1a2b3c4d"));
    // A disk on SATA with a file of that name above it.
    let sata = scsi_on(&[("0000:00:17.0", "pci"), ("ata1", "")]);
    let (dir, disk) = self::disk(&sata);
    std::fs::write(dir.path().join("devices/0000:00:17.0/serial"), "x\n").expect("serial");
    assert_eq!(serial(&disk), None);
    let nvme = [("0000:02:00.0", "pci"), ("nvme", ""), ("nvme0", "nvme")];
    let (_dir, disk) = self::disk(&nvme);
    std::fs::write(disk.join("device/serial"), "S4EWNX0M\n").expect("serial");
    assert_eq!(serial(&disk), None);
}
