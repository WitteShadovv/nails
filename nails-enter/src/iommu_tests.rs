// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::fs::symlink;

/// A fake sysfs root: the IOMMU units `units`; an iGPU (00:02.0, group 0),
/// an xHCI (00:14.0, group 4), an AHCI controller (00:17.0, group 8) with
/// the disk `sda` below it, a sound card (00:1f.3, group 12) and a root
/// port (00:1c.0, group 9), each
/// group of type `types` (by group). Returns the root and the disk's
/// directory.
fn tree(units: &[&str], types: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("a directory");
    let root = dir.path();
    std::fs::create_dir_all(root.join("class/iommu")).expect("mkdir");
    for unit in units {
        std::fs::create_dir_all(root.join("devices/virtual/iommu").join(unit)).expect("mkdir");
        symlink(root.join("devices/virtual/iommu").join(unit), root.join("class/iommu").join(unit))
            .expect("symlink");
    }
    std::fs::create_dir_all(root.join("bus/pci/devices")).expect("mkdir");
    for (address, class, group) in [
        ("0000:00:02.0", "0x030000", "0"),
        ("0000:00:14.0", "0x0c0330", "4"),
        ("0000:00:17.0", "0x010601", "8"),
        ("0000:00:1f.3", "0x040380", "12"),
        ("0000:00:1c.0", "0x060400", "9"),
    ] {
        let function = root.join("devices/pci0000:00").join(address);
        std::fs::create_dir_all(&function).expect("mkdir");
        std::fs::write(function.join("class"), format!("{class}\n")).expect("write");
        let group_dir = root.join("kernel/iommu_groups").join(group);
        std::fs::create_dir_all(&group_dir).expect("mkdir");
        let kind = types.iter().find(|(g, _)| *g == group).map_or("DMA-FQ", |(_, t)| t);
        std::fs::write(group_dir.join("type"), format!("{kind}\n")).expect("write");
        symlink(&group_dir, function.join("iommu_group")).expect("symlink");
        symlink(&function, root.join("bus/pci/devices").join(address)).expect("symlink");
    }
    let disk =
        root.join("devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sda");
    std::fs::create_dir_all(&disk).expect("mkdir");
    (dir, disk)
}

fn id(result: Result<(), Refusal>) -> String {
    result.expect_err("a refusal").id.to_string()
}

#[test]
fn translated_groups_pass() {
    for kind in ["DMA", "DMA-FQ"] {
        let (dir, disk) = tree(&["dmar0", "dmar1"], &[("0", kind), ("4", kind), ("8", kind)]);
        assert_eq!(check(dir.path(), &disk), Ok(()), "{kind}");
    }
}

#[test]
fn no_iommu_unit_refuses_and_says_how_to_turn_it_on() {
    let (dir, disk) = tree(&[], &[]);
    let refusal = check(dir.path(), &disk).expect_err("a refusal");
    assert_eq!(refusal.id, "iommu-off");
    let text = refusal.to_string();
    for words in [
        "VT-d",
        "add intel_iommu=on amd_iommu=force_isolation to the kernel command line",
        "with /etc/kernel/cmdline",
        "do not use iommu=pt",
        "passthrough",
    ] {
        assert!(text.contains(words), "{text}");
    }
    // A kernel without the class at all is the same.
    std::fs::remove_dir_all(dir.path().join("class/iommu")).expect("rmdir");
    assert_eq!(id(check(dir.path(), &disk)), "iommu-off");
}

#[test]
fn a_passthrough_group_of_a_bus_master_refuses() {
    for group in ["0", "4", "8", "12"] {
        for kind in ["identity", "blocked", "unmanaged", "", "dma"] {
            let (dir, disk) = tree(&["dmar0"], &[(group, kind)]);
            let refusal = check(dir.path(), &disk).expect_err("a refusal");
            assert_eq!(refusal.id, "iommu-off", "{group} {kind}");
            assert!(refusal.to_string().contains("iommu=pt"), "{refusal}");
        }
    }
}

#[test]
fn a_bridge_s_passthrough_group_does_not_count() {
    let (dir, disk) = tree(&["dmar0"], &[("9", "identity")]);
    assert_eq!(check(dir.path(), &disk), Ok(()));
}

/// Adds the PCI function `address` of class `class` in group `group` (of
/// type `kind`) to the tree at `root`, below `parent`; returns its path.
fn add(
    root: &Path,
    parent: &str,
    address: &str,
    class: &str,
    group: Option<(&str, &str)>,
) -> PathBuf {
    let function = root.join("devices").join(parent).join(address);
    std::fs::create_dir_all(&function).expect("mkdir");
    std::fs::write(function.join("class"), format!("{class}\n")).expect("write");
    if let Some((group, kind)) = group {
        let dir = root.join("kernel/iommu_groups").join(group);
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("type"), format!("{kind}\n")).expect("write");
        symlink(&dir, function.join("iommu_group")).expect("symlink");
    }
    symlink(&function, root.join("bus/pci/devices").join(address)).expect("symlink");
    function
}

#[test]
fn every_bus_master_class_is_judged_and_named() {
    for (class, words) in [
        ("0x030000", "display"),
        ("0x030200", "display"),
        ("0x038000", "display"),
        ("0x0c0330", "USB"),
        ("0x0c0320", "USB"),
        ("0x0c0340", "USB"),
        ("0x0c0010", "FireWire"),
        ("0x088000", "Thunderbolt"),
        ("0x010802", "storage"),
        ("0x010601", "storage"),
        ("0x080501", "PCI function"),
        ("0x020000", "PCI function"),
    ] {
        for group in [Some(("40", "identity")), None] {
            let (dir, disk) = tree(&["dmar0"], &[]);
            add(dir.path(), "pci0000:00", "0000:05:00.0", class, group);
            let refusal = check(dir.path(), &disk).expect_err("a refusal");
            assert_eq!(refusal.id, "iommu-off", "{class}");
            let text = refusal.to_string();
            assert!(text.contains(words) && text.contains("0000:05:00.0"), "{class}: {text}");
        }
        let (dir, disk) = tree(&["dmar0"], &[]);
        add(dir.path(), "pci0000:00", "0000:05:00.0", class, Some(("40", "DMA")));
        assert_eq!(check(dir.path(), &disk), Ok(()), "{class}");
    }
    // Bridges and the IOMMU itself are not judged.
    for class in ["0x060000", "0x060100", "0x080600"] {
        let (dir, disk) = tree(&["dmar0"], &[]);
        add(dir.path(), "pci0000:00", "0000:05:00.0", class, None);
        assert_eq!(check(dir.path(), &disk), Ok(()), "{class}");
    }
}

#[test]
fn a_disk_controller_in_no_group_refuses_even_below_a_translated_bridge() {
    let (dir, _) = tree(&["dmar0"], &[]);
    let nvme = dir.path().join("devices/pci0000:00/0000:00:1c.0/0000:06:00.0");
    std::fs::create_dir_all(&nvme).expect("mkdir");
    let disk = nvme.join("nvme/nvme0/nvme0n1");
    std::fs::create_dir_all(&disk).expect("mkdir");
    let refusal = check(dir.path(), &disk).expect_err("a refusal");
    assert_eq!(refusal.id, "iommu-off");
    let text = refusal.to_string();
    assert!(text.contains("disk controller 0000:06:00.0 is in no IOMMU group"), "{text}");
    assert!(text.contains("amd_iommu=force_isolation"), "{text}");
}

#[test]
fn what_does_not_read_refuses() {
    // A checked device without a group.
    let (dir, disk) = tree(&["dmar0"], &[]);
    std::fs::remove_file(dir.path().join("devices/pci0000:00/0000:00:14.0/iommu_group"))
        .expect("rm");
    assert_eq!(id(check(dir.path(), &disk)), "iommu-off");
    // A group without its type.
    let (dir, disk) = tree(&["dmar0"], &[]);
    std::fs::remove_file(dir.path().join("kernel/iommu_groups/0/type")).expect("rm");
    assert_eq!(id(check(dir.path(), &disk)), "iommu-off");
    // A PCI function without its class.
    let (dir, disk) = tree(&["dmar0"], &[]);
    std::fs::remove_file(dir.path().join("devices/pci0000:00/0000:00:1f.3/class")).expect("rm");
    assert_eq!(id(check(dir.path(), &disk)), "iommu-off");
    // No PCI device list.
    let (dir, disk) = tree(&["dmar0"], &[]);
    std::fs::remove_dir_all(dir.path().join("bus/pci/devices")).expect("rm");
    assert_eq!(id(check(dir.path(), &disk)), "iommu-off");
    // A class that is not a directory.
    let (dir, disk) = tree(&["dmar0"], &[]);
    std::fs::remove_dir_all(dir.path().join("class/iommu")).expect("rm");
    std::fs::write(dir.path().join("class/iommu"), "").expect("write");
    assert_eq!(id(check(dir.path(), &disk)), "iommu-off");
}

#[test]
fn a_disk_on_no_pci_controller_refuses() {
    let (dir, _) = tree(&["dmar0"], &[]);
    let disk = dir.path().join("devices/virtual/block/loop0");
    std::fs::create_dir_all(&disk).expect("mkdir");
    assert_eq!(id(check(dir.path(), &disk)), "iommu-off");
}

/// The kernel puts a function behind a VMD controller in the VMD's group
/// (its DMA alias is the VMD), so the disk's own function carries the group.
#[test]
fn a_disk_behind_vmd_is_judged_by_the_vmd_s_group() {
    let (dir, _) = tree(&["dmar0"], &[]);
    let vmd = add(dir.path(), "pci0000:00", "0000:00:0e.0", "0x010400", Some(("3", "DMA")));
    let nvme = vmd.join("pci10000:e1/10000:e1:00.0");
    std::fs::create_dir_all(&nvme).expect("mkdir");
    symlink(dir.path().join("kernel/iommu_groups/3"), nvme.join("iommu_group")).expect("symlink");
    let disk = nvme.join("nvme/nvme0/nvme0n1");
    std::fs::create_dir_all(&disk).expect("mkdir");
    assert_eq!(check(dir.path(), &disk), Ok(()));
    std::fs::write(dir.path().join("kernel/iommu_groups/3/type"), "identity\n").expect("write");
    assert_eq!(id(check(dir.path(), &disk)), "iommu-off");
}

#[test]
fn pci_addresses_are_told_apart() {
    for name in ["0000:00:17.0", "10000:e1:00.0", "0000:03:00.7"] {
        assert!(is_pci_address(name), "{name}");
    }
    for name in ["pci0000:00", "ata1", "0000:00:17", "0000:00:17.x", "host0", "0:0:0:0", ""] {
        assert!(!is_pci_address(name), "{name}");
    }
}
