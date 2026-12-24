// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

/// The address of the fake machine's graphics.
const GRAPHICS: &str = "0000:c1:00.0";

/// A PCI function of the fake sysfs at `root`: `address` below `parent` (a
/// path under `devices`), with its `vendor`, its `class` and a group of its
/// own of type `kind`.
fn function(root: &Path, parent: &str, address: &str, vendor: &str, class: &str, kind: &str) {
    let place = root.join("devices").join(parent).join(address);
    std::fs::create_dir_all(&place).expect("mkdir");
    std::fs::write(place.join("vendor"), format!("{vendor}\n")).expect("write");
    std::fs::write(place.join("class"), format!("{class}\n")).expect("write");
    let group = root.join("kernel/iommu_groups").join(address.replace([':', '.'], ""));
    std::fs::create_dir_all(&group).expect("mkdir");
    std::fs::write(group.join("type"), format!("{kind}\n")).expect("write");
    symlink(&group, place.join("iommu_group")).expect("symlink");
    std::fs::create_dir_all(root.join("bus/pci/devices")).expect("mkdir");
    symlink(&place, root.join("bus/pci/devices").join(address)).expect("symlink");
}

/// A fake sysfs of an AMD laptop: the IOMMU unit `unit`, a port of the
/// processor (00:08.1) with the graphics below it, of `vendor` and `class`
/// in a group of type `kind`, and a translated NVMe controller (01:00.0)
/// with the disk. Returns the root and the disk's directory.
fn machine(unit: &str, vendor: &str, class: &str, kind: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("a directory");
    let root = dir.path();
    std::fs::create_dir_all(root.join("class/iommu").join(unit)).expect("mkdir");
    function(root, "pci0000:00", "0000:00:08.1", "0x1022", "0x060400", "DMA-FQ");
    function(root, "pci0000:00/0000:00:08.1", GRAPHICS, vendor, class, kind);
    function(root, "pci0000:00", "0000:00:02.4", "0x1022", "0x060400", "DMA-FQ");
    function(root, "pci0000:00/0000:00:02.4", "0000:01:00.0", "0x144d", "0x010802", "DMA-FQ");
    let disk = root.join("devices/pci0000:00/0000:00:02.4/0000:01:00.0/nvme/nvme0/nvme0n1");
    std::fs::create_dir_all(&disk).expect("mkdir");
    (dir, disk)
}

/// An APU as Linux 7.4 leaves it: an AMD IOMMU, the graphics in an
/// `identity` group.
fn apu() -> (tempfile::TempDir, PathBuf) {
    machine("ivhd0", "0x1002", "0x030000", "identity")
}

/// The refusal's text on a kernel of release `release`.
fn text(sys: &Path, disk: &Path, release: &str) -> String {
    let refusal = check_on(sys, disk, release).expect_err("a refusal");
    assert_eq!(refusal.id, "iommu-off", "{release}");
    refusal.to_string()
}

/// Whether a text is the one that names the older kernels.
fn names_older_kernels(text: &str) -> bool {
    text.contains("start this system with an older kernel")
}

#[test]
fn linux_7_4_and_newer_hold_the_rule() {
    for release in ["7.4.0", "7.4.0-arch1-1", "7.4-rc2", "7.4.3-200.fc43.x86_64", "7.10.2", "8.0.1"]
    {
        assert_eq!(holds_the_rule(release), Some(true), "{release}");
    }
    for release in
        ["7.3.11", "7.3.11-arch1-1", "6.18.71", "6.12.123+deb13-amd64", "6.19.14", "7.0.14"]
    {
        assert_eq!(holds_the_rule(release), Some(false), "{release}");
    }
    for release in ["", "7", "7.x", "x.4", "next", "v7.3.1"] {
        assert_eq!(holds_the_rule(release), None, "{release}");
    }
}

#[test]
fn amd_graphics_on_7_4_are_refused_with_the_kernels_that_work() {
    let (dir, disk) = apu();
    for release in ["7.4.0", "7.4.2-arch1-1", "7.5.1"] {
        let text = text(dir.path(), &disk, release);
        assert!(names_older_kernels(&text), "{text}");
        for words in [GRAPHICS, release, "Linux 7.4", "6.18", "6.12", "7.3", "iommu=pt"] {
            assert!(text.contains(words), "{words}: {text}");
        }
        assert!(text.contains("amd_iommu=force_isolation no longer changes that"), "{text}");
        // The general text's remedy is not given: it does not work here.
        assert!(!text.contains("intel_iommu=on"), "{text}");
    }
}

#[test]
fn a_release_is_printed_escaped() {
    let (dir, disk) = apu();
    let text = text(dir.path(), &disk, "7.4.0\u{1b}[2J");
    assert!(names_older_kernels(&text) && !text.contains('\u{1b}'), "{text:?}");
}

#[test]
fn an_older_kernel_keeps_the_general_text() {
    let (dir, disk) = apu();
    for release in ["7.3.11", "6.18.71", "6.12.123", "not a release"] {
        let text = text(dir.path(), &disk, release);
        assert!(!names_older_kernels(&text), "{text}");
        assert!(text.contains("amd_iommu=force_isolation") && text.contains(GRAPHICS), "{text}");
    }
}

#[test]
fn the_other_display_class_is_taken_and_others_are_not() {
    let (dir, disk) = machine("ivhd0", "0x1002", "0x038000", "identity");
    assert!(names_older_kernels(&text(dir.path(), &disk, "7.4.0")));
    // A 3D controller, another vendor's graphics and AMD's other functions
    // are outside the kernel's rule: the command line decides for them.
    for (vendor, class) in [
        ("0x1002", "0x030200"),
        ("0x10de", "0x030000"),
        ("0x8086", "0x030000"),
        ("0x1002", "0x040300"),
        ("0x1022", "0x030000"),
    ] {
        let (dir, disk) = machine("ivhd0", vendor, class, "identity");
        let text = text(dir.path(), &disk, "7.4.0");
        assert!(!names_older_kernels(&text) && text.contains("intel_iommu=on"), "{class}: {text}");
    }
}

#[test]
fn a_card_below_its_own_switch_keeps_the_general_text() {
    let (dir, disk) = apu();
    std::fs::write(dir.path().join("devices/pci0000:00/0000:00:08.1/vendor"), "0x1002\n")
        .expect("write");
    assert!(!names_older_kernels(&text(dir.path(), &disk, "7.4.0")));
}

#[test]
fn graphics_on_the_root_bus_are_taken() {
    let (dir, disk) = apu();
    function(dir.path(), "pci0000:00", "0000:00:01.0", "0x1002", "0x030000", "identity");
    std::fs::write(dir.path().join("kernel/iommu_groups/0000c1000/type"), "DMA\n").expect("write");
    let text = text(dir.path(), &disk, "7.4.0");
    assert!(names_older_kernels(&text) && text.contains("0000:00:01.0"), "{text}");
}

#[test]
fn the_first_address_is_named_when_two_are_kept_out() {
    let (dir, disk) = apu();
    function(dir.path(), "pci0000:00", "0000:00:01.0", "0x1002", "0x030000", "identity");
    let text = text(dir.path(), &disk, "7.4.0");
    assert!(text.contains("0000:00:01.0") && !text.contains(GRAPHICS), "{text}");
}

#[test]
fn another_iommu_keeps_the_general_text() {
    // An AMD card on a machine with Intel's IOMMU: its driver has no such
    // rule, so the passthrough comes from the command line.
    let (dir, disk) = machine("dmar0", "0x1002", "0x030000", "identity");
    assert!(!names_older_kernels(&text(dir.path(), &disk, "7.4.0")));
}

#[test]
fn translated_graphics_are_accepted_and_another_refusal_keeps_its_text() {
    // With memory encryption active the kernel translates the graphics.
    let (dir, disk) = machine("ivhd0", "0x1002", "0x030000", "DMA-FQ");
    assert_eq!(check_on(dir.path(), &disk, "7.4.0"), Ok(()));
    assert_eq!(check(dir.path(), &disk), Ok(()));
    // The USB controller in passthrough is the command line's doing.
    function(dir.path(), "pci0000:00", "0000:00:14.0", "0x1022", "0x0c0330", "identity");
    let text = text(dir.path(), &disk, "7.4.0");
    assert!(!names_older_kernels(&text) && text.contains("0000:00:14.0"), "{text}");
}

#[test]
fn the_rule_never_accepts_what_the_check_refuses() {
    // No IOMMU unit at all, on 7.4: refused, with the general text.
    let (dir, disk) = apu();
    std::fs::remove_dir_all(dir.path().join("class/iommu")).expect("rmdir");
    assert!(!names_older_kernels(&text(dir.path(), &disk, "7.4.0")));
    // The running kernel's release, whatever it is, refuses the APU too.
    let (dir, disk) = apu();
    assert_eq!(check(dir.path(), &disk).expect_err("a refusal").id, "iommu-off");
}

#[test]
fn a_fact_that_does_not_read_leaves_the_refusal_its_text() {
    for missing in [
        "devices/pci0000:00/0000:00:08.1/0000:c1:00.0/vendor",
        "devices/pci0000:00/0000:00:08.1/vendor",
        "kernel/iommu_groups/0000c1000/type",
    ] {
        let (dir, disk) = apu();
        std::fs::remove_file(dir.path().join(missing)).expect("rm");
        let text = text(dir.path(), &disk, "7.4.0");
        assert!(!names_older_kernels(&text), "{missing}: {text}");
    }
}

/// An APU as a kernel up to 7.3 leaves it with `amd_iommu=force_isolation`:
/// an AMD IOMMU, the graphics translated.
fn translated_apu() -> (tempfile::TempDir, PathBuf) {
    machine("ivhd0", "0x1002", "0x030000", "DMA-FQ")
}

/// The refusal of a volume's kernel of release `release`, as its text.
fn volume_text(sys: &Path, release: &str) -> String {
    let refusal = check_volume(sys, release).expect_err("a refusal");
    assert_eq!(refusal.id, "kernel-amd-graphics", "{release}");
    refusal.to_string()
}

#[test]
fn a_volume_s_kernel_of_7_4_or_newer_is_refused_on_amd_graphics() {
    let (dir, _) = translated_apu();
    for release in [
        "7.4.0",
        "7.4.0-rc1",
        "7.4-rc2",
        "7.4.2-200.fc43.x86_64",
        "7.4.1-arch1-1",
        "7.10.2",
        "8.0.1",
    ] {
        let text = volume_text(dir.path(), release);
        for words in [GRAPHICS, release, "Linux 7.4", "older than 7.4", "6.18", "6.12", "7.3"] {
            assert!(text.contains(words), "{words}: {text}");
        }
        assert!(
            text.contains("none of the words this kernel is started with changes that"),
            "{text}"
        );
    }
    // The group the running kernel gave is not what is judged.
    let (dir, _) = apu();
    assert!(volume_text(dir.path(), "7.4.0").contains(GRAPHICS));
}

#[test]
fn a_volume_s_kernel_older_than_7_4_is_accepted() {
    for (dir, _) in [translated_apu(), apu()] {
        for release in
            ["7.3.11", "7.3.11-arch1-1", "7.3.8+bpo-amd64", "6.18.71", "6.12.123+deb13-amd64"]
        {
            assert_eq!(check_volume(dir.path(), release), Ok(()), "{release}");
        }
    }
    // Such a kernel has no rule, so nothing of the computer is read for it.
    let nothing = tempfile::tempdir().expect("a directory");
    assert_eq!(check_volume(nothing.path(), "7.3.11"), Ok(()));
}

#[test]
fn a_volume_s_release_that_names_no_version_is_refused_on_amd_graphics() {
    let (dir, _) = translated_apu();
    for release in ["", "next", "7", "v7.3.11", "7.x"] {
        let text = volume_text(dir.path(), release);
        assert!(text.contains("names no version") && text.contains(GRAPHICS), "{text}");
        assert!(!text.contains("changes that"), "{text}");
    }
    let text = volume_text(dir.path(), "7.4.0\u{1b}[2J");
    assert!(!text.contains('\u{1b}'), "{text:?}");
}

#[test]
fn a_volume_s_kernel_is_judged_only_where_the_rule_takes_graphics() {
    // Another IOMMU's driver has no such rule.
    let (dir, _) = machine("dmar0", "0x1002", "0x030000", "DMA-FQ");
    assert_eq!(check_volume(dir.path(), "7.4.0"), Ok(()));
    // A 3D controller, other vendors and AMD's other functions are outside it.
    for (vendor, class) in [
        ("0x1002", "0x030200"),
        ("0x10de", "0x030000"),
        ("0x8086", "0x030000"),
        ("0x1002", "0x040300"),
        ("0x1022", "0x030000"),
    ] {
        let (dir, _) = machine("ivhd0", vendor, class, "DMA-FQ");
        for release in ["7.4.0", "not a release"] {
            assert_eq!(check_volume(dir.path(), release), Ok(()), "{vendor} {class} {release}");
        }
    }
    // So is a card below a switch of its own.
    let (dir, _) = translated_apu();
    std::fs::write(dir.path().join("devices/pci0000:00/0000:00:08.1/vendor"), "0x1002\n")
        .expect("write");
    assert_eq!(check_volume(dir.path(), "7.4.0"), Ok(()));
    // The other display class and graphics on the root bus are inside it.
    let (dir, _) = machine("ivhd0", "0x1002", "0x038000", "DMA-FQ");
    assert!(volume_text(dir.path(), "7.4.0").contains(GRAPHICS));
    let (dir, _) = machine("ivhd0", "0x10de", "0x030000", "DMA-FQ");
    function(dir.path(), "pci0000:00", "0000:00:01.0", "0x1002", "0x030000", "DMA-FQ");
    assert!(volume_text(dir.path(), "7.4.0").contains("0000:00:01.0"));
    // The first address is named when the rule takes two.
    let (dir, _) = translated_apu();
    function(dir.path(), "pci0000:00", "0000:00:01.0", "0x1002", "0x030000", "DMA-FQ");
    let text = volume_text(dir.path(), "7.4.0");
    assert!(text.contains("0000:00:01.0") && !text.contains(GRAPHICS), "{text}");
}

#[test]
fn a_volume_s_kernel_is_refused_where_the_computer_does_not_read() {
    for release in ["7.4.0", "not a release"] {
        // No IOMMU units, and units that are no directory.
        let (dir, _) = translated_apu();
        std::fs::remove_dir_all(dir.path().join("class/iommu")).expect("rmdir");
        assert!(volume_text(dir.path(), release).contains("cannot read the IOMMU units"));
        std::fs::write(dir.path().join("class/iommu"), "").expect("write");
        assert!(volume_text(dir.path(), release).contains("cannot read the IOMMU units"));
        // No list of PCI functions.
        let (dir, _) = translated_apu();
        std::fs::remove_dir_all(dir.path().join("bus/pci/devices")).expect("rmdir");
        assert!(volume_text(dir.path(), release).contains("cannot read the PCI functions"));
        // A function without its vendor or class, and the graphics' bridge
        // without its vendor (a function of its own, read first or not).
        for (missing, address) in [
            ("devices/pci0000:00/0000:00:08.1/0000:c1:00.0/vendor", GRAPHICS),
            ("devices/pci0000:00/0000:00:08.1/0000:c1:00.0/class", GRAPHICS),
            ("devices/pci0000:00/0000:00:02.4/0000:01:00.0/class", "0000:01:00.0"),
            ("devices/pci0000:00/0000:00:08.1/vendor", "0000:"),
        ] {
            let (dir, _) = translated_apu();
            std::fs::remove_file(dir.path().join(missing)).expect("rm");
            let text = volume_text(dir.path(), release);
            let named = text.contains("cannot read the PCI function") && text.contains(address);
            assert!(named, "{missing}: {text}");
        }
    }
}
