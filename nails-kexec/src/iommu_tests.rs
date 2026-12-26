// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

/// The address of the fake machine's graphics.
const GRAPHICS: &str = "0000:c1:00.0";

/// The command line of a system whose operator did what the general text says.
const LINE: &str = "BOOT_IMAGE=/vmlinuz ro quiet intel_iommu=on amd_iommu=force_isolation";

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
    let refusal = check_on(sys, disk, release, Some(LINE)).expect_err("a refusal");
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
    assert_eq!(check_on(dir.path(), &disk, "7.4.0", Some(LINE)), Ok(()));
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

/// The address of the integrated graphics of a fake Intel machine.
const INTEL_GRAPHICS: &str = "0000:00:02.0";

/// The address of its camera unit.
const CAMERA: &str = "0000:00:05.0";

/// The group's directory of the function at `address`.
fn group_of(root: &Path, address: &str) -> PathBuf {
    root.join("kernel/iommu_groups").join(address.replace([':', '.'], ""))
}

/// Take the function at `address` out of its group.
fn ungroup(root: &Path, address: &str) {
    let link = root.join("devices/pci0000:00").join(address).join("iommu_group");
    std::fs::remove_file(link).expect("rm");
}

/// A fake sysfs of an Intel laptop as Ubuntu's kernel leaves it: one IOMMU
/// unit, the graphics in no group, a bridge and a translated USB controller
/// and NVMe controller with the disk.
fn intel() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("a directory");
    let root = dir.path();
    std::fs::create_dir_all(root.join("class/iommu/dmar1")).expect("mkdir");
    function(root, "pci0000:00", "0000:00:00.0", "0x8086", "0x060000", "DMA-FQ");
    function(root, "pci0000:00", INTEL_GRAPHICS, "0x8086", "0x030000", "DMA-FQ");
    ungroup(root, INTEL_GRAPHICS);
    function(root, "pci0000:00", "0000:00:14.0", "0x8086", "0x0c0330", "DMA-FQ");
    function(root, "pci0000:00", "0000:00:1d.0", "0x8086", "0x060400", "DMA-FQ");
    function(root, "pci0000:00/0000:00:1d.0", "0000:01:00.0", "0x144d", "0x010802", "DMA-FQ");
    let disk = root.join("devices/pci0000:00/0000:00:1d.0/0000:01:00.0/nvme/nvme0/nvme0n1");
    std::fs::create_dir_all(&disk).expect("mkdir");
    (dir, disk)
}

/// The same laptop with its graphics guarded and a camera unit of class
/// `class` in a group of type `kind`.
fn camera(vendor: &str, class: &str, kind: &str) -> (tempfile::TempDir, PathBuf) {
    let (dir, disk) = intel();
    let place = dir.path().join("devices/pci0000:00").join(INTEL_GRAPHICS);
    symlink(group_of(dir.path(), INTEL_GRAPHICS), place.join("iommu_group")).expect("symlink");
    function(dir.path(), "pci0000:00", CAMERA, vendor, class, kind);
    (dir, disk)
}

/// The refusal's text on Ubuntu's kernel started with `cmdline`.
fn ubuntu_text(sys: &Path, disk: &Path, cmdline: Option<&str>) -> String {
    let refusal = check_on(sys, disk, "7.0.0-56-generic", cmdline).expect_err("a refusal");
    assert_eq!(refusal.id, "iommu-off");
    refusal.to_string()
}

/// Whether a text is one for a device the kernel leaves out by its choice.
fn names_the_choice(text: &str) -> bool {
    text.contains("by its own choice")
}

/// Whether a text is the general one, with its remedy.
fn is_general(text: &str) -> bool {
    !names_the_choice(text) && text.contains("add intel_iommu=on amd_iommu=force_isolation")
}

#[test]
fn intel_graphics_the_kernel_leaves_out_are_refused_with_what_works() {
    for class in ["0x030000", "0x038000"] {
        let (dir, disk) = intel();
        let place = dir.path().join("devices/pci0000:00").join(INTEL_GRAPHICS);
        std::fs::write(place.join("class"), class).expect("write");
        let text = ubuntu_text(dir.path(), &disk, Some(LINE));
        for words in [
            INTEL_GRAPHICS,
            "7.0.0-56-generic",
            "by its own choice, so they reach all memory",
            "no setting of the kernel command line changes that",
            "for this system and for the volume's",
            "a volume made as a copy of this system keeps this kernel",
            "a session with it turns the computer off at its start",
            "Ubuntu's kernel leaves out",
            "the 5th generation and some older ones are left out by every kernel",
            "only another computer helps",
        ] {
            assert!(text.contains(words), "{words}: {text}");
        }
        // The general remedy sends the user in a circle here.
        assert!(!text.contains("intel_iommu=on") && !text.contains("igfx_off"), "{text}");
    }
}

/// The check of the running kernel reads its command line: both texts for
/// left-out graphics hold these words, whatever the line of this computer says.
#[test]
fn the_check_of_the_running_kernel_names_the_choice_too() {
    let (dir, disk) = intel();
    let text = check(dir.path(), &disk).expect_err("a refusal").to_string();
    assert!(names_the_choice(&text), "{text}");
}

#[test]
fn graphics_left_out_by_the_command_line_are_refused_with_the_word_to_remove() {
    let (dir, disk) = intel();
    for line in [
        "ro intel_iommu=igfx_off",
        "ro intel_iommu=on,igfx_off quiet",
        "ro intel_iommu=on intel_iommu=igfx_off",
        "ro intel-iommu=igfx_off",
        "ro intel_iommu=\"on,igfx_off\"",
    ] {
        let text = ubuntu_text(dir.path(), &disk, Some(line));
        for words in [INTEL_GRAPHICS, "remove igfx_off", "have intel_iommu=on", "all memory"] {
            assert!(text.contains(words), "{line}: {words}: {text}");
        }
        assert!(!text.contains("no setting of the kernel command line"), "{text}");
    }
    // Words that do not reach the driver change nothing.
    for line in ["ro igfx_off", "ro iommu=igfx_off", "ro intel_iommu=on -- intel_iommu=igfx_off"] {
        let text = ubuntu_text(dir.path(), &disk, Some(line));
        assert!(text.contains("no setting of the kernel command line"), "{line}: {text}");
    }
}

#[test]
fn an_intel_camera_the_kernel_lets_through_is_refused_with_what_works() {
    let (dir, disk) = camera("0x8086", "0x048000", "identity");
    for line in [LINE, "ro intel_iommu=on,igfx_off"] {
        let text = ubuntu_text(dir.path(), &disk, Some(line));
        for words in [
            CAMERA,
            "7.0.0-56-generic",
            "camera unit",
            "reach all memory by its own choice",
            "no setting of the kernel command line changes that",
            "off in the firmware's settings",
            "for this system and for the volume's",
            "a session with it turns the computer off at its start",
        ] {
            assert!(text.contains(words), "{words}: {text}");
        }
        assert!(!text.contains("intel_iommu=on") && !text.contains("graphics"), "{text}");
    }
}

#[test]
fn graphics_are_named_before_a_camera() {
    let (dir, disk) = intel();
    function(dir.path(), "pci0000:00", CAMERA, "0x8086", "0x048000", "identity");
    let text = ubuntu_text(dir.path(), &disk, Some(LINE));
    assert!(names_the_choice(&text) && text.contains(INTEL_GRAPHICS), "{text}");
    assert!(!text.contains(CAMERA), "{text}");
}

#[test]
fn a_kernel_that_guards_graphics_and_camera_is_accepted() {
    let (dir, disk) = camera("0x8086", "0x048000", "DMA-FQ");
    assert_eq!(check_on(dir.path(), &disk, "7.0.14", Some(LINE)), Ok(()));
}

#[test]
fn a_release_of_a_kernel_that_leaves_a_device_out_is_printed_escaped() {
    for (dir, disk) in [intel(), camera("0x8086", "0x048000", "identity")] {
        let text = text(dir.path(), &disk, "7.0.0\u{1b}[2J");
        assert!(names_the_choice(&text) && !text.contains('\u{1b}'), "{text:?}");
    }
}

#[test]
fn a_second_device_out_of_translation_keeps_the_general_text() {
    // A USB controller in passthrough or in no group: the command line or
    // the firmware is at fault, also when a device of the two kinds is out.
    for (dir, disk) in [intel(), camera("0x8086", "0x048000", "identity")] {
        std::fs::write(group_of(dir.path(), "0000:00:14.0").join("type"), "identity\n")
            .expect("write");
        let text = ubuntu_text(dir.path(), &disk, Some(LINE));
        assert!(is_general(&text), "{text}");
        ungroup(dir.path(), "0000:00:14.0");
        let text = ubuntu_text(dir.path(), &disk, Some(LINE));
        assert!(is_general(&text), "{text}");
    }
}

#[test]
fn nothing_translated_keeps_the_general_text() {
    // Only bridges translate, which the check does not judge.
    for (dir, disk) in [intel(), camera("0x8086", "0x048000", "identity")] {
        for address in ["0000:00:14.0", "0000:01:00.0", INTEL_GRAPHICS] {
            let entry = dir.path().join("bus/pci/devices").join(address);
            if entry.join("iommu_group").exists() {
                std::fs::remove_file(entry).expect("rm");
            }
        }
        let text = ubuntu_text(dir.path(), &disk, Some(LINE));
        assert!(is_general(&text), "{text}");
    }
}

#[test]
fn intel_graphics_in_passthrough_and_other_functions_keep_the_general_text() {
    // Graphics in an identity group come from the command line.
    let (dir, disk) = camera("0x8086", "0x048000", "DMA");
    std::fs::write(group_of(dir.path(), INTEL_GRAPHICS).join("type"), "identity\n").expect("write");
    let text = ubuntu_text(dir.path(), &disk, Some(LINE));
    assert!(is_general(&text) && text.contains(INTEL_GRAPHICS), "{text}");
    // Another vendor's graphics in no group.
    let (dir, disk) = intel();
    let place = dir.path().join("devices/pci0000:00").join(INTEL_GRAPHICS);
    std::fs::write(place.join("vendor"), "0x10de\n").expect("write");
    assert!(is_general(&ubuntu_text(dir.path(), &disk, Some(LINE))));
    // Another vendor's unit, sound, and a group that blocks.
    for (vendor, class, kind) in [
        ("0x1022", "0x048000", "identity"),
        ("0x8086", "0x040300", "identity"),
        ("0x8086", "0x048000", "blocked"),
    ] {
        let (dir, disk) = camera(vendor, class, kind);
        let text = ubuntu_text(dir.path(), &disk, Some(LINE));
        assert!(is_general(&text) && text.contains(CAMERA), "{vendor} {class} {kind}: {text}");
    }
    // A camera unit in no group is not what that rule does.
    let (dir, disk) = camera("0x8086", "0x048000", "DMA");
    ungroup(dir.path(), CAMERA);
    assert!(is_general(&ubuntu_text(dir.path(), &disk, Some(LINE))));
}

#[test]
fn no_intel_iommu_unit_keeps_the_general_text() {
    for unit in [None, Some("ivhd0")] {
        for (dir, disk) in [intel(), camera("0x8086", "0x048000", "identity")] {
            std::fs::remove_dir(dir.path().join("class/iommu/dmar1")).expect("rmdir");
            if let Some(unit) = unit {
                std::fs::create_dir(dir.path().join("class/iommu").join(unit)).expect("mkdir");
            }
            assert!(is_general(&ubuntu_text(dir.path(), &disk, Some(LINE))), "{unit:?}");
        }
    }
}

#[test]
fn a_fact_of_the_intel_rules_that_does_not_read_keeps_the_general_text() {
    // The command line.
    for (dir, disk) in [intel(), camera("0x8086", "0x048000", "identity")] {
        assert!(is_general(&ubuntu_text(dir.path(), &disk, None)));
    }
    // A class, a vendor and a group's type.
    let functions = "devices/pci0000:00";
    for missing in [
        format!("{functions}/{INTEL_GRAPHICS}/vendor"),
        format!("{functions}/{INTEL_GRAPHICS}/class"),
        format!("{functions}/0000:00:14.0/vendor"),
        "kernel/iommu_groups/000000140/type".to_string(),
    ] {
        let (dir, disk) = intel();
        std::fs::remove_file(dir.path().join(&missing)).expect("rm");
        let text = ubuntu_text(dir.path(), &disk, Some(LINE));
        assert!(is_general(&text), "{missing}: {text}");
    }
    let (dir, disk) = camera("0x8086", "0x048000", "identity");
    std::fs::remove_file(dir.path().join(functions).join(CAMERA).join("vendor")).expect("rm");
    assert!(is_general(&ubuntu_text(dir.path(), &disk, Some(LINE))));
}

/// Whether nails-init goes on with this computer: a look that fails stops it
/// like one that finds a function left out.
fn init_goes_on(root: &Path) -> bool {
    matches!(nails_init::steps::translated(root), Ok(true))
}

/// nails-init holds the session's kernel to the entry's rule, in code of its
/// own. A computer the entry accepts must not be one nails-init stops, as
/// long as the kernel is the same.
#[test]
fn nails_init_stops_no_computer_the_entry_accepts() {
    // Every class and group type, on the function that is not the disk's.
    let classes = [
        "0x030000", "0x038000", "0x030200", "0x0c0330", "0x0c0010", "0x048000", "0x040300",
        "0x010802", "0x028000", "0x088000", "0x080600", "0x060000", "0x060400", "0x000000",
        "0xff0000",
    ];
    let kinds = ["DMA", "DMA-FQ", "identity", "blocked", "unmanaged", "unknown", ""];
    let mut accepted = 0;
    for class in classes {
        for kind in kinds {
            let (dir, disk) = camera("0x8086", class, kind);
            let entry = nails_enter::iommu::check(dir.path(), &disk).is_ok();
            assert_eq!(init_goes_on(dir.path()), entry, "{class} {kind:?}");
            accepted += usize::from(entry);
        }
        let (dir, disk) = camera("0x8086", class, "DMA");
        ungroup(dir.path(), CAMERA);
        let entry = nails_enter::iommu::check(dir.path(), &disk).is_ok();
        assert_eq!(init_goes_on(dir.path()), entry, "{class} in no group");
    }
    // Twelve judged classes with two types each, three others with seven.
    assert_eq!(accepted, 12 * 2 + 3 * 7);
}

/// What a kernel leaves out by a rule of its own, on the volume as well as on
/// the decoy, stops the session.
#[test]
fn nails_init_stops_a_kernel_that_leaves_a_device_out() {
    for (dir, _) in [intel(), camera("0x8086", "0x048000", "identity"), apu()] {
        assert!(!init_goes_on(dir.path()));
    }
    for (dir, _) in [translated_apu(), camera("0x8086", "0x048000", "DMA-FQ")] {
        assert!(init_goes_on(dir.path()));
    }
}
