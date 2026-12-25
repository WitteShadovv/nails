// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn only_output_and_storage_driver_words_are_carried() {
    let line = "BOOT_IMAGE=/k init=/nix/store/x/init quiet loglevel=4 console=ttyS0,115200 \
                nvme_core.default_ps_max_latency_us=0 mitigations=off i8042.debug=1 \
                usb-storage.quirks=\"152d:0578:u\"";
    let dropped = [
        "console=ttyS0,115200 (a serial line, which another machine can record)",
        "mitigations=off",
        "i8042.debug=1",
        "usb-storage.quirks=\"152d:0578:u\"",
    ];
    assert_eq!(dropped_words(line), dropped);
}

/// Command lines of default installs, some with the words the guide adds:
/// Fedora Workstation, Debian, Arch, NixOS, Ubuntu with kdump-tools, Arch on an
/// encrypted disk, and Fedora on LVM.
const DEFAULTS: [&str; 7] = [
    "BOOT_IMAGE=(hd0,msdos2)/vmlinuz-6.19.10-300.fc44.x86_64 \
     root=UUID=d5044671-80d8-4a79-99c1-4030eac675a2 ro rootflags=subvol=root \
     rd.luks.uuid=luks-d87d47c5-1747-4e20-a72e-a49b49b86c45 rhgb quiet intel_iommu=on \
     amd_iommu=force_isolation erst_disable",
    "BOOT_IMAGE=/vmlinuz-6.12.63+deb13-amd64 root=/dev/mapper/debian--vg-root ro quiet \
     intel_iommu=on erst_disable console=tty0 loglevel=7",
    "BOOT_IMAGE=/boot/vmlinuz-linux root=UUID=d5044671-80d8-4a79-99c1-4030eac675a2 rw \
     net.ifnames=0 rootflags=compress=zstd:1 console=tty0 init_on_free=1",
    "initrd=\\EFI\\nixos\\initrd.efi init=/nix/store/kszx0-nixos-system-decoy-26.11/init \
     root=fstab loglevel=4 lsm=landlock,yama,bpf intel_iommu=on",
    "BOOT_IMAGE=/vmlinuz-6.17.0-8-generic root=/dev/mapper/ubuntu--vg-ubuntu--lv ro quiet \
     splash crashkernel=2G-4G:320M,4G-32G:512M,32G-64G:1024M,64G-128G:2048M,128G-:4096M \
     vt.handoff=7",
    "BOOT_IMAGE=/vmlinuz-linux cryptdevice=UUID=d5044671-80d8-4a79-99c1-4030eac675a2:root \
     root=/dev/mapper/root zswap.enabled=0 rootfstype=ext4 rw loglevel=3 quiet",
    "BOOT_IMAGE=/vmlinuz root=/dev/mapper/fedora-root ro rd.lvm.lv=fedora/root \
     rd.luks.options=discard rd.md=0 resume=/dev/mapper/fedora-swap resume_offset=2048",
];

#[test]
fn a_default_install_has_no_word_the_session_misses() {
    for line in DEFAULTS {
        assert_eq!(dropped_words(line), Vec::<String>::new(), "{line}");
    }
}

/// Only the list of a default NixOS is left out. Whether the session's kernel
/// starts another module depends on how that kernel is built.
#[test]
fn any_other_list_of_security_modules_is_listed() {
    for list in ["landlock,yama,apparmor,bpf", "landlock,yama,bpf,selinux", "landlock", ""] {
        let word = format!("lsm={list}");
        assert_eq!(dropped_words(&format!("root=fstab {word} loglevel=4")), [word]);
    }
}

/// A word for the hardware, or one whose value is not the constant's, is
/// listed on every one of those lines, and so is a name that only begins
/// like one of the system's own.
#[test]
fn a_word_the_session_could_miss_is_listed_beside_the_systems_own() {
    let missed = [
        "i915.enable_psr=0",
        "nvidia-drm.modeset=1",
        "amdgpu.dcdebugmask=0x10",
        "mem_sleep_default=deep",
        "pcie_aspm=off",
        "acpi_osi=Linux",
        "intel_iommu=igfx_off",
        "amd_iommu=pt",
        "iommu=soft",
        "rd.driver.blacklist=nouveau",
        "modprobe.blacklist=nouveau",
        "rootless",
        "luksx=1",
        "rd.luksx.uuid=1",
        "initrd_x=1",
    ];
    for line in DEFAULTS {
        for word in missed {
            assert_eq!(dropped_words(&format!("{line} {word}")), [word], "{line}");
            assert_eq!(dropped_words(&format!("{word} {line}")), [word], "{line}");
        }
    }
}

#[test]
fn options_lines_are_listed_for_the_ram_disk_modules_only() {
    let text = "# x\noptions nvme-core default_ps_max_latency_us=0\noptions kvm nx=1\n\
                blacklist nvme\noptions dm_crypt x=1\n";
    let modules = ["nvme_core".to_string(), "dm-crypt".to_string()];
    let listed = ["options nvme-core default_ps_max_latency_us=0", "options dm_crypt x=1"];
    assert_eq!(module_options(text, &modules), listed);
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::write(dir.path().join("b.conf"), "options dm_crypt b=1\n").expect("b");
    std::fs::write(dir.path().join("a.conf"), "options dm_crypt a=1\n").expect("a");
    std::fs::write(dir.path().join("c.txt"), "options dm_crypt c=1\n").expect("c");
    let dirs = [dir.path().to_str().expect("a path"), "/nonexistent-dir"];
    let found = options_in(&dirs, &modules).expect("read");
    assert_eq!(found, ["options dm_crypt a=1", "options dm_crypt b=1"]);
}

#[test]
fn module_names_come_from_the_file_names() {
    let paths = ["kernel/drivers/block/virtio_blk.ko.xz".to_string(), "x/dm-crypt.ko".to_string()];
    assert_eq!(module_names(&paths), ["virtio_blk", "dm-crypt"]);
}

#[test]
fn a_settings_folder_that_does_not_read_is_an_error() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join("sysctl.d");
    std::fs::write(&file, "").expect("a file where a folder belongs");
    assert!(conf_files(&[file.to_str().expect("a path")]).is_err());
    assert_eq!(conf_files(&["/nonexistent-dir"]).expect("none"), Vec::new());
}

/// A link that leads nowhere is no file; one that is there and does not read
/// is an error, never a setting that is left out.
#[test]
fn a_settings_file_that_does_not_read_is_an_error_and_a_dead_link_is_none() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().to_str().expect("a path");
    std::os::unix::fs::symlink("/nonexistent-file", dir.path().join("a.conf")).expect("a link");
    assert_eq!(conf_files(&[path]).expect("no file"), Vec::new());
    std::fs::create_dir(dir.path().join("b.conf")).expect("mkdir");
    assert!(conf_files(&[path]).is_err());
}
