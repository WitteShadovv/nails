// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn only_output_and_storage_driver_words_are_carried() {
    let line = "BOOT_IMAGE=/k init=/nix/store/x/init quiet loglevel=4 console=ttyS0,115200 \
                nvme_core.default_ps_max_latency_us=0 mitigations=off i8042.debug=1 \
                usb-storage.quirks=\"152d:0578:u\"";
    let dropped = [
        "BOOT_IMAGE=/k",
        "init=/nix/store/x/init",
        "console=ttyS0,115200 (a serial line, which another machine can record)",
        "mitigations=off",
        "i8042.debug=1",
        "usb-storage.quirks=\"152d:0578:u\"",
    ];
    assert_eq!(dropped_words(line), dropped);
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
