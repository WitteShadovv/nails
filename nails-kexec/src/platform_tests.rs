// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn a_kernel_that_builds_in_a_kept_out_module_is_refused() {
    let modular = "kernel/drivers/block/loop.ko\nkernel/fs/ext4/ext4.ko\n";
    assert_eq!(built_in(modular), Vec::<&str>::new());
    assert!(check_built_in(Some(modular)).is_ok());
    let built = "kernel/drivers/platform/x86/firmware_attributes_class.ko\nkernel/drivers/firmware/google/gsmi.ko\n";
    assert_eq!(built_in(built), ["firmware_attributes_class", "gsmi"]);
    let refusal = check_built_in(Some(built)).unwrap_err();
    assert_eq!(refusal.id, "platform");
    assert!(refusal.text.contains("firmware_attributes_class and gsmi"), "{}", refusal.text);
    assert_eq!(built_in("kernel/x/firmware-attributes-class.ko"), ["firmware_attributes_class"]);
    // A name that only contains a kept-out one is another module.
    assert_eq!(built_in("kernel/x/gsmi_extra.ko"), Vec::<&str>::new());
}

#[test]
fn a_kernel_with_no_list_of_built_in_modules_is_refused() {
    assert_eq!(check_built_in(None).unwrap_err().id, "platform");
}

#[test]
fn reaching_clients_are_found_in_wants_and_autostart() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    assert_eq!(reaching(root).unwrap(), Vec::<String>::new());
    let wants = root.join("etc/systemd/system/multi-user.target.wants");
    std::fs::create_dir_all(&wants).unwrap();
    std::fs::write(wants.join("syncthing@alice.service"), "").unwrap();
    std::fs::write(wants.join("sshd.service"), "").unwrap();
    let user = root.join("etc/systemd/user/default.target.wants");
    std::fs::create_dir_all(&user).unwrap();
    std::fs::write(user.join("restic-backup.timer"), "").unwrap();
    let autostart = root.join("etc/xdg/autostart");
    std::fs::create_dir_all(&autostart).unwrap();
    std::fs::write(autostart.join("Dropbox.desktop"), "").unwrap();
    std::fs::write(autostart.join("Dropbox.desktop.bak"), "").unwrap();
    assert_eq!(
        reaching(root).unwrap(),
        [
            "dropbox.desktop",
            "dropbox.desktop.bak",
            "restic-backup.timer",
            "syncthing@alice.service"
        ]
    );
    let line = about_reaching(&reaching(root).unwrap()).unwrap();
    assert!(line.starts_with("these start in the session"), "{line}");
    assert_eq!(about_reaching(&[]), None);
}

#[test]
fn a_starter_directory_that_cannot_be_read_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("etc/systemd")).unwrap();
    std::fs::write(dir.path().join("etc/systemd/system"), "").unwrap();
    assert!(reaching(dir.path()).is_err());
}
