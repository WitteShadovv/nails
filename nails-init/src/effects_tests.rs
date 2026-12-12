// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::tripwire::tests::{D0, DISK, World, base};
use std::os::unix::fs::PermissionsExt;

fn put(w: &World, path: &str, text: &str) {
    let path = w.dir.path().join(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[test]
fn a_clean_world_passes_every_row() {
    let w = World::new(1, None);
    assert_eq!(check(&w, &base(), 0), Ok(()));
}

#[test]
fn each_row_fails_on_its_own_effect() {
    type Spoil = fn(&World);
    let cases: [(u8, Spoil); 9] = [
        (1, |w| std::fs::remove_file(w.dir.path().join(format!("sys/dev/block/{DISK}"))).unwrap()),
        (2, |w| w.open.set(true)),
        (2, |w| std::fs::remove_file(w.dir.path().join("proc/devices")).unwrap()),
        (3, |w| std::fs::write(w.sys_dir(D0).join("ro"), "0\n").unwrap()),
        (4, |w| put(w, "sys/kernel/kexec_loaded", "1\n")),
        (4, |w| put(w, "proc/sys/kernel/kexec_load_disabled", "0\n")),
        (5, |w| put(w, "sys/class/firmware-attributes/dell-wmi-sysman/x", "")),
        (6, |w| put(w, "sys/bus/nvmem/devices/cmos_nvram0/force_ro", "0\n")),
        (7, |w| put(w, "sys/bus/pci/drivers/nvme/0000:01:00.0", "")),
    ];
    for (want, spoil) in cases {
        let w = World::new(1, None);
        spoil(&w);
        assert_eq!(check(&w, &base(), 0), Err(Alarm::Effect(want)), "row {want}");
    }
}

#[test]
fn an_empty_firmware_attributes_class_and_the_starting_nvme_count_pass() {
    let w = World::new(1, None);
    std::fs::create_dir_all(w.dir.path().join("sys/class/firmware-attributes")).unwrap();
    put(&w, "sys/bus/pci/drivers/nvme/0000:01:00.0", "");
    put(&w, "sys/bus/pci/drivers/nvme/new_id", "");
    assert_eq!(nvme_bound(&w).unwrap(), 1);
    assert_eq!(check(&w, &base(), 1), Ok(()));
}

#[test]
fn nvmem_is_read_only_by_force_ro_or_by_its_mode() {
    let dir = tempfile::tempdir().unwrap();
    assert!(nvmem_read_only(&dir.path().join("none")).unwrap());
    let a = dir.path().join("a");
    std::fs::create_dir(&a).unwrap();
    std::fs::write(a.join("force_ro"), "0\n").unwrap();
    assert!(!nvmem_read_only(dir.path()).unwrap());
    force_nvmem_read_only(dir.path()).unwrap();
    assert_eq!(std::fs::read_to_string(a.join("force_ro")).unwrap(), "1");
    assert!(nvmem_read_only(dir.path()).unwrap());
    let b = dir.path().join("b");
    std::fs::create_dir(&b).unwrap();
    std::fs::write(b.join("nvmem"), "").unwrap();
    std::fs::set_permissions(b.join("nvmem"), std::fs::Permissions::from_mode(0o644)).unwrap();
    force_nvmem_read_only(dir.path()).unwrap();
    assert!(!nvmem_read_only(dir.path()).unwrap());
    std::fs::set_permissions(b.join("nvmem"), std::fs::Permissions::from_mode(0o444)).unwrap();
    assert!(nvmem_read_only(dir.path()).unwrap());
    std::fs::remove_file(b.join("nvmem")).unwrap();
    assert!(nvmem_read_only(dir.path()).is_err());
}

#[test]
fn arrival_needs_a_real_uid_of_a_user() {
    let w = World::new(1, None);
    assert!(arrived(&w).unwrap());
    put(&w, "proc/812/status", "Uid:\t0\t1000\t1000\t1000\n");
    assert!(!arrived(&w).unwrap());
    put(&w, "proc/813/status", "Uid:\t999\t999\t999\t999\n");
    assert!(!arrived(&w).unwrap());
    put(&w, "proc/814/status", "Uid:\t65534\t65534\t65534\t65534\n");
    assert!(arrived(&w).unwrap());
}
