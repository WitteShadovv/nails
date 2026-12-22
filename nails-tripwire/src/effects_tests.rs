// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::tests::{D0, DISK, World, base};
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
        // A device with neither force_ro nor an nvmem file cannot be made
        // read-only.
        (6, |w| put(w, "sys/bus/nvmem/devices/eeprom0/x", "")),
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
    assert!(!nvmem_read_only(dir.path()).unwrap());
    // A kernel without force_ro (6.8): the write bits go, the rest stays.
    force_nvmem_read_only(dir.path()).unwrap();
    let mode = std::fs::metadata(b.join("nvmem")).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o444);
    assert!(nvmem_read_only(dir.path()).unwrap());
    std::fs::set_permissions(b.join("nvmem"), std::fs::Permissions::from_mode(0o600)).unwrap();
    force_nvmem_read_only(dir.path()).unwrap();
    let mode = std::fs::metadata(b.join("nvmem")).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o400);
    std::fs::remove_file(b.join("nvmem")).unwrap();
    assert!(nvmem_read_only(dir.path()).is_err());
}

#[test]
fn arrival_needs_a_user_uid_in_a_login_session() {
    let w = World::new(1, None);
    assert!(arrived(&w).unwrap());
    let session = "0::/user.slice/user-1000.slice/session-2.scope\n";
    let cases = [
        // The real UID decides, not the effective one.
        ("Uid:\t0\t1000\t1000\t1000\n", session, false),
        ("Uid:\t999\t999\t999\t999\n", session, false),
        ("Uid:\t60000\t60000\t60000\t60000\n", session, true),
        // nobody, a dynamic user, a build user.
        ("Uid:\t65534\t65534\t65534\t65534\n", session, false),
        ("Uid:\t61184\t61184\t61184\t61184\n", session, false),
        (
            "Uid:\t1000\t1000\t1000\t1000\n",
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice\n",
            false,
        ),
        ("Uid:\t1000\t1000\t1000\t1000\n", "0::/system.slice/display-manager.service\n", false),
        ("Uid:\tx\n", session, false),
        // Both ends of the scope's name count.
        ("Uid:\t1000\t1000\t1000\t1000\n", "0::/user.slice/session-2.service\n", false),
        ("Uid:\t1000\t1000\t1000\t1000\n", "0::/user.slice/app-2.scope\n", false),
    ];
    for (status, cgroup, want) in cases {
        put(&w, "proc/812/status", status);
        put(&w, "proc/812/cgroup", cgroup);
        assert_eq!(arrived(&w).unwrap(), want, "{status:?} {cgroup:?}");
    }
    // A process without its cgroup file is skipped.
    put(&w, "proc/812/status", "Uid:\t1000\t1000\t1000\t1000\n");
    std::fs::remove_file(w.dir.path().join("proc/812/cgroup")).unwrap();
    assert!(!arrived(&w).unwrap());
}

#[test]
fn a_device_that_comes_later_is_forced_and_one_that_stays_writable_alarms() {
    let w = World::new(1, None);
    put(&w, "sys/bus/nvmem/devices/nvm_non_active0/force_ro", "0\n");
    assert_eq!(check(&w, &base(), 0), Ok(()));
    let forced = w.dir.path().join("sys/bus/nvmem/devices/nvm_non_active0/force_ro");
    assert_eq!(std::fs::read_to_string(forced).unwrap().trim(), "1");
    // A late device on a kernel without force_ro loses its write bits.
    let w = World::new(1, None);
    put(&w, "sys/bus/nvmem/devices/eeprom0/nvmem", "");
    let nvmem = w.dir.path().join("sys/bus/nvmem/devices/eeprom0/nvmem");
    std::fs::set_permissions(&nvmem, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(check(&w, &base(), 0), Ok(()));
    assert_eq!(std::fs::metadata(&nvmem).unwrap().permissions().mode() & 0o777, 0o400);
    // One that stays writable alarms: neither force_ro nor an nvmem file.
    let w = World::new(1, None);
    put(&w, "sys/bus/nvmem/devices/eeprom1/x", "");
    assert_eq!(check(&w, &base(), 0), Err(Alarm::Effect(6)));
}

#[test]
fn a_file_where_a_directory_should_be_is_an_error_not_nothing() {
    let w = World::new(1, None);
    put(&w, "sys/class/firmware-attributes", "");
    assert_eq!(check(&w, &base(), 0), Err(Alarm::Effect(5)));
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a"), "").unwrap();
    assert!(nvmem_read_only(dir.path()).is_err());
    assert!(force_nvmem_read_only(dir.path()).is_err());
}

#[test]
fn a_force_ro_that_cannot_be_read_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("a/force_ro")).unwrap();
    // A read-only nvmem file beside it does not excuse it.
    std::fs::write(dir.path().join("a/nvmem"), "").unwrap();
    let nvmem = dir.path().join("a/nvmem");
    std::fs::set_permissions(nvmem, std::fs::Permissions::from_mode(0o444)).unwrap();
    assert!(nvmem_read_only(dir.path()).is_err());
    assert!(force_nvmem_read_only(dir.path()).is_err());
}

#[test]
fn a_force_ro_that_reads_1_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a/force_ro");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "1\n").unwrap();
    let before = std::fs::metadata(&path).unwrap().modified().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    force_nvmem_read_only(dir.path()).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "1\n");
    assert_eq!(std::fs::metadata(&path).unwrap().modified().unwrap(), before);
}

#[test]
fn the_arrival_names_a_bound_display_and_wifi_and_is_recorded() {
    let w = World::new(1, None);
    assert_eq!(arrival(&w), "arrived display=0 wifi=0");
    put(&w, "sys/class/drm/card0/dev", "226:0\n");
    put(&w, "sys/class/drm/card0/device/driver/x", "");
    put(&w, "sys/class/net/wlan0/wireless/x", "");
    assert_eq!(arrival(&w), "arrived display=1 wifi=0");
    put(&w, "sys/class/net/wlan0/device/driver/x", "");
    assert_eq!(arrival(&w), "arrived display=1 wifi=1");
    // No journal: nothing is written, and it is no error.
    record(&w, "no-arrival").recv().unwrap();
    assert!(!w.dir.path().join("var/lib/entry/journal").exists());
    put(&w, "var/lib/entry/journal", "attempted running=a entered=b firmware=c\n");
    record(&w, "arrived display=1 wifi=1").recv().unwrap();
    let text = std::fs::read_to_string(w.dir.path().join("var/lib/entry/journal")).unwrap();
    assert!(text.ends_with("firmware=c\n\narrived display=1 wifi=1\n"));
}

#[test]
fn force_ro_alone_is_not_enough_and_the_write_bits_go_on_every_kernel() {
    // 6.11.0 to 6.12.4 show force_ro 1 and still write.
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    std::fs::create_dir(&a).unwrap();
    std::fs::write(a.join("force_ro"), "1\n").unwrap();
    std::fs::write(a.join("nvmem"), "").unwrap();
    std::fs::set_permissions(a.join("nvmem"), std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(!nvmem_read_only(dir.path()).unwrap());
    force_nvmem_read_only(dir.path()).unwrap();
    assert_eq!(std::fs::metadata(a.join("nvmem")).unwrap().permissions().mode() & 0o777, 0o400);
    assert!(nvmem_read_only(dir.path()).unwrap());
}

#[test]
fn the_parents_compat_eeprom_and_fram_files_lose_their_write_bits() {
    // /sys/bus/nvmem/devices/0-00500 links to the at24 device's child; the
    // at24 device keeps its old eeprom file beside it.
    let root = tempfile::tempdir().unwrap();
    let parent = root.path().join("devices/0-0050");
    std::fs::create_dir_all(parent.join("0-00500")).unwrap();
    for file in ["0-00500/nvmem", "eeprom", "fram"] {
        std::fs::write(parent.join(file), "").unwrap();
        std::fs::set_permissions(parent.join(file), std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    let bus = root.path().join("bus");
    std::fs::create_dir(&bus).unwrap();
    std::os::unix::fs::symlink("../devices/0-0050/0-00500", bus.join("0-00500")).unwrap();
    std::fs::set_permissions(parent.join("0-00500/nvmem"), std::fs::Permissions::from_mode(0o400))
        .unwrap();
    assert!(!nvmem_read_only(&bus).unwrap());
    force_nvmem_read_only(&bus).unwrap();
    for file in ["0-00500/nvmem", "eeprom", "fram"] {
        let mode = std::fs::metadata(parent.join(file)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o400, "{file}");
    }
    assert!(nvmem_read_only(&bus).unwrap());
}
