// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

fn facts(bios: &str, sys: &str) -> Facts {
    Facts { bios_vendor: bios.into(), sys_vendor: sys.into(), ..Facts::default() }
}

#[test]
fn coreboot_with_its_event_log_refuses_and_gsmi_refuses_anywhere() {
    let elog = Facts { event_log: true, ..facts("coreboot", "Google") };
    assert_eq!(judge(&elog).expect_err("refused").id, "firmware-log");
    let gsmi = Facts { gsmi: true, ..facts("American Megatrends Inc.", "ASUS") };
    assert_eq!(judge(&gsmi).expect_err("refused").id, "firmware-log");
    // coreboot without the table, and the table under other firmware.
    assert_eq!(judge(&facts("coreboot", "Purism")).expect("enters"), None);
    let bios = Facts { event_log: true, ..facts("INSYDE Corp.", "Framework") };
    assert_eq!(judge(&bios).expect("enters"), None);
}

#[test]
fn the_vendors_that_keep_their_own_logs_get_a_notice() {
    for vendor in ["Dell Inc.", "HP", "Hewlett-Packard", "LENOVO"] {
        assert!(judge(&facts("x", vendor)).expect("enters").is_some(), "{vendor}");
    }
    let ec = Facts { chrome_ec: true, ..facts("x", "Google") };
    assert!(judge(&ec).expect("enters").is_some());
    for vendor in ["HPE-like Vendor", "Dellwood", "QEMU", ""] {
        assert_eq!(judge(&facts("x", vendor)).expect("enters"), None, "{vendor}");
    }
}

#[test]
fn facts_are_read_from_sysfs() {
    let dir = tempfile::tempdir().expect("a directory");
    let sys = dir.path();
    std::fs::create_dir_all(sys.join("class/dmi/id")).expect("mkdir");
    std::fs::write(sys.join("class/dmi/id/bios_vendor"), "coreboot\n").expect("write");
    std::fs::write(sys.join("class/dmi/id/sys_vendor"), "Google\n").expect("write");
    std::fs::create_dir_all(sys.join("firmware/dmi/entries/1-0")).expect("mkdir");
    assert!(!read(sys).expect("read").event_log);
    std::fs::create_dir_all(sys.join("firmware/dmi/entries/15-0")).expect("mkdir");
    std::fs::create_dir_all(sys.join("class/chromeos/cros_ec")).expect("mkdir");
    let read = read(sys).expect("read");
    assert_eq!(
        read,
        Facts {
            bios_vendor: "coreboot".into(),
            sys_vendor: "Google".into(),
            event_log: true,
            gsmi: false,
            chrome_ec: true
        }
    );
    assert_eq!(check(sys).expect_err("refused").id, "firmware-log");
}

#[test]
fn a_bare_sysfs_enters_and_an_unreadable_one_refuses() {
    let dir = tempfile::tempdir().expect("a directory");
    assert_eq!(check(dir.path()).expect("enters"), None);
    std::fs::create_dir_all(dir.path().join("class/dmi/id/bios_vendor")).expect("a directory");
    assert_eq!(check(dir.path()).expect_err("refused").id, "unreadable");
}

#[test]
fn an_unreadable_smbios_table_list_refuses() {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(dir.path().join("firmware/dmi")).expect("mkdir");
    std::fs::write(dir.path().join("firmware/dmi/entries"), "").expect("a file, not a directory");
    assert_eq!(check(dir.path()).expect_err("refused").id, "unreadable");
}
