// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

fn facts(bios: &str, sys: &str) -> Facts {
    Facts { bios_vendor: bios.into(), sys_vendor: sys.into(), ..Facts::default() }
}

/// An SMBIOS structure of `kind` with a formatted area of `len` bytes, the
/// byte `format` at offset 0x14 where there is one, and `strings`.
fn structure(kind: u8, len: u8, format: u8, strings: &[&str]) -> Vec<u8> {
    let mut out = vec![0u8; usize::from(len)];
    out[0] = kind;
    out[1] = len;
    if usize::from(len) > 0x14 {
        out[0x14] = format;
    }
    if strings.is_empty() {
        out.extend_from_slice(&[0, 0]);
    } else {
        for text in strings {
            out.extend_from_slice(text.as_bytes());
            out.push(0);
        }
        out.push(0);
    }
    out
}

fn table(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out: Vec<u8> = parts.concat();
    out.extend(structure(127, 4, 0, &[]));
    out
}

#[test]
fn type_15_structures_are_found_past_strings_and_the_end_stops_the_walk() {
    let bios = structure(0, 24, 0, &["coreboot", "4.22"]);
    let log = structure(15, 0x17, COREBOOT_LOG, &[]);
    let other = structure(15, 0x17, 0x01, &[]);
    let table = table(&[bios, log, other]);
    assert_eq!(event_logs(&table), Some(vec![COREBOOT_LOG, 0x01]));
    let mut after = table.clone();
    after.extend(structure(15, 0x17, 0x77, &[]));
    assert_eq!(event_logs(&after), Some(vec![COREBOOT_LOG, 0x01]), "nothing after type 127");
    assert_eq!(event_logs(&self::table(&[])), Some(vec![]));
}

#[test]
fn a_table_that_does_not_parse_is_none() {
    assert_eq!(event_logs(&[15, 2, 0, 0]), None, "a length under 4");
    assert_eq!(event_logs(&[15, 0x17, 0, 0]), None, "cut in the formatted area");
    let mut open = structure(1, 8, 0, &["x"]);
    open.truncate(open.len() - 1);
    assert_eq!(event_logs(&open), None, "strings without their end");
    assert_eq!(event_logs(&structure(15, 8, 0, &[])), None, "a type 15 too short for its format");
}

#[test]
fn coreboots_log_refuses_by_its_format_or_its_vendor_and_gsmi_refuses_anywhere() {
    let dasharo = Facts { event_logs: vec![COREBOOT_LOG], ..facts("3mdeb", "Google") };
    assert_eq!(judge(&dasharo).expect_err("refused").id, "firmware-log");
    let vendor = Facts { event_logs: vec![0x01], ..facts("coreboot", "Google") };
    assert_eq!(judge(&vendor).expect_err("refused").id, "firmware-log");
    let gsmi = Facts { gsmi: true, ..facts("American Megatrends Inc.", "ASUS") };
    assert_eq!(judge(&gsmi).expect_err("refused").id, "firmware-log");
    assert_eq!(judge(&facts("coreboot", "Purism")).expect("no log"), None);
    let bios = Facts { event_logs: vec![0x01], ..facts("INSYDE Corp.", "Framework") };
    assert_eq!(judge(&bios).expect("enters"), None);
}

#[test]
fn the_vendors_that_keep_their_own_logs_get_a_note() {
    for vendor in ["Dell Inc.", "HP", "Hewlett-Packard", "LENOVO"] {
        assert!(judge(&facts("x", vendor)).expect("enters").is_some(), "{vendor}");
    }
    let ec = Facts { chrome_ec: true, ..facts("x", "Framework") };
    assert!(judge(&ec).expect("enters").is_some());
    for vendor in ["HPE-like Vendor", "Dellwood", "QEMU", ""] {
        assert_eq!(judge(&facts("x", vendor)).expect("enters"), None, "{vendor}");
    }
}

fn sysfs(dmi: Option<&[u8]>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    let sys = dir.path();
    std::fs::create_dir_all(sys.join("class/dmi/id")).expect("mkdir");
    std::fs::write(sys.join("class/dmi/id/bios_vendor"), "3mdeb\n").expect("write");
    std::fs::write(sys.join("class/dmi/id/sys_vendor"), "Google\n").expect("write");
    std::fs::create_dir_all(sys.join("firmware/dmi/tables")).expect("mkdir");
    if let Some(dmi) = dmi {
        std::fs::write(sys.join("firmware/dmi/tables/DMI"), dmi).expect("write");
    }
    dir
}

#[test]
fn facts_are_read_from_the_raw_table() {
    let dir = sysfs(Some(&table(&[structure(15, 0x17, COREBOOT_LOG, &[])])));
    std::fs::create_dir_all(dir.path().join("class/chromeos/cros_ec")).expect("mkdir");
    let read = read(dir.path()).expect("read");
    assert_eq!(
        read,
        Facts {
            bios_vendor: "3mdeb".into(),
            sys_vendor: "Google".into(),
            event_logs: vec![COREBOOT_LOG],
            gsmi: false,
            chrome_ec: true
        }
    );
    assert_eq!(check(dir.path()).expect_err("refused").id, "firmware-log");
    let clean = sysfs(Some(&table(&[])));
    assert_eq!(check(clean.path()).expect("enters"), None);
}

#[test]
fn a_missing_or_broken_table_refuses() {
    let missing = sysfs(None);
    assert_eq!(check(missing.path()).expect_err("refused").id, "unreadable");
    let broken = sysfs(Some(&[15, 2]));
    assert_eq!(check(broken.path()).expect_err("refused").id, "unreadable");
    let dir = sysfs(Some(&table(&[])));
    std::fs::remove_file(dir.path().join("class/dmi/id/bios_vendor")).expect("rm");
    std::fs::create_dir_all(dir.path().join("class/dmi/id/bios_vendor")).expect("a directory");
    assert_eq!(check(dir.path()).expect_err("refused").id, "unreadable");
}

#[test]
fn a_table_without_its_end_structure_is_read_to_its_last_byte() {
    let open = [structure(0, 24, 0, &["x"]), structure(15, 0x17, COREBOOT_LOG, &[])].concat();
    assert_eq!(event_logs(&open), Some(vec![COREBOOT_LOG]));
    assert_eq!(event_logs(&[]), Some(vec![]));
}

#[test]
fn missing_vendor_names_are_empty_not_errors() {
    let dir = sysfs(Some(&table(&[])));
    std::fs::remove_file(dir.path().join("class/dmi/id/bios_vendor")).expect("rm");
    std::fs::remove_file(dir.path().join("class/dmi/id/sys_vendor")).expect("rm");
    assert_eq!(check(dir.path()).expect("enters"), None);
}

/// `sysfs` with a system UUID and the SMBIOS structures `parts`.
fn computer(uuid: &str, parts: &[Vec<u8>]) -> tempfile::TempDir {
    let dir = sysfs(Some(&table(parts)));
    std::fs::write(dir.path().join("class/dmi/id/product_uuid"), uuid).expect("write");
    dir
}

#[test]
fn a_management_controller_refuses_unless_this_computers_is_accepted() {
    let ipmi = [structure(1, 27, 0, &["Server"]), structure(38, 18, 0, &[])];
    let server = computer("4C4C4544-0001\n", &ipmi);
    let refused = management(server.path(), &[]).expect_err("refused");
    assert_eq!(refused.id, "management-log");
    let line = "`accept-controller-log 4c4c4544-0001`";
    assert!(refused.text.contains(line), "the refusal names no line to add");
    assert!(management(server.path(), &["4c4c4544-0001".into()]).is_ok());
    assert!(management(server.path(), &["another".into()]).is_err());
    assert_eq!(check(server.path()).expect("no log in flash"), None);
    let nameless = computer("", &ipmi);
    assert!(management(nameless.path(), &["unknown".into()]).is_ok());
}

#[test]
fn an_acpi_ipmi_device_alone_refuses_and_a_laptop_enters() {
    let laptop = computer("u\n", &[structure(1, 27, 0, &["Laptop"])]);
    assert!(management(laptop.path(), &[]).is_ok(), "no ACPI directory");
    let acpi = laptop.path().join("bus/acpi/devices");
    std::fs::create_dir_all(acpi.join("PNP0C0A:00")).expect("mkdir");
    assert!(management(laptop.path(), &[]).is_ok());
    std::fs::create_dir(acpi.join("IPI0001:00")).expect("mkdir");
    assert_eq!(management(laptop.path(), &[]).expect_err("refused").id, "management-log");
}

#[test]
fn a_controller_that_cannot_be_told_refuses() {
    for broken in [sysfs(None), sysfs(Some(&[38, 2]))] {
        assert_eq!(management(broken.path(), &[]).expect_err("refused").id, "unreadable");
    }
    let file = computer("u", &[]);
    std::fs::create_dir_all(file.path().join("bus/acpi")).expect("mkdir");
    std::fs::write(file.path().join("bus/acpi/devices"), "").expect("write");
    assert_eq!(management(file.path(), &[]).expect_err("refused").id, "unreadable");
}
