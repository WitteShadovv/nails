// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

fn muted(backend: &str) -> Facts {
    Facts {
        kmsg_bytes: Some("0\n".into()),
        backend: Some(format!("{backend}\n")),
        console_size: None,
        efi_disable: None,
        erst_open: false,
        ipmi_panic_op: None,
        mtdoops_dev: None,
        hyperv: false,
        tainted: "0\n".into(),
    }
}

#[test]
fn a_muted_store_with_a_backend_that_keeps_nothing_passes() {
    assert!(judge(&Facts { tainted: "0".into(), ..Facts::default() }).is_ok(), "no pstore");
    for off in ["(null)", "none", ""] {
        assert!(judge(&muted(off)).is_ok(), "{off:?}");
    }
    assert!(judge(&Facts { efi_disable: Some("Y\n".into()), ..muted("efi_pstore") }).is_ok());
    assert!(judge(&muted("efi_pstore")).is_ok(), "a kernel without the switch, muted");
    assert!(judge(&Facts { console_size: Some("0\n".into()), ..muted("ramoops") }).is_ok());
    assert!(
        judge(&Facts { tainted: "4096\n".into(), ..muted("(null)") }).is_ok(),
        "an out-of-tree module"
    );
}

#[test]
fn anything_that_could_keep_a_crash_report_refuses() {
    for facts in [
        Facts { kmsg_bytes: Some("10240\n".into()), ..muted("(null)") },
        Facts { kmsg_bytes: None, ..muted("(null)") },
        Facts { efi_disable: Some("N\n".into()), ..muted("efi_pstore") },
        Facts { console_size: Some("65536\n".into()), ..muted("ramoops") },
        muted("ramoops"),
        muted("erst"),
        muted("pstore_blk"),
        muted("chromeos_pstore"),
        Facts { tainted: "128\n".into(), ..muted("(null)") },
        Facts { tainted: "x".into(), ..muted("(null)") },
    ] {
        assert_eq!(judge(&facts).err().map(|r| r.id), Some("crash-collector"), "{facts:?}");
    }
}

#[test]
fn a_backend_refusal_names_its_remedy() {
    let text = |backend: &str| judge(&muted(backend)).expect_err(backend).text;
    assert!(text("pstore_blk").contains("pstore.backend=none"));
    let erst = text("erst");
    for way in ["boot.kernelParams", "update-grub", "grubby", "grub-mkconfig", "options line"] {
        assert!(erst.contains(way), "{way}: {erst}");
    }
}

#[test]
fn the_facts_read_back_from_a_tree_without_pstore() {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(dir.path().join("proc/sys/kernel")).expect("mkdir");
    std::fs::write(dir.path().join("proc/sys/kernel/tainted"), "0\n").expect("write");
    let facts = mute(&dir.path().join("sys"), &dir.path().join("proc")).expect("read");
    assert_eq!(facts, Facts { tainted: "0\n".into(), ..Facts::default() });
    assert!(judge(&facts).is_ok());
}

/// A tree with procfs's taint flags and the files of sysfs `files` names.
fn tree(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    for (path, text) in [("proc/sys/kernel/tainted", "0\n")].iter().chain(files) {
        let path = dir.path().join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir");
        std::fs::write(path, text).expect("write");
    }
    dir
}

#[test]
fn the_firmware_store_is_switched_off_and_the_switch_read_back() {
    let dir = tree(&[
        ("sys/module/efi_pstore/parameters/pstore_disable", "N\n"),
        ("sys/module/ramoops/parameters/console_size", "0\n"),
    ]);
    let facts = mute(&dir.path().join("sys"), &dir.path().join("proc")).expect("read");
    let expected = Facts {
        efi_disable: Some("Y".into()),
        console_size: Some("0\n".into()),
        tainted: "0\n".into(),
        ..Facts::default()
    };
    assert_eq!(facts, expected);
}

#[test]
fn a_missing_taint_file_is_an_error_not_a_clean_kernel() {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(dir.path().join("proc/sys/kernel")).expect("mkdir");
    assert!(mute(&dir.path().join("sys"), &dir.path().join("proc")).is_err());
    std::fs::create_dir(dir.path().join("proc/sys/kernel/tainted")).expect("a directory there");
    assert!(mute(&dir.path().join("sys"), &dir.path().join("proc")).is_err());
}

#[test]
fn a_fact_that_does_not_read_is_an_error_not_an_absent_store() {
    let dir = tree(&[]);
    // A directory where the console size should be: there, but unreadable.
    let at = dir.path().join("sys/module/ramoops/parameters/console_size");
    std::fs::create_dir_all(at).expect("mkdir");
    assert!(mute(&dir.path().join("sys"), &dir.path().join("proc")).is_err());
}

#[test]
fn an_oops_refuses_and_names_the_record_the_next_boot_keeps() {
    for tainted in ["128\n", "640\n", "128"] {
        let refused = judge(&Facts { tainted: tainted.into(), ..muted("(null)") }).expect_err("D");
        assert_eq!(refused.id, "crash-collector");
        assert!(refused.text.contains("systemd-pstore"), "{refused}");
    }
}

#[test]
fn a_warning_alone_goes_on_with_a_note() {
    let note = judge(&Facts { tainted: "512\n".into(), ..muted("(null)") }).expect("W goes on");
    assert_eq!(note, Some(WARN_NOTE));
    assert_eq!(judge(&muted("(null)")).expect("clean"), None, "no note without W");
    assert_eq!(judge(&Facts { tainted: "4096\n".into(), ..muted("(null)") }).expect("ok"), None);
    // A store that keeps reports still refuses, warning or not.
    let kept = Facts { tainted: "512\n".into(), ..muted("erst") };
    assert_eq!(judge(&kept).err().map(|r| r.id), Some("crash-collector"));
}
