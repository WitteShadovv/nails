// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

fn muted(backend: &str) -> Facts {
    Facts {
        kmsg_bytes: Some("0\n".into()),
        backend: Some(format!("{backend}\n")),
        console_size: None,
        efi_disable: None,
        tainted: "0\n".into(),
    }
}

#[test]
fn a_muted_store_with_a_backend_that_keeps_nothing_passes() {
    assert!(judge(&Facts { tainted: "0".into(), ..Facts::default() }).is_ok(), "no pstore");
    assert!(judge(&muted("(null)")).is_ok());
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
        Facts { tainted: "512\n".into(), ..muted("(null)") },
        Facts { tainted: "x".into(), ..muted("(null)") },
    ] {
        assert_eq!(judge(&facts).err().map(|r| r.id), Some("crash-collector"), "{facts:?}");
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
