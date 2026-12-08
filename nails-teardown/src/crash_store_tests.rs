// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

// The trees below hold no `module/pstore/parameters`, so `mute` never asks
// the kernel to mount or reconfigure pstore: a test run as root would
// otherwise mute the host's own crash store.

use super::*;

fn muted(backend: &str) -> Facts {
    Facts {
        kmsg_bytes: Some("0\n".into()),
        backend: Some(format!("{backend}\n")),
        console_size: None,
        efi_disable: None,
    }
}

#[test]
fn a_muted_store_with_a_backend_that_keeps_nothing_keeps_nothing() {
    assert_eq!(keeps(&Facts::default()), None, "no pstore");
    assert_eq!(keeps(&muted("(null)")), None);
    assert_eq!(
        keeps(&Facts {
            efi_disable: Some("Y\n".into()),
            ..muted("efi_pstore")
        }),
        None
    );
    assert_eq!(keeps(&muted("efi_pstore")), None, "no switch, muted");
    assert_eq!(
        keeps(&Facts {
            console_size: Some("0\n".into()),
            ..muted("ramoops")
        }),
        None
    );
}

#[test]
fn a_store_that_is_not_muted_or_a_backend_the_mute_does_not_reach_keeps_a_report() {
    let cases = [
        (
            Facts {
                kmsg_bytes: Some("10240\n".into()),
                ..muted("(null)")
            },
            Keeps::Unmuted,
        ),
        (
            Facts {
                kmsg_bytes: None,
                ..muted("efi_pstore")
            },
            Keeps::Unmuted,
        ),
        (
            Facts {
                efi_disable: Some("N\n".into()),
                ..muted("efi_pstore")
            },
            Keeps::EfiOn,
        ),
        (
            Facts {
                console_size: Some("65536\n".into()),
                ..muted("ramoops")
            },
            Keeps::RamoopsConsole,
        ),
        (muted("ramoops"), Keeps::RamoopsConsole),
        (muted("erst"), Keeps::Backend("erst".into())),
        (muted("pstore_blk"), Keeps::Backend("pstore_blk".into())),
        (
            muted("chromeos_pstore"),
            Keeps::Backend("chromeos_pstore".into()),
        ),
    ];
    for (facts, kept) in cases {
        assert_eq!(keeps(&facts), Some(kept), "{facts:?}");
    }
}

#[test]
fn the_backend_alone_says_what_the_mute_cannot_reach() {
    // Before the mute: kmsg_bytes and the EFI switch are what the mute sets.
    let unmuted = |backend: &str| Facts {
        kmsg_bytes: Some("10240\n".into()),
        efi_disable: Some("N\n".into()),
        ..muted(backend)
    };
    assert_eq!(backend_keeps(&Facts::default()), None, "no pstore");
    assert_eq!(backend_keeps(&unmuted("(null)")), None);
    assert_eq!(backend_keeps(&unmuted("efi_pstore")), None);
    assert_eq!(
        backend_keeps(&Facts {
            console_size: Some("0\n".into()),
            ..unmuted("ramoops")
        }),
        None
    );
    assert_eq!(
        backend_keeps(&Facts {
            console_size: Some("4096\n".into()),
            ..unmuted("ramoops")
        }),
        Some(Keeps::RamoopsConsole)
    );
    assert_eq!(
        backend_keeps(&unmuted("ramoops")),
        Some(Keeps::RamoopsConsole),
        "a console size that does not read"
    );
    assert_eq!(
        backend_keeps(&unmuted("erst")),
        Some(Keeps::Backend("erst".into()))
    );
}

/// A sysfs tree holding the files `files` names.
fn tree(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (path, text) in files {
        let path = dir.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    dir
}

#[test]
fn the_facts_of_a_tree_without_pstore_are_none() {
    let dir = tree(&[]);
    assert_eq!(read(dir.path()).unwrap(), Facts::default());
    assert_eq!(mute(dir.path()).unwrap(), Facts::default());
}

#[test]
fn the_facts_read_as_the_kernel_shows_them_and_reading_mutes_nothing() {
    let dir = tree(&[
        ("module/efi_pstore/parameters/pstore_disable", "N\n"),
        ("module/ramoops/parameters/console_size", "0\n"),
    ]);
    let expected = Facts {
        efi_disable: Some("N\n".into()),
        console_size: Some("0\n".into()),
        ..Facts::default()
    };
    assert_eq!(read(dir.path()).unwrap(), expected);
    assert_eq!(read(dir.path()).unwrap(), expected, "read switched nothing");
}

#[test]
fn the_mute_switches_the_firmware_store_off_and_reads_the_switch_back() {
    let dir = tree(&[
        ("module/efi_pstore/parameters/pstore_disable", "N\n"),
        ("module/ramoops/parameters/console_size", "0\n"),
    ]);
    let expected = Facts {
        efi_disable: Some("Y".into()),
        console_size: Some("0\n".into()),
        ..Facts::default()
    };
    assert_eq!(mute(dir.path()).unwrap(), expected);
    assert_eq!(
        std::fs::read_to_string(
            dir.path()
                .join("module/efi_pstore/parameters/pstore_disable")
        )
        .unwrap(),
        "Y"
    );
}

#[test]
fn a_fact_that_does_not_read_is_an_error_not_an_absent_store() {
    let dir = tree(&[]);
    // A directory where the console size should be: there, but unreadable.
    let at = dir.path().join("module/ramoops/parameters/console_size");
    std::fs::create_dir_all(at).unwrap();
    assert!(read(dir.path()).is_err());
    assert!(mute(dir.path()).is_err());
}
