// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

// The trees below hold no `module/pstore/parameters`, or one whose
// `kmsg_bytes` already reads 0, so `mute` never asks
// the kernel to mount or reconfigure pstore: a test run as root would
// otherwise mute the host's own crash store.

use super::*;

fn muted(backend: &str) -> Facts {
    Facts {
        kmsg_bytes: Some("0\n".into()),
        backend: Some(format!("{backend}\n")),
        console_size: None,
        efi_disable: None,
        erst_open: false,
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
fn each_value_the_backend_parameter_reads_is_judged_from_sysfs() {
    let judged = |backend: &str| {
        let dir = tree(&[
            ("module/pstore/parameters/kmsg_bytes", "0\n"),
            ("module/pstore/parameters/backend", backend),
        ]);
        keeps(&mute(dir.path(), &dir.path().join("proc")).unwrap())
    };
    for off in ["(null)\n", "none\n", "\n", "", "efi_pstore\n"] {
        assert_eq!(judged(off), None, "{off:?}");
    }
    assert_eq!(judged("ramoops\n"), Some(Keeps::RamoopsConsole));
    for name in ["erst", "pstore_blk", "mtdpstore", "None", "nonesuch"] {
        assert_eq!(
            judged(&format!("{name}\n")),
            Some(Keeps::Backend(name.into())),
            "{name}"
        );
    }
}

#[test]
fn an_erst_table_refuses_unless_the_kernel_booted_with_erst_disable() {
    let judged = |backend: Option<&str>, cmdline: &str| {
        let mut files = vec![
            ("sys/firmware/acpi/tables/ERST", "ERST"),
            ("proc/cmdline", cmdline),
        ];
        if let Some(backend) = backend {
            files.push(("sys/module/pstore/parameters/kmsg_bytes", "0\n"));
            files.push(("sys/module/pstore/parameters/backend", backend));
        }
        let dir = tree(&files);
        let (sys, proc) = (dir.path().join("sys"), dir.path().join("proc"));
        let facts = mute(&sys, &proc).unwrap();
        assert_eq!(backend_keeps(&facts), keeps(&facts), "{facts:?}");
        keeps(&facts)
    };
    let open = Some(Keeps::Backend("erst".into()));
    let backends = [
        None,
        Some("(null)\n"),
        Some("none\n"),
        Some("\n"),
        Some("efi_pstore\n"),
    ];
    for backend in backends {
        for cmdline in [
            "quiet pstore.backend=none\n",
            "erst_disabled\n",
            "noerst_disable\n",
            "x=\"a erst_disable b\"\n",
            "quiet -- erst_disable\n",
            "",
        ] {
            assert_eq!(judged(backend, cmdline), open, "{backend:?} {cmdline:?}");
        }
        for cmdline in ["erst_disable\n", "x=\"a b\" erst_disable quiet\n"] {
            assert_eq!(judged(backend, cmdline), None, "{backend:?} {cmdline:?}");
        }
    }
}

#[test]
fn without_an_erst_table_the_command_line_is_not_asked() {
    let dir = tree(&[("proc/cmdline", "quiet\n")]);
    let facts = read(&dir.path().join("sys"), &dir.path().join("proc")).unwrap();
    assert!(!facts.erst_open);
}

#[test]
fn an_erst_table_without_a_readable_command_line_is_an_error() {
    let dir = tree(&[("sys/firmware/acpi/tables/ERST", "ERST")]);
    let (sys, proc) = (dir.path().join("sys"), dir.path().join("proc"));
    assert!(read(&sys, &proc).is_err());
    assert!(mute(&sys, &proc).is_err());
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
    assert_eq!(
        read(dir.path(), &dir.path().join("proc")).unwrap(),
        Facts::default()
    );
    assert_eq!(
        mute(dir.path(), &dir.path().join("proc")).unwrap(),
        Facts::default()
    );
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
    assert_eq!(
        read(dir.path(), &dir.path().join("proc")).unwrap(),
        expected
    );
    assert_eq!(
        read(dir.path(), &dir.path().join("proc")).unwrap(),
        expected,
        "read switched nothing"
    );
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
    assert_eq!(
        mute(dir.path(), &dir.path().join("proc")).unwrap(),
        expected
    );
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
    assert!(read(dir.path(), &dir.path().join("proc")).is_err());
    assert!(mute(dir.path(), &dir.path().join("proc")).is_err());
}

/// Make the file at `path` read-only, as the kernel shows a parameter it
/// does not let anyone set.
fn read_only(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444)).unwrap();
}

#[test]
fn a_read_only_switch_that_already_reads_y_is_muted_without_a_write() {
    // Fedora's kernel (CONFIG_EFI_VARS_PSTORE_DEFAULT_DISABLE=y) shows the
    // switch 0444 and already Y: a write fails, but nothing is left to do.
    let switch = "module/efi_pstore/parameters/pstore_disable";
    let dir = tree(&[(switch, "Y\n")]);
    read_only(&dir.path().join(switch));
    let facts = mute(dir.path(), &dir.path().join("proc")).unwrap();
    assert_eq!(facts.efi_disable.as_deref(), Some("Y\n"));
    assert_eq!(keeps(&facts), None);
}

#[test]
fn a_read_only_switch_that_reads_n_refuses() {
    if rustix::process::geteuid().is_root() {
        // Root writes through a 0444 file: the case cannot be built here.
        return;
    }
    let switch = "module/efi_pstore/parameters/pstore_disable";
    let dir = tree(&[(switch, "N\n")]);
    read_only(&dir.path().join(switch));
    let err = mute(dir.path(), &dir.path().join("proc")).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
    assert_eq!(
        std::fs::read_to_string(dir.path().join(switch)).unwrap(),
        "N\n"
    );
}

#[test]
fn a_writable_switch_that_reads_n_is_written() {
    let switch = "module/efi_pstore/parameters/pstore_disable";
    let dir = tree(&[(switch, "N\n")]);
    let facts = mute(dir.path(), &dir.path().join("proc")).unwrap();
    assert_eq!(facts.efi_disable.as_deref(), Some("Y"));
    assert_eq!(
        std::fs::read_to_string(dir.path().join(switch)).unwrap(),
        "Y"
    );
}

#[test]
fn a_store_whose_kmsg_bytes_already_read_0_is_not_mounted_again() {
    // kmsg_bytes reads 0: the mute leaves pstore alone, so this tree (with
    // no pstore mounted below it) asks the kernel for nothing.
    let dir = tree(&[
        ("module/pstore/parameters/kmsg_bytes", "0\n"),
        ("module/pstore/parameters/backend", "(null)\n"),
    ]);
    read_only(&dir.path().join("module/pstore/parameters/kmsg_bytes"));
    let facts = mute(dir.path(), &dir.path().join("proc")).unwrap();
    assert_eq!(facts.kmsg_bytes.as_deref(), Some("0\n"));
    assert_eq!(keeps(&facts), None);
}

#[test]
fn a_device_in_a_facts_place_is_an_error_not_read_to_its_end() {
    let zero = Path::new("/dev/zero");
    if !zero.exists() {
        return;
    }
    let dir = tree(&[]);
    let switch = dir
        .path()
        .join("module/efi_pstore/parameters/pstore_disable");
    std::fs::create_dir_all(switch.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(zero, &switch).unwrap();
    let err = read(dir.path(), &dir.path().join("proc")).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{err}");
    assert!(mute(dir.path(), &dir.path().join("proc")).is_err());
}
