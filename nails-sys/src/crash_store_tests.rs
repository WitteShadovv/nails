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
        efi_fixed: false,
        erst_open: false,
        ipmi_panic_op: None,
        mtdoops_dev: None,
        hyperv: false,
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
    for run in [read, mute, trial] {
        let err = run(dir.path(), &dir.path().join("proc")).unwrap_err();
        assert!(err.to_string().contains("console_size: "), "{err}");
    }
}

/// Make the file at `path` read-only, as the kernel shows a parameter it
/// does not let anyone set.
fn read_only(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444)).unwrap();
}

#[test]
fn a_read_only_switch_that_already_reads_y_is_muted_without_a_write() {
    // A kernel built with CONFIG_EFI_VARS_PSTORE_DEFAULT_DISABLE, as Fedora's
    // is, starts the switch at Y. Where it is also read-only a write would
    // fail, but nothing is left to do.
    let switch = "module/efi_pstore/parameters/pstore_disable";
    let dir = tree(&[(switch, "Y\n")]);
    read_only(&dir.path().join(switch));
    let facts = mute(dir.path(), &dir.path().join("proc")).unwrap();
    assert_eq!(facts.efi_disable.as_deref(), Some("Y\n"));
    assert_eq!(keeps(&facts), None);
}

const SWITCH: &str = "module/efi_pstore/parameters/pstore_disable";
const SIZE: &str = "module/pstore/parameters/kmsg_bytes";
const BACKEND: &str = "module/pstore/parameters/backend";
const CONSOLE: &str = "module/ramoops/parameters/console_size";

#[test]
fn a_switch_without_a_write_bit_is_left_and_the_backend_decides() {
    // From Linux 6.12.123, 6.18.69 and 7.3.10 on: 0444, and N unless the
    // module was loaded switched off, also where efi_pstore never registered.
    let judged = |backend: &str, console: Option<&str>| {
        let mut files = vec![(SWITCH, "N\n"), (SIZE, "0\n"), (BACKEND, backend)];
        files.extend(console.map(|size| (CONSOLE, size)));
        let dir = tree(&files);
        read_only(&dir.path().join(SWITCH));
        let facts = mute(dir.path(), &dir.path().join("proc")).unwrap();
        assert_eq!(facts.efi_disable.as_deref(), Some("N\n"));
        assert!(facts.efi_fixed);
        let now = std::fs::read_to_string(dir.path().join(SWITCH)).unwrap();
        assert_eq!(now, "N\n", "the switch is not written");
        keeps(&facts)
    };
    for backend in ["efi_pstore\n", "none\n", "(null)\n", "\n", ""] {
        assert_eq!(judged(backend, None), None, "{backend:?}");
    }
    assert_eq!(judged("ramoops\n", Some("0\n")), None);
    for console in [None, Some("65536\n")] {
        assert_eq!(judged("ramoops\n", console), Some(Keeps::RamoopsConsole));
    }
    for name in ["erst", "pstore_blk", "mtdpstore"] {
        assert_eq!(judged(name, None), Some(Keeps::Backend(name.into())));
    }
}

#[test]
fn a_switch_without_a_write_bit_does_not_stand_in_for_the_dump_size() {
    for size in [Some("10240\n".to_string()), None] {
        let facts = Facts {
            kmsg_bytes: size,
            efi_disable: Some("N\n".into()),
            efi_fixed: true,
            ..muted("efi_pstore")
        };
        assert_eq!(keeps(&facts), Some(Keeps::Unmuted), "{facts:?}");
    }
}

#[test]
fn a_writable_switch_that_stays_n_refuses() {
    // The write was taken and the switch still reads N.
    let facts = Facts {
        efi_disable: Some("N\n".into()),
        ..muted("efi_pstore")
    };
    assert_eq!(keeps(&facts), Some(Keeps::EfiOn));
}

#[test]
fn a_write_bit_makes_a_failed_write_an_error_that_names_the_step() {
    use std::os::unix::fs::PermissionsExt;
    if rustix::process::geteuid().is_root() {
        // Root writes past the mode: the case cannot be built here.
        return;
    }
    // The group may write, this process may not: EACCES, with a write bit.
    let dir = tree(&[(SWITCH, "N\n")]);
    let switch = dir.path().join(SWITCH);
    std::fs::set_permissions(&switch, std::fs::Permissions::from_mode(0o464)).unwrap();
    assert!(
        !read(dir.path(), &dir.path().join("proc"))
            .unwrap()
            .efi_fixed
    );
    for run in [mute, trial] {
        let err = run(dir.path(), &dir.path().join("proc")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        assert!(err.to_string().contains("pstore_disable to Y"), "{err}");
    }
    assert_eq!(std::fs::read_to_string(&switch).unwrap(), "N\n");
}

#[test]
fn the_trial_changes_nothing_and_answers_the_facts_as_they_are() {
    let dir = tree(&[(SWITCH, "N\n"), (SIZE, "0\n"), (BACKEND, "efi_pstore\n")]);
    let proc = dir.path().join("proc");
    let before = read(dir.path(), &proc).unwrap();
    assert_eq!(trial(dir.path(), &proc).unwrap(), before);
    let now = std::fs::read_to_string(dir.path().join(SWITCH)).unwrap();
    assert_eq!(now, "N\n");
    assert_eq!(read(dir.path(), &proc).unwrap(), before);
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

#[test]
fn a_duplicate_erst_table_refuses_by_its_numbered_name() {
    // A firmware with two ERST tables shows them as ERST1 and ERST2, with
    // no plain ERST (`drivers/acpi/sysfs.c`, `acpi_table_attr_init`).
    let judged = |tables: &[&str], cmdline: &str| {
        let mut files: Vec<(String, &str)> = tables
            .iter()
            .map(|name| (format!("sys/firmware/acpi/tables/{name}"), "table"))
            .collect();
        files.push(("proc/cmdline".into(), cmdline));
        let files: Vec<(&str, &str)> = files.iter().map(|(p, t)| (p.as_str(), *t)).collect();
        let dir = tree(&files);
        read(&dir.path().join("sys"), &dir.path().join("proc"))
            .unwrap()
            .erst_open
    };
    for tables in [&["ERST"][..], &["ERST1", "ERST2"], &["APIC", "ERST2"]] {
        assert!(judged(tables, "quiet\n"), "{tables:?}");
        assert!(!judged(tables, "quiet erst_disable\n"), "{tables:?}");
    }
    for tables in [&[][..], &["APIC", "DSDT", "FACP1", "HEST", "BERT"]] {
        assert!(!judged(tables, "quiet\n"), "{tables:?}");
    }
    // The tables' directory holds the `data` and `dynamic` folders too.
    let dir = tree(&[("sys/firmware/acpi/tables/dynamic/SSDT1", "t")]);
    let facts = read(&dir.path().join("sys"), &dir.path().join("proc")).unwrap();
    assert!(
        !facts.erst_open,
        "no table, and the command line was not asked"
    );
}

/// A line, and the parameter, value and rest `next_arg` makes of it.
type Split = (
    &'static [u8],
    &'static [u8],
    Option<&'static [u8]>,
    &'static [u8],
);

#[test]
fn next_arg_splits_a_word_as_the_kernel_does() {
    // Each case worked through `next_arg` in lib/cmdline.c (Linux 6.12 to
    // 7.3): (line, parameter, value, rest).
    let cases: [Split; 14] = [
        (b"foo=bar baz", b"foo", Some(b"bar"), b"baz"),
        (b"foo baz", b"foo", None, b"baz"),
        // The value's quotes go; the space inside them stays.
        (b"foo=\"bar baz\" qux", b"foo", Some(b"bar baz"), b"qux"),
        // A leading quote and the word's last quote go.
        (b"\"foo=bar baz\" qux", b"foo", Some(b"bar baz"), b"qux"),
        (b"\"erst_disable\" x", b"erst_disable", None, b"x"),
        // A quote in the middle opens quotes, and stays.
        (b"a\"b c\" d", b"a\"b c\"", None, b"d"),
        // Unclosed: the word runs to the end.
        (b"\"a b", b"a b", None, b""),
        // A first `=` at the word's first byte does not count (`equals` 0).
        (b"=a=b c", b"=a", Some(b"b"), b"c"),
        (b"a= b", b"a", Some(b""), b"b"),
        (b"a=\" b", b"a", Some(b" b"), b""),
        // isspace: tab, line feed, vertical tab, form feed, carriage
        // return, space and 0xA0 end a word, and the spaces after it go.
        (b"a\x0b\x0c\r\t\n b", b"a", None, b"b"),
        (b"a\xa0b", b"a", None, b"b"),
        // Other bytes do not.
        (b"a\x85b\x1fc d", b"a\x85b\x1fc", None, b"d"),
        (b"\"", b"", None, b""),
    ];
    for (line, param, val, rest) in cases {
        assert_eq!(
            next_arg(line),
            (param, val, rest),
            "{:?}",
            String::from_utf8_lossy(line)
        );
    }
}

#[test]
fn erst_disable_counts_as_parse_args_reads_the_command_line() {
    // `parse_args` (kernel/params.c) stops at a `--` without a value: the
    // words after it are init's (`after_dashes` in init/main.c), and the
    // kernel never sees `erst_disable` there.
    let disabled: [&[u8]; 9] = [
        b"erst_disable\n",
        b"  \t erst_disable\n",
        b"\"erst_disable\"\n",
        b"\"erst_disable",
        b"quiet\x0berst_disable\n",
        b"quiet\xa0erst_disable\n",
        b"x=\"a b\" erst_disable quiet\n",
        // `--=1` has a value: not the end of the kernel's options.
        b"quiet --=1 erst_disable\n",
        b"erst_disable -- quiet\n",
    ];
    for line in disabled {
        assert!(erst_disabled(line), "{:?}", String::from_utf8_lossy(line));
    }
    let open: [&[u8]; 14] = [
        b"",
        b"quiet\n",
        b"erst_disabled\n",
        b"noerst_disable\n",
        b"x=\"a erst_disable b\"\n",
        b"\"a erst_disable\n",
        b"quiet -- erst_disable\n",
        b"quiet \"--\" erst_disable\n",
        // A `--` that only the kernel's isspace ends: \v and 0xA0.
        b"quiet\x0b-- erst_disable\n",
        b"quiet\xa0-- erst_disable\n",
        b"quiet --\x0berst_disable\n",
        // A C string ends at its NUL.
        b"quiet\0 erst_disable\n",
        // Kept strict: the kernel would take these, the check does not.
        b"erst_disable=1\n",
        b"erst-disable\n",
    ];
    for line in open {
        assert!(!erst_disabled(line), "{:?}", String::from_utf8_lossy(line));
    }
}

#[test]
fn a_command_line_that_is_not_utf_8_is_read_as_bytes() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("sys/firmware/acpi/tables")).unwrap();
    std::fs::write(dir.path().join("sys/firmware/acpi/tables/ERST"), "t").unwrap();
    std::fs::create_dir_all(dir.path().join("proc")).unwrap();
    let judged = |line: &[u8]| {
        std::fs::write(dir.path().join("proc/cmdline"), line).unwrap();
        read(&dir.path().join("sys"), &dir.path().join("proc"))
            .unwrap()
            .erst_open
    };
    assert!(!judged(b"quiet\xa0erst_disable\n"));
    assert!(judged(b"quiet\xa0-- erst_disable\n"));
}

#[test]
fn the_ipmi_handler_refuses_unless_its_panic_op_reads_none() {
    let judged = |op: &str| {
        let dir = tree(&[("module/ipmi_msghandler/parameters/panic_op", op)]);
        let facts = mute(dir.path(), &dir.path().join("proc")).unwrap();
        assert_eq!(backend_keeps(&facts), keeps(&facts), "{op:?}");
        keeps(&facts)
    };
    assert_eq!(judged("none\n"), None);
    for op in ["event\n", "string\n", "\n", "None\n"] {
        let Some(Keeps::Writer(text)) = judged(op) else {
            panic!("{op:?} passed");
        };
        assert!(text.contains("ipmi_msghandler.panic_op=none"), "{text}");
        assert!(
            text.contains("grubby --update-kernel=ALL --args=ipmi_msghandler.panic_op=none"),
            "{text}"
        );
    }
    let dir = tree(&[]);
    assert_eq!(
        read(dir.path(), &dir.path().join("proc"))
            .unwrap()
            .ipmi_panic_op,
        None
    );
}

#[test]
fn mtdoops_refuses_once_it_names_a_device() {
    let judged = |dev: &str| {
        let dir = tree(&[("module/mtdoops/parameters/mtddev", dev)]);
        let facts = read(dir.path(), &dir.path().join("proc")).unwrap();
        assert_eq!(backend_keeps(&facts), keeps(&facts), "{dev:?}");
        keeps(&facts)
    };
    // Built in without a device: `mtdoops_init` failed and registered no
    // dumper.
    assert_eq!(judged("\n"), None);
    assert_eq!(judged(""), None);
    for dev in ["0\n", "oops\n"] {
        assert_eq!(
            judged(dev),
            Some(Keeps::Writer(MTDOOPS_REFUSAL.into())),
            "{dev:?}"
        );
    }
}

#[test]
fn a_hyper_v_guest_refuses_by_its_sysctl_or_its_vmbus() {
    for path in [
        "proc/sys/kernel/hyperv_record_panic_msg",
        "sys/bus/vmbus/devices/x",
    ] {
        for value in ["1\n", "0\n"] {
            let dir = tree(&[(path, value)]);
            let facts = mute(&dir.path().join("sys"), &dir.path().join("proc")).unwrap();
            assert!(facts.hyperv, "{path}");
            assert_eq!(
                keeps(&facts),
                Some(Keeps::Writer(HYPERV_REFUSAL.into())),
                "{path}"
            );
            assert_eq!(backend_keeps(&facts), keeps(&facts), "{path}");
        }
    }
    let dir = tree(&[("sys/bus/pci/devices/x", "")]);
    assert!(
        !read(&dir.path().join("sys"), &dir.path().join("proc"))
            .unwrap()
            .hyperv
    );
}

#[test]
fn a_writer_past_pstore_refuses_whatever_pstore_reads() {
    let writers = [
        Facts {
            ipmi_panic_op: Some("event\n".into()),
            ..Facts::default()
        },
        Facts {
            mtdoops_dev: Some("0\n".into()),
            ..Facts::default()
        },
        Facts {
            hyperv: true,
            ..Facts::default()
        },
    ];
    for writer in writers {
        assert!(
            matches!(keeps(&writer), Some(Keeps::Writer(_))),
            "{writer:?}"
        );
        for backend in ["(null)", "none", "efi_pstore"] {
            let facts = Facts {
                ipmi_panic_op: writer.ipmi_panic_op.clone(),
                mtdoops_dev: writer.mtdoops_dev.clone(),
                hyperv: writer.hyperv,
                ..muted(backend)
            };
            assert!(matches!(keeps(&facts), Some(Keeps::Writer(_))), "{facts:?}");
            assert!(
                matches!(backend_keeps(&facts), Some(Keeps::Writer(_))),
                "{facts:?}"
            );
        }
    }
}
