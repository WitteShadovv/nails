// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The backend-entries check on the lines of `/etc/clonetab`,
//! `/etc/veritytab`, `/etc/integritytab` and `/etc/crypttab.initramfs`.

use super::*;

const INITRAMFS: &str = "/etc/crypttab.initramfs";
const CLONETAB: &str = "/etc/clonetab";
const VERITYTAB: &str = "/etc/veritytab";
const INTEGRITYTAB: &str = "/etc/integritytab";

const OPENS: &str = "it opens the volume at /mnt or a device it is stored on";
const WRITES: &str = "it writes to a device of the drive the volume at /mnt is stored on";

/// The decoy, with the hidden volume opened from the partition `sdb1`, a
/// second partition `sdb2` beside it, and a drive `sdc` of the decoy's.
fn on_a_partition() -> Decoy {
    Decoy::new(
        "1 0 259:3 / / rw - ext4 /dev/nvme0n1p3 rw\n\
         5 1 254:9 / /mnt rw - ext4 /dev/mapper/data rw\n",
    )
    .device(NVME, "nvme0n1", "259:0", &[])
    .partition(P3, "nvme0n1p3", "259:3")
    .device(SDB, "sdb", "8:16", &[])
    .partition(SDB1, "sdb1", "8:17")
    .partition(SDB2, "sdb2", "8:18")
    .device(SDC, "sdc", "8:32", &[])
    .partition(SDC1, "sdc1", "8:33")
    .mapping("dm-9", "254:9", "data", ("sdb1", SDB1))
    .file("/etc/fstab", "/dev/nvme0n1p3 / ext4 defaults 0 1\n")
    .file("/proc/devices", PROC_DEVICES)
}

/// That `line` in `file` fails with and without the flag, for `why` alone.
fn fails(file: &str, line: &str, shown: &str, why: &str) {
    let decoy = on_a_partition().file(file, &format!("# a comment\n\n{line}\n"));
    for allow in [Allow::Nothing, Allow::DecoyStorage] {
        let result = run_allowing(&decoy.fs, allow);
        assert!(result.is_fail(), "{line}: {result:?}");
        let finding = format!("names the volume at /mnt: {file}: '{shown}' ({why}).");
        assert!(result.message().contains(&finding), "{}", result.message());
        assert_eq!(result.remediation(), Some(REMEDIATION), "{line}");
    }
}

#[test]
fn a_table_line_that_names_the_volumes_device_fails() {
    for (file, line, shown) in [
        // In each device field of a clonetab line, the read-only one too.
        (
            CLONETAB,
            "c /dev/sdb1 /dev/sdc /dev/sdc1",
            "c /dev/sdb1 /dev/sdc /dev/sdc1",
        ),
        (
            CLONETAB,
            "c /dev/sdc /dev/sdb1 /dev/sdc1 -",
            "c /dev/sdc /dev/sdb1 /dev/sdc1",
        ),
        (
            CLONETAB,
            "c /dev/sdc /dev/sdc1 /dev/sdb1",
            "c /dev/sdc /dev/sdc1 /dev/sdb1",
        ),
        // systemd ignores a line with a field missing, and it is a record.
        (CLONETAB, "c /dev/sdb1", "c /dev/sdb1"),
        (
            VERITYTAB,
            "v /dev/sdb1 /dev/sdc ab12 noauto",
            "v /dev/sdb1 /dev/sdc",
        ),
        (
            VERITYTAB,
            "v /dev/sdc /dev/sdb1 ab12",
            "v /dev/sdc /dev/sdb1",
        ),
        (
            VERITYTAB,
            "v /dev/sdc /dev/sdc1 ab12 nofail,fec-device=/dev/sdb1",
            "v /dev/sdc /dev/sdc1",
        ),
        (INTEGRITYTAB, "i /dev/sdb1 - noauto", "i /dev/sdb1"),
        (
            INTEGRITYTAB,
            "i /dev/sdc - mode=journal,data-device=/dev/sdb1",
            "i /dev/sdc",
        ),
        // The name of the volume's mapping.
        (
            CLONETAB,
            "data /dev/sdc /dev/sdc1 /dev/sdc1",
            "data /dev/sdc /dev/sdc1 /dev/sdc1",
        ),
        (INTEGRITYTAB, "data /dev/sdc", "data /dev/sdc"),
    ] {
        fails(file, line, shown, OPENS);
    }
}

#[test]
fn a_table_line_that_names_the_volume_by_a_tag_fails() {
    let decoy = on_a_partition().file(VERITYTAB, "v UUID=0a1b /dev/sdc ab12\n");
    decoy.link("/dev/disk/by-uuid/0a1b", "/dev/sdb1");
    let result = decoy.run();
    assert!(result.is_fail(), "{result:?}");
    assert!(result.message().contains(OPENS), "{}", result.message());
}

#[test]
fn a_table_line_that_writes_to_the_volumes_drive_fails() {
    for (file, line, shown) in [
        (
            CLONETAB,
            "c /dev/sdc /dev/sdb /dev/sdc1",
            "c /dev/sdc /dev/sdb /dev/sdc1",
        ),
        (
            CLONETAB,
            "c /dev/sdc /dev/sdb2 /dev/sdc1",
            "c /dev/sdc /dev/sdb2 /dev/sdc1",
        ),
        (
            CLONETAB,
            "c /dev/sdc /dev/sdc1 /dev/sdb2",
            "c /dev/sdc /dev/sdc1 /dev/sdb2",
        ),
        (
            INTEGRITYTAB,
            "i /dev/sdc - data-device=/dev/sdb2",
            "i /dev/sdc",
        ),
    ] {
        fails(file, line, shown, WRITES);
    }
}

#[test]
fn a_table_line_for_the_decoys_own_storage_passes() {
    for (file, text) in [
        (CLONETAB, "c /dev/sdc /dev/sdc1 /dev/sdc1 region-size=8K\n"),
        // Read from another partition of the volume's drive, never written.
        (CLONETAB, "c /dev/sdb2 /dev/sdc /dev/sdc1\n"),
        (
            VERITYTAB,
            "usr /dev/sdb2 /dev/sdc1 ab12 root-hash-signature=base64:QUJD/w==\n",
        ),
        (INTEGRITYTAB, "i /dev/sdb2 - mode=bitmap\n"),
        (INTEGRITYTAB, "i UUID=not-attached /etc/integrity.key\n"),
        (CLONETAB, "# c /dev/sdb1 /dev/sdb1 /dev/sdb1\n\n"),
    ] {
        let result = on_a_partition().file(file, text).run();
        assert!(result.is_pass(), "{text}: {result:?}");
    }
}

#[test]
fn a_table_line_that_is_not_plain_fails() {
    for (file, line, reason) in [
        (
            CLONETAB,
            "c dev/sdc /dev/sdc1 /dev/sdc1",
            "its source is neither",
        ),
        (
            CLONETAB,
            "c /dev/sdc //dev/sdc1 /dev/sdc1",
            "it names a path in /dev by one that",
        ),
        (
            CLONETAB,
            "c /dev/sdc /dev/sdc1\u{b}/dev/sdc1",
            "it holds the character U+000B",
        ),
        (
            VERITYTAB,
            "v LABEL=\"x\" /dev/sdc ab12",
            "one of its fields holds a quote",
        ),
        (
            INTEGRITYTAB,
            "i /dev/sdc - data\\-device=/dev/sdc1",
            "one of its fields holds a backslash",
        ),
        (
            INTEGRITYTAB,
            "i /dev/sdc - data-device=dev/sdc1",
            "its source is neither",
        ),
    ] {
        let result = on_a_partition().file(file, &format!("{line}\n")).run();
        assert!(result.is_fail(), "{line}: {result:?}");
        let message = result.message();
        assert!(message.contains("may name the volume at /mnt"), "{message}");
        assert!(message.contains(reason), "{message}");
        assert_eq!(result.remediation(), Some(UNPLAIN_TABLE), "{line}");
    }
}

#[test]
fn a_table_line_after_a_lone_carriage_return_in_a_comment_is_read() {
    // systemd ends a line there, so the comment ends too.
    let result = on_a_partition()
        .file(CLONETAB, "# old\rc /dev/sdc /dev/sdb1 /dev/sdc1\n")
        .run();
    assert!(result.is_fail(), "{result:?}");
    assert!(result.message().contains(OPENS), "{}", result.message());
}

#[test]
fn an_unreadable_table_fails_and_asks_for_sudo() {
    for file in [INITRAMFS, CLONETAB, VERITYTAB, INTEGRITYTAB] {
        let decoy = on_a_partition();
        // It exists, but reading it fails, as a root-only file does.
        decoy.fs.mock_set_path_exists(file, true);
        let result = decoy.run();
        assert!(result.is_fail(), "{result:?}");
        assert!(result.message().contains(file), "{}", result.message());
        assert_eq!(
            result.remediation(),
            Some("Run the command again with sudo.")
        );
    }
}

#[test]
fn a_table_line_the_decoys_own_boot_needs_is_never_to_be_removed() {
    let result = on_the_decoys_array("/dev/md0p2 / ext4 defaults 0 1\n")
        .file("/etc/crypttab", "")
        .file(INTEGRITYTAB, "leg /dev/sdb1\n")
        .run();
    assert!(result.is_fail(), "{result:?}");
    assert!(
        result.message().contains(&format!(
            "'leg /dev/sdb1' ({OPENS}, and the decoy's own boot needs it)"
        )),
        "{}",
        result.message()
    );
    assert_eq!(result.remediation(), Some(STORAGE_OF_ITS_OWN));
}

#[test]
fn an_initramfs_crypttab_line_that_opens_the_volume_fails_and_names_its_file() {
    for (line, shown) in [
        ("vault /dev/sdb1 none luks", "vault /dev/sdb1"),
        ("vault /dev/sdb1 none luks,noauto", "vault /dev/sdb1"),
        ("data /dev/sdc none luks", "data /dev/sdc"),
        ("other /dev/sdc /dev/sdb1 luks", "other /dev/sdc"),
    ] {
        // The lines of the other crypttab come first and are the decoy's.
        let decoy = on_a_partition()
            .file(
                "/etc/crypttab",
                "a /dev/sdc1 none luks\nb /dev/sdc1 none luks\n",
            )
            .file(INITRAMFS, &format!("# a comment\n{line}\n"));
        for allow in [Allow::Nothing, Allow::DecoyStorage] {
            let result = run_allowing(&decoy.fs, allow);
            assert!(result.is_fail(), "{line}: {result:?}");
            let message = result.message();
            let finding = format!("{INITRAMFS}: '{shown}' (");
            assert!(message.contains(&finding), "{message}");
            assert!(!message.contains("/etc/crypttab: "), "{message}");
        }
    }
}

#[test]
fn a_line_in_each_crypttab_is_named_with_its_own_file() {
    let result = on_a_partition()
        .file("/etc/crypttab", "one /dev/sdb1 none luks\n")
        .file(INITRAMFS, "two /dev/sdb1 none luks\n")
        .run();
    assert!(result.is_fail(), "{result:?}");
    let message = result.message();
    assert!(
        message.contains("/etc/crypttab: 'one /dev/sdb1'"),
        "{message}"
    );
    assert!(
        message.contains("/etc/crypttab.initramfs: 'two /dev/sdb1'"),
        "{message}"
    );
}

#[test]
fn an_initramfs_crypttab_for_the_decoys_own_drive_passes() {
    let result = on_a_partition()
        .file(INITRAMFS, "other /dev/sdc1 none luks\n")
        .run();
    assert!(result.is_pass(), "{result:?}");
}

#[test]
fn an_initramfs_crypttab_line_that_is_not_plain_fails() {
    let result = on_a_partition()
        .file("/etc/crypttab", "a /dev/sdc1 none luks\n")
        .file(
            INITRAMFS,
            "b /dev/sdc1 none luks\nvault dev/sdb1 none luks\n",
        )
        .run();
    assert!(result.is_fail(), "{result:?}");
    let message = result.message();
    let finding = format!("{INITRAMFS}: 'vault dev/sdb1");
    assert!(message.contains(&finding), "{message}");
    assert_eq!(result.remediation(), Some(UNPLAIN_CRYPTTAB));
}
