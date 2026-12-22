// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::cell::RefCell;

/// A fake sysfs with the disk `vda` (253:0) and its partition 2 (253:2)
/// from sector 22,048, and a second disk `vdb` (253:16) whose partition 2
/// (253:18) starts at sector 4,096.
fn machine() -> (tempfile::TempDir, Sysfs) {
    let dir = tempfile::tempdir().expect("a directory");
    let root = dir.path();
    for sub in ["dev/block", "class/block"] {
        std::fs::create_dir_all(root.join(sub)).expect("mkdir");
    }
    let nodes = [
        ("pci0/vda", "253:0", None),
        ("pci0/vda/vda2", "253:2", Some((2, 22_048))),
        ("pci0/vdb", "253:16", None),
        ("pci0/vdb/vdb2", "253:18", Some((2, 4_096))),
    ];
    for (path, dev, partition) in nodes {
        let at = root.join("devices").join(path);
        std::fs::create_dir_all(&at).expect("mkdir");
        std::fs::write(at.join("dev"), format!("{dev}\n")).expect("write");
        if let Some((number, start)) = partition {
            std::fs::write(at.join("partition"), format!("{number}\n")).expect("write");
            std::fs::write(at.join("start"), format!("{start}\n")).expect("write");
        }
        std::os::unix::fs::symlink(&at, root.join("dev/block").join(dev)).expect("link");
        let name = Path::new(path).file_name().expect("a name");
        std::os::unix::fs::symlink(&at, root.join("class/block").join(name)).expect("link");
    }
    let sys = Sysfs { root: root.to_path_buf() };
    (dir, sys)
}

fn disk() -> DevNum {
    DevNum::parse("253:0").expect("a device number")
}

fn luks() -> Vec<u8> {
    let mut first = b"LUKS\xba\xbe\x00\x02".to_vec();
    first.resize(4096, 0);
    first
}

fn bitlocker() -> Vec<u8> {
    let mut first = b"\xeb\x58\x90-FVE-FS-".to_vec();
    first.resize(4096, 0);
    first
}

#[test]
fn the_known_headers_are_told_and_noise_is_not() {
    assert_eq!(kind(&luks()), Some("LUKS"));
    assert_eq!(kind(&bitlocker()), Some("BitLocker"));
    assert_eq!(kind(&[0x5a; 4096]), None);
    assert_eq!(kind(b"LUKS"), None);
    assert_eq!(kind(b"\0\0\0-FVE-FS"), None);
}

#[test]
fn a_luks_header_on_the_partition_refuses_and_is_read_at_its_start() {
    let (_dir, sys) = machine();
    let asked = RefCell::new(Vec::new());
    let refused = check(&sys, disk(), 2, "", |node, start| {
        asked.borrow_mut().push((node.to_path_buf(), start));
        Ok(luks())
    })
    .expect_err("refused");
    assert_eq!(refused.id, "visible-header");
    assert!(refused.text.contains("LUKS") && refused.text.contains(ACCEPT), "{}", refused.text);
    assert_eq!(*asked.borrow(), [(PathBuf::from("/dev/vda"), 22_048)]);
}

#[test]
fn a_whole_disk_volume_is_read_at_sector_zero() {
    let (_dir, sys) = machine();
    let asked = RefCell::new(Vec::new());
    let refused = check(&sys, disk(), 0, "", |node, start| {
        asked.borrow_mut().push((node.to_path_buf(), start));
        Ok(bitlocker())
    })
    .expect_err("refused");
    assert!(refused.text.contains("BitLocker"));
    assert_eq!(*asked.borrow(), [(PathBuf::from("/dev/vda"), 0)]);
}

#[test]
fn the_settings_line_accepts_without_a_read() {
    let (_dir, sys) = machine();
    let text = format!("# the operator's\n  {ACCEPT}  \n");
    check(&sys, disk(), 2, &text, |_, _| panic!("read")).expect("accepted");
    assert!(!accepted("accept-visible-headers\n# accept-visible-header"));
    assert!(!accepted("Accept-Visible-Header\n"));
}

#[test]
fn no_header_enters() {
    let (_dir, sys) = machine();
    check(&sys, disk(), 2, "", |_, _| Ok(vec![0x5a; 4096])).expect("enters");
}

#[test]
fn a_read_that_fails_or_a_partition_that_is_gone_refuses() {
    let (_dir, sys) = machine();
    let refused = check(&sys, disk(), 2, "", |_, _| Err(io::Error::other("EIO")));
    assert_eq!(refused.expect_err("refused").id, "stack-unreadable");
    let refused = check(&sys, disk(), 3, "", |_, _| Ok(Vec::new()));
    assert_eq!(refused.expect_err("refused").id, "stack-unreadable");
    let other = DevNum::parse("253:9").expect("a number");
    assert_eq!(
        check(&sys, other, 0, "", |_, _| Ok(Vec::new())).expect_err("no").id,
        "stack-unreadable"
    );
}

#[test]
fn the_drive_reader_never_sees_the_accept_line() {
    let text = format!("# a comment\n{ACCEPT}\n  {ACCEPT}  \naccept-drive-log S1\n");
    assert_eq!(without_accept(&text), "# a comment\naccept-drive-log S1\n");
    // Only a line that is the word alone goes: the drive reader judges the rest.
    let mixed = format!("{ACCEPT} accept-drive-log S2\n");
    assert_eq!(without_accept(&mixed), mixed);
    // The settings reader takes the accept line and reads the serials.
    let read = crate::settings::read(&text).expect("read");
    assert_eq!(read.serials, ["S1"]);
}

#[test]
fn the_partition_is_read_on_its_own_disk() {
    let (_dir, sys) = machine();
    let second = DevNum::parse("253:16").expect("a number");
    for (disk, want) in [(disk(), ("/dev/vda", 22_048)), (second, ("/dev/vdb", 4_096))] {
        let asked = RefCell::new(Vec::new());
        check(&sys, disk, 2, "", |node, start| {
            asked.borrow_mut().push((node.to_path_buf(), start));
            Ok(vec![0x5a; 4096])
        })
        .expect("enters");
        assert_eq!(*asked.borrow(), [(PathBuf::from(want.0), want.1)]);
    }
}

#[test]
fn a_short_read_refuses() {
    let (_dir, sys) = machine();
    let refused = check(&sys, disk(), 2, "", |_, _| Ok(b"LUKS".to_vec()));
    assert_eq!(refused.expect_err("refused").id, "stack-unreadable");
    check(&sys, disk(), 2, "", |_, _| Ok(vec![0x5a; 11])).expect("eleven bytes are enough");
}
