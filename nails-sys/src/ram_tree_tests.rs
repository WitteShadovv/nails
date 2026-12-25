// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::fs::PermissionsExt;

const TABLE: &str = "\
20 1 254:1 / / rw,relatime - ext4 /dev/vda1 rw
21 20 0:5 / /proc rw - proc proc rw
30 20 253:0 / /mnt/data rw - ext4 /dev/mapper/data rw
31 30 0:40 / /mnt/data/tmp rw - tmpfs tmpfs rw
32 20 253:0 /docs /srv/docs rw - ext4 /dev/mapper/data rw
33 20 254:9 / /media/stick rw - vfat /dev/sdb1 rw
";

fn table() -> Vec<MountEntry> {
    crate::mountinfo::parse_mountinfo(TABLE)
}

/// Every mount of the volume's file system goes, a bind of a part of it
/// too, and no other one.
#[test]
fn every_mount_of_the_files_own_file_system_is_named() {
    let held = held(&table(), Path::new("/mnt/data/gui/bin/session")).unwrap();
    assert_eq!(held.at, Path::new("/mnt/data"));
    assert_eq!(
        held.points,
        [Path::new("/srv/docs"), Path::new("/mnt/data")]
    );
}

/// One mount of the file system left, wherever it is, still holds it. A
/// table that reads as empty is no proof that none is left.
#[test]
fn a_mount_of_the_file_system_that_is_left_is_seen() {
    let held = held(&table(), Path::new("/mnt/data/nails")).unwrap();
    assert!(held.is_in(&table()).unwrap());
    let mut mounts = table();
    mounts.retain(|mount| mount.dev != "253:0");
    assert!(!held.is_in(&mounts).unwrap());
    assert!(held.is_in(&[]).is_err());
}

/// A program on the system's own disk has no volume to let go of, and the
/// root is never taken away, wherever else that disk is mounted.
#[test]
fn the_systems_own_file_system_is_never_named() {
    assert_eq!(held(&table(), Path::new("/usr/bin/session")), None);
    let twice = format!("{TABLE}34 20 254:1 /var /mnt/var rw - ext4 /dev/vda1 rw\n");
    let twice = crate::mountinfo::parse_mountinfo(&twice);
    assert_eq!(held(&twice, Path::new("/mnt/var/session")), None);
    assert_eq!(held(&[], Path::new("/mnt/data/nails")), None);
}

#[test]
fn the_room_is_half_of_the_free_memory_up_to_the_limit() {
    let free = |kib: u64| format!("MemTotal: 9 kB\nMemAvailable:   {kib} kB\n");
    assert_eq!(room(&free(1000)), 512_000);
    assert_eq!(room(&free(64 << 20)), MOST);
    assert_eq!(room("MemTotal: 9 kB\n"), 0);
}

#[test]
fn a_copy_has_the_bytes_and_the_mode_and_takes_its_room() {
    let dir = tempfile::tempdir().unwrap();
    let top = File::open(dir.path()).unwrap();
    let mut room = 10;
    put(
        top.as_fd(),
        Path::new("gui/bin/session"),
        &mut &b"window"[..],
        0o711,
        &mut room,
    )
    .unwrap();
    put(
        top.as_fd(),
        Path::new("gui/bin/two"),
        &mut &b"1234"[..],
        0o4644,
        &mut room,
    )
    .unwrap();
    assert_eq!(room, 0);
    let file = dir.path().join("gui/bin/session");
    assert_eq!(std::fs::read(&file).unwrap(), b"window");
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&file), 0o711);
    assert_eq!(mode(&dir.path().join("gui/bin/two")), 0o644);
    assert_eq!(mode(&dir.path().join("gui")), 0o755);
}

/// More than the room refuses, whatever size the file claims to have.
#[test]
fn a_copy_past_the_room_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let top = File::open(dir.path()).unwrap();
    let mut room = 5;
    let error = put(
        top.as_fd(),
        Path::new("a"),
        &mut &b"window"[..],
        0o644,
        &mut room,
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
}

#[test]
fn a_copy_lies_below_the_top_alone() {
    let dir = tempfile::tempdir().unwrap();
    let top = File::open(dir.path()).unwrap();
    for at in ["/etc/x", "../x", "a/../../x", ""] {
        let done = put(top.as_fd(), Path::new(at), &mut &b""[..], 0o644, &mut 9);
        assert!(done.is_err(), "{at}");
    }
}
