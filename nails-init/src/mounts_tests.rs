// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::tests_fake::Fake;
use std::os::unix::fs::PermissionsExt;

/// The specials as the fake logs them. The flags are MS_NOSUID (0x2),
/// MS_NODEV (0x4) and MS_NOEXEC (0x8).
const SPECIALS: [&str; 9] = [
    "mount proc proc proc 0xe ",
    "mount sysfs sysfs sys 0xe ",
    "mount devtmpfs devtmpfs dev 0x2 mode=0755",
    "mount devpts devpts dev/pts 0xa mode=0620,gid=5",
    "mount tmpfs tmpfs dev/shm 0x6 mode=1777",
    "mount tmpfs tmpfs run 0x6 mode=0755",
    "mount ramfs ramfs run/keys 0x6 mode=0750",
    "mount cgroup2 cgroup2 sys/fs/cgroup 0xe nsdelegate,memory_recursiveprot",
    "mount tmpfs tmpfs run/nails 0xa mode=0700",
];

#[test]
fn the_specials_mount_in_order_and_nails_gets_a_tmpfs_of_its_own() {
    let fake = Fake::new();
    specials(&fake).unwrap();
    assert_eq!(fake.log(), SPECIALS);
    let mode = std::fs::metadata(at(&fake, NAILS)).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o700);
}

#[test]
fn nails_s_own_tmpfs_lets_nodes_open_where_run_does_not() {
    // /run is nodev, as systemd mounts it; nails-init's nodes need a
    // filesystem that opens them.
    assert!(SPECIALS[5].ends_with(" 0x6 mode=0755"));
    assert!(SPECIALS[8].ends_with(" 0xa mode=0700"));
    let fake = Fake::new();
    fake.fail("mount tmpfs tmpfs run/nails");
    assert_eq!(specials(&fake), Err(Why::Mount));
}

#[test]
fn a_special_that_does_not_mount_stops_the_mounts() {
    let fake = Fake::new();
    fake.fail("mount tmpfs tmpfs run ");
    assert_eq!(specials(&fake), Err(Why::Mount));
    assert_eq!(fake.log(), SPECIALS[..6]);
    assert!(!at(&fake, NAILS).exists());
}

#[test]
fn the_keys_are_labelled_again_once_the_policy_is_loaded() {
    let fake = Fake::new();
    specials(&fake).unwrap();
    let file = at(&fake, "/run/systemd/relabel-extra.d/nails.relabel");
    let asked = std::fs::read_to_string(file).unwrap();
    assert_eq!(asked, "/run/keys\n/etc/localtime\n/etc/adjtime\n");
    // Every path the clock step writes into the hidden root is asked for,
    // so an SELinux copy labels it once its policy is loaded.
    for written in ["/etc/localtime", "/etc/adjtime"] {
        assert!(asked.lines().any(|line| line == written), "{written}");
        let name = written.trim_start_matches("/etc/");
        let zone = include_str!("zone.rs");
        assert!(zone.contains(&format!("\"{name}\"")), "the clock step writes {name}");
    }
}

#[test]
fn a_relabel_request_that_cannot_be_written_stops_the_mounts() {
    let fake = Fake::new();
    std::fs::create_dir_all(at(&fake, "/run")).unwrap();
    std::fs::write(at(&fake, "/run/systemd"), "a file where the directory goes").unwrap();
    assert_eq!(specials(&fake), Err(Why::Mount));
    let fake = Fake::new();
    std::fs::create_dir_all(at(&fake, RELABEL.0)).unwrap();
    assert_eq!(specials(&fake), Err(Why::Mount));
}

#[test]
fn a_nails_directory_already_there_is_an_error() {
    let fake = Fake::new();
    std::fs::create_dir_all(at(&fake, NAILS)).unwrap();
    assert_eq!(specials(&fake), Err(Why::Mount));
}

#[test]
fn the_specials_move_into_the_new_root() {
    let fake = Fake::new();
    let new_root = at(&fake, "/sysroot");
    into(&fake, &new_root).unwrap();
    let moves = ["move dev sysroot/dev", "move proc sysroot/proc", "move sys sysroot/sys"];
    assert_eq!(fake.log(), [&moves[..], &["move run sysroot/run"]].concat());
    for dir in ["dev", "proc", "sys", "run"] {
        assert!(new_root.join(dir).is_dir(), "{dir}");
    }
}

#[test]
fn a_move_that_fails_stops_the_switch() {
    let fake = Fake::new();
    fake.fail("move proc");
    assert_eq!(into(&fake, &at(&fake, "/sysroot")), Err(Why::Switch));
    assert_eq!(fake.log(), ["move dev sysroot/dev", "move proc sysroot/proc"]);
}
