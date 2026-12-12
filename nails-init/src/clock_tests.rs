// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::fs::symlink;

fn sysroot() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(dir.path().join("etc")).expect("mkdir");
    std::fs::create_dir_all(dir.path().join("usr/share/zoneinfo/Europe")).expect("mkdir");
    std::fs::write(dir.path().join("usr/share/zoneinfo/Europe/Zurich"), "TZif").expect("write");
    std::fs::write(dir.path().join("usr/share/zoneinfo/UTC"), "TZif").expect("write");
    symlink("/usr/share/zoneinfo/UTC", dir.path().join("etc/localtime")).expect("symlink");
    std::fs::write(dir.path().join("etc/adjtime"), "0.1 2 3.0\n4\nUTC\n").expect("write");
    dir
}

#[test]
fn the_decoys_local_clock_and_zone_are_written_into_the_hidden_root() {
    let root = sysroot();
    let clock = Clock { local: true, zone: Some("Europe/Zurich".into()) };
    apply(root.path(), Some(&clock)).expect("applied");
    let adjtime = std::fs::read_to_string(root.path().join("etc/adjtime")).expect("adjtime");
    assert_eq!(adjtime.lines().nth(2), Some("LOCAL"));
    let link = std::fs::read_link(root.path().join("etc/localtime")).expect("the link");
    assert_eq!(link, Path::new("../usr/share/zoneinfo/Europe/Zurich"));
    assert!(!root.path().join("etc/localtime.nails").exists());
    apply(root.path(), Some(&Clock { local: false, zone: None })).expect("applied");
    let adjtime = std::fs::read_to_string(root.path().join("etc/adjtime")).expect("adjtime");
    assert_eq!(adjtime, "0.0 0 0.0\n0\nUTC\n");
    assert_eq!(std::fs::read_link(root.path().join("etc/localtime")).expect("kept"), link);
}

#[test]
fn nothing_is_written_without_a_clock_or_for_a_zone_the_root_lacks() {
    let root = sysroot();
    apply(root.path(), None).expect("nothing to do");
    let adjtime = std::fs::read_to_string(root.path().join("etc/adjtime")).expect("adjtime");
    assert_eq!(adjtime, "0.1 2 3.0\n4\nUTC\n");
    apply(root.path(), Some(&Clock { local: false, zone: Some("Mars/Olympus".into()) }))
        .expect("applied");
    let link = std::fs::read_link(root.path().join("etc/localtime")).expect("the link");
    assert_eq!(link, Path::new("/usr/share/zoneinfo/UTC"), "a missing zone leaves the link");
}

#[test]
fn a_link_out_of_the_root_is_not_followed() {
    let root = sysroot();
    let outside = tempfile::tempdir().expect("a directory");
    let victim = outside.path().join("adjtime");
    std::fs::write(&victim, "keep").expect("write");
    std::fs::remove_file(root.path().join("etc/adjtime")).expect("unlink");
    symlink(&victim, root.path().join("etc/adjtime")).expect("symlink");
    assert_eq!(apply(root.path(), Some(&Clock { local: true, zone: None })), Err(Why::Clock));
    assert_eq!(std::fs::read_to_string(&victim).expect("read"), "keep");
}
