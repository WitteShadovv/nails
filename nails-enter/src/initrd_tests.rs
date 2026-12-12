// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::kernel::open_root;
use crate::tests_deadline::within;
use crate::tests_newc::unpack;
use std::os::fd::AsFd;

fn init_binary() -> Vec<u8> {
    let mut bytes = b"\x7fELF ... ".to_vec();
    bytes.extend_from_slice(INIT_MARKER.as_bytes());
    bytes.extend_from_slice(b" ... end");
    bytes
}

#[test]
fn only_an_init_of_this_version_is_carried() {
    assert!(check_init(&init_binary()).is_ok());
    let other = INIT_MARKER.replace(" nails.conf", " nails.conf 0");
    assert_eq!(check_init(other.as_bytes()).expect_err("refused").id, "init-version");
    assert_eq!(check_init(b"").expect_err("refused").id, "init-version");
}

#[test]
fn a_module_lies_under_lib_modules_by_its_file_name() {
    assert_eq!(ram_path("kernel/fs/ext4/ext4.ko.xz").expect("a path"), "/lib/modules/ext4.ko.xz");
    assert!(ram_path("kernel/fs/").is_err());
    assert!(ram_path("kernel/..").is_err());
}

#[test]
fn the_ram_disk_holds_init_the_modules_and_then_the_configuration() {
    let init = init_binary();
    let modules = vec![("/lib/modules/ext4.ko.xz".to_string(), b"module".to_vec())];
    let mut file = first(&init, &modules).expect("the first archive");
    let mut bytes = Vec::new();
    file.rewind().expect("rewind");
    file.read_to_end(&mut bytes).expect("read");
    let read = unpack(&bytes).expect("one archive");
    let names: Vec<&str> = read.iter().map(|(name, ..)| name.as_str()).collect();
    assert_eq!(names, ["lib", "lib/modules", "init", "lib/modules/ext4.ko.xz"]);
    assert_eq!(read[2].2, init);
    let first_len = bytes.len();
    append_conf(&mut file, b"nails.conf 1\n").expect("append");
    let mut all = Vec::new();
    file.rewind().expect("rewind");
    file.read_to_end(&mut all).expect("read");
    assert_eq!(all[..first_len], bytes[..]);
    let conf = unpack(&all[first_len..]).expect("the second archive");
    assert_eq!(conf, [("nails.conf".to_string(), 0o100_600, b"nails.conf 1\n".to_vec())]);
    let zeroed = file.try_clone().expect("a second handle");
    within(move || zero(&zeroed)).expect("zero");
    assert_eq!(file.metadata().expect("metadata").len(), 0);
}

#[test]
fn zeroing_overwrites_before_it_empties() {
    let file = memfd::create().expect("a memory file");
    file.write_all_at(&vec![7u8; 200_000], 0).expect("write");
    let probe = file.try_clone().expect("a second handle");
    within(move || zero(&file)).expect("zero");
    assert_eq!(probe.metadata().expect("metadata").len(), 0);
}

#[test]
fn zeroing_overwrites_every_byte_and_no_more() {
    // A file sealed against shrinking keeps what the overwrite left, since
    // the emptying then fails: every byte zero, the length unchanged.
    let len = 200_000;
    let mut file = memfd::create().expect("a memory file");
    file.write_all_at(&vec![7u8; len], 0).expect("write");
    rustix::fs::fcntl_add_seals(&file, rustix::fs::SealFlags::SHRINK).expect("seal");
    let zeroed = file.try_clone().expect("a second handle");
    assert!(within(move || zero(&zeroed)).is_err(), "the emptying is refused");
    let mut bytes = Vec::new();
    file.rewind().expect("rewind");
    file.read_to_end(&mut bytes).expect("read");
    assert_eq!(bytes.len(), len);
    assert!(bytes.iter().all(|byte| *byte == 0));
}

#[test]
fn modules_are_read_inside_the_volume_and_named_once() {
    let dir = tempfile::tempdir().expect("a directory");
    let tree = dir.path().join("lib/modules/6.12.58/kernel");
    std::fs::create_dir_all(tree.join("fs")).expect("mkdir");
    std::fs::create_dir_all(tree.join("other")).expect("mkdir");
    std::fs::write(tree.join("fs/ext4.ko.xz"), b"ext4").expect("write");
    std::fs::write(tree.join("other/ext4.ko.xz"), b"other").expect("write");
    let root = open_root(dir.path()).expect("the root");
    let paths = vec!["kernel/fs/ext4.ko.xz".to_string()];
    let read = read_modules(root.as_fd(), "lib/modules/6.12.58", &paths).expect("read");
    assert_eq!(read, [("/lib/modules/ext4.ko.xz".to_string(), b"ext4".to_vec())]);
    let twice = vec![paths[0].clone(), "kernel/other/ext4.ko.xz".to_string()];
    let refused = read_modules(root.as_fd(), "lib/modules/6.12.58", &twice).expect_err("refused");
    assert_eq!(refused.id, "module-name");
    let missing = vec!["kernel/fs/jbd2.ko.xz".to_string()];
    let refused = read_modules(root.as_fd(), "lib/modules/6.12.58", &missing).expect_err("refused");
    assert_eq!(refused.id, "module-unreadable");
}
