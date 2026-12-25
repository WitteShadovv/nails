// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The crash stores asked again after the question.

use super::*;
use std::fs;
use tempfile::TempDir;

const SIZE: &str = "sys/module/pstore/parameters/kmsg_bytes";
const BACKEND: &str = "sys/module/pstore/parameters/backend";
const SWITCH: &str = "sys/module/efi_pstore/parameters/pstore_disable";
const TAINTED: &str = "proc/sys/kernel/tainted";

/// A system whose stores are muted, with a switch nobody can set.
fn muted() -> TempDir {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("a directory");
    for (path, text) in
        [(SIZE, "0\n"), (BACKEND, "efi_pstore\n"), (SWITCH, "N\n"), (TAINTED, "0\n")]
    {
        let path = dir.path().join(path);
        fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir");
        fs::write(path, text).expect("write");
    }
    let fixed = fs::Permissions::from_mode(0o444);
    fs::set_permissions(dir.path().join(SWITCH), fixed).expect("chmod");
    dir
}

fn asked(dir: &TempDir) -> Result<(), Refusal> {
    still_muted(&dir.path().join("sys"), &dir.path().join("proc"))
}

#[test]
fn a_dump_size_that_came_back_refuses_and_is_not_set_again() {
    let dir = muted();
    asked(&dir).expect("still muted");
    // A mount of pstore that names kmsg_bytes, between the two looks.
    fs::write(dir.path().join(SIZE), "10240\n").expect("write");
    let refusal = asked(&dir).expect_err("the size came back");
    assert_eq!(refusal.id, "crash-collector");
    assert_eq!(
        refusal.text,
        "this changed after the crash stores were muted: the kernel's crash store is not muted"
    );
    assert_eq!(fs::read_to_string(dir.path().join(SIZE)).expect("read"), "10240\n");
}

#[test]
fn a_backend_or_an_oops_that_came_since_refuses() {
    for (path, text, says) in
        [(BACKEND, "erst\n", "the crash store erst"), (TAINTED, "128\n", "has had an oops")]
    {
        let dir = muted();
        fs::write(dir.path().join(path), text).expect("write");
        let refusal = asked(&dir).expect_err(says);
        assert_eq!(refusal.id, "crash-collector");
        assert!(refusal.text.contains("changed after") && refusal.text.contains(says), "{refusal}");
    }
}

#[test]
fn a_fact_that_no_longer_reads_refuses() {
    let dir = muted();
    let size = dir.path().join(SIZE);
    fs::remove_file(&size).expect("remove");
    fs::create_dir(&size).expect("mkdir");
    let refusal = asked(&dir).expect_err("EISDIR");
    assert_eq!(refusal.id, "unreadable");
}

#[test]
fn activate_asks_again_before_and_after_the_close() {
    let source = include_str!("activate.rs");
    let (_, after) = source.split_once("\n    confirm(").expect("the question");
    let (open, closed) = after.split_once("close::close(").expect("the close");
    for part in [open, closed] {
        assert_eq!(part.matches("again::ask(&busctl, systemctl.as_deref())").count(), 1);
    }
}
