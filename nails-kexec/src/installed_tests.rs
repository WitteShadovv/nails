// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use nails_enter::kernel::open_root;
use rustix::fd::AsFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;

/// A volume with both programs in place, and the running program's file.
fn volume() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("a directory");
    let sbin = dir.path().join(SBIN);
    std::fs::create_dir_all(&sbin).expect("mkdir");
    std::fs::write(sbin.join("nails-init"), b"init").expect("write");
    let running = dir.path().join("running");
    for file in [sbin.join("nails"), running.clone()] {
        std::fs::write(&file, b"program").expect("write");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    (dir, running)
}

#[test]
fn a_volume_that_does_not_hold_the_running_program_where_its_units_run_it_is_refused() {
    let (dir, running) = volume();
    let root = open_root(dir.path()).expect("open the volume");
    let id = || check_program(root.as_fd(), &running).err().map(|refusal| refusal.id);
    let installed = dir.path().join(LINK_TARGET);
    assert_eq!(id(), None);
    std::fs::write(&installed, b"another build").expect("write");
    assert_eq!(id(), Some("kernel-hook"), "another build");
    std::fs::write(&installed, b"program").expect("write");
    std::fs::set_permissions(&installed, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    assert_eq!(id(), Some("kernel-hook"), "not executable");
    std::fs::set_permissions(&installed, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    assert_eq!(id(), None);
    // An earlier preview's volume: the program under its old name.
    std::fs::rename(&installed, installed.with_file_name("nails-kexec")).expect("rename");
    assert_eq!(id(), Some("kernel-hook"), "the old name");
    std::fs::create_dir(&installed).expect("mkdir");
    assert_eq!(id(), Some("kernel-hook"), "a directory");
}

/// The readiness report makes this check too; the faults' table holds
/// `enter`'s call.
#[test]
fn the_report_looks_at_the_installed_program() {
    let report = include_str!("readiness.rs");
    assert!(report.contains("installed::check_program("));
    assert!(report.contains("installed::check_finished("));
}

#[test]
fn a_start_program_left_at_the_top_goes_only_when_it_is_the_installed_one() {
    let (dir, _) = volume();
    let top = Top::open(dir.path()).expect("the top");
    let left = dir.path().join("nails-init");
    std::fs::write(&left, b"init").expect("write");
    tidy(&top).expect("tidied");
    assert!(!left.exists(), "the installed one's copy");
    std::fs::write(&left, b"another build").expect("write");
    tidy(&top).expect("tidied");
    assert_eq!(std::fs::read(&left).expect("read"), b"another build");
    std::fs::remove_file(&left).expect("rm");
    symlink("usr/local/sbin/nails-init", &left).expect("symlink");
    tidy(&top).expect("tidied");
    assert!(left.is_symlink(), "a link is not init's");
}

#[test]
fn what_a_killed_swap_left_goes_and_nothing_else() {
    let (dir, _) = volume();
    let at = |name: &str| dir.path().join(name);
    std::fs::write(at(".nails.12-0.new"), b"program").expect("write");
    symlink(LINK_TARGET, at(".nails.345-6.new")).expect("symlink");
    symlink(OLD_TARGET, at(".nails.345-7.new")).expect("symlink");
    // Under a swap's name, but not init's.
    symlink("notes", at(".nails.8-8.new")).expect("symlink");
    let kept = [
        ".nails.new",
        ".nails.a-0.new",
        ".nails.12-.new",
        ".nails.1-2.old",
        "nails.1-2.new",
        ".nails.9-9.new",
        ".nails.9-9.kept",
    ];
    for name in kept {
        std::fs::write(at(name), b"the user's").expect("write");
    }
    std::fs::create_dir(at(".nails.7-7.new")).expect("mkdir");
    tidy(&Top::open(dir.path()).expect("the top")).expect("tidied");
    assert!(!at(".nails.12-0.new").exists());
    assert!(!at(".nails.345-6.new").is_symlink());
    assert!(!at(".nails.345-7.new").is_symlink());
    assert!(at(".nails.8-8.new").is_symlink());
    for name in kept {
        assert!(at(name).exists(), "{name}");
    }
    assert!(at(".nails.7-7.new").is_dir());
}
