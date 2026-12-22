// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use rustix::fd::AsFd;
use std::fs::File;

/// A volume whose system starts syncthing for a user.
fn volume() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let wants = dir.path().join("etc/systemd/system/multi-user.target.wants");
    std::fs::create_dir_all(&wants).unwrap();
    std::fs::write(wants.join("syncthing@alice.service"), "").unwrap();
    dir
}

fn key() -> journal::Key {
    journal::Key { running: "6.12.41".into(), entered: "6.18.2".into(), firmware: "1.31".into() }
}

#[test]
fn the_notices_name_the_reaching_services_and_a_first_entry() {
    let dir = volume();
    let root = File::open(dir.path()).unwrap();
    let lines = notices(root.as_fd(), "", 0, &key(), false).unwrap();
    assert_eq!(lines[0], journal::TRIAL);
    assert!(lines[1].ends_with("other machines: syncthing@alice.service"), "{lines:?}");
    let lines = notices(root.as_fd(), "", 2, &key(), false).unwrap();
    assert!(lines[0].contains("2 line(s)"), "{lines:?}");
}

#[test]
fn status_names_the_entry_the_kernel_and_the_reaching_services() {
    let dir = volume();
    let root = File::open(dir.path()).unwrap();
    let lines = status(root.as_fd(), true).unwrap();
    assert_eq!(lines[0], "No start yet.");
    assert!(lines[1].contains("activate --cancel"));
    assert!(lines[2].ends_with("syncthing@alice.service"), "{lines:?}");
}

#[test]
fn an_unreadable_starter_refuses_both() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("etc/systemd")).unwrap();
    std::fs::write(dir.path().join("etc/systemd/system"), "").unwrap();
    let root = File::open(dir.path()).unwrap();
    assert_eq!(notices(root.as_fd(), "", 0, &key(), false).unwrap_err().id, "unreadable");
    assert_eq!(status(root.as_fd(), false).unwrap_err().id, "unreadable");
}
