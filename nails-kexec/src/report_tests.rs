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

/// The update's note gives two hours, so the trial's ten minutes are not said.
#[test]
fn a_first_entry_with_an_update_waiting_names_one_limit() {
    let dir = volume();
    std::fs::write(dir.path().join(".autorelabel"), "").unwrap();
    let root = File::open(dir.path()).unwrap();
    let lines = notices(root.as_fd(), "", 0, &key(), false).unwrap();
    assert_eq!(lines[0], journal::TRIAL_UPDATE);
    assert!(journal::TRIAL.starts_with(journal::TRIAL_UPDATE));
    assert!(lines.iter().all(|line| !line.contains("minutes")), "{lines:?}");
}

/// `lines` without the first, which names this version.
fn after_version(mut lines: Vec<String>) -> Vec<String> {
    assert!(lines.remove(0).starts_with("This is version "));
    lines
}

#[test]
fn status_says_the_rest_when_the_update_folder_does_not_read() {
    let dir = volume();
    let ready = dir.path().join("etc/nails/update/ready");
    std::fs::create_dir_all(&ready).unwrap();
    let root = File::open(dir.path()).unwrap();
    let lines = after_version(status(root.as_fd(), false).unwrap());
    assert!(lines[0].starts_with("An update on the volume does not read: "), "{lines:?}");
    assert_eq!(lines[1], "No start yet.");
}

#[test]
fn status_names_the_entry_the_kernel_and_the_reaching_services() {
    let dir = volume();
    let root = File::open(dir.path()).unwrap();
    let lines = after_version(status(root.as_fd(), true).unwrap());
    assert_eq!(lines[0], "No start yet.");
    assert!(lines[1].contains("activate --cancel"));
    assert!(lines[2].ends_with("syncthing@alice.service"), "{lines:?}");
}

#[test]
fn a_sessions_status_names_its_own_start_and_no_loaded_kernel() {
    let dir = volume();
    let root = File::open(dir.path()).unwrap();
    journal::attempt(root.as_fd(), &key()).unwrap();
    // Before the first login nothing says that this session started.
    let lines = after_version(session(root.as_fd()).unwrap());
    assert_eq!(lines[0], "This session's start is not recorded as finished yet.");
    assert!(lines[1].ends_with("syncthing@alice.service"), "{lines:?}");
    assert_eq!(lines.len(), 2, "{lines:?}");
    let path = dir.path().join(journal::PATH);
    let text = std::fs::read_to_string(&path).unwrap();
    // Nor does a start into an update, where nobody logs in.
    std::fs::write(&path, format!("{text}update\n")).unwrap();
    let lines = after_version(session(root.as_fd()).unwrap());
    assert_eq!(lines[0], "This session's start is not recorded as finished yet.");
    // Once that one runs into its limit, its status says so.
    std::fs::write(&path, format!("{text}update\nno-arrival\n")).unwrap();
    let lines = after_version(session(root.as_fd()).unwrap());
    assert!(lines[0].ends_with("It has run into its limit of two hours."), "{lines:?}");
    std::fs::write(&path, format!("{text}arrived display=1 wifi=0\n")).unwrap();
    let lines = after_version(session(root.as_fd()).unwrap());
    assert_eq!(lines[0], "This session's start finished (display=1 wifi=0).");
}

#[test]
fn an_unreadable_starter_refuses_both() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("etc/systemd")).unwrap();
    std::fs::write(dir.path().join("etc/systemd/system"), "").unwrap();
    let root = File::open(dir.path()).unwrap();
    assert_eq!(notices(root.as_fd(), "", 0, &key(), false).unwrap_err().id, "unreadable");
    assert_eq!(status(root.as_fd(), false).unwrap_err().id, "unreadable");
    assert_eq!(session(root.as_fd()).unwrap_err().id, "unreadable");
}
