// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use nails_tripwire::effects::{LONG, UPDATE};
use rustix::fd::AsFd;
use std::fs::File;
use std::os::unix::fs::symlink;
use std::path::Path;

fn waits(root: &Path) -> Result<bool, Refusal> {
    update_waiting(File::open(root).expect("open").as_fd())
}

#[test]
fn whatever_gets_the_longer_limit_is_seen_before_the_entry() {
    // Every target the tripwire gives the longer limit has its causes here,
    // and no other does.
    assert!(LONG.iter().all(|unit| WAITING.iter().any(|(_, target)| target == unit)));
    assert!(WAITING.iter().all(|(_, target)| LONG.contains(target)));
    for (name, _) in WAITING {
        let dir = tempfile::tempdir().expect("a directory");
        std::fs::create_dir(dir.path().join("etc")).expect("etc");
        assert!(!waits(dir.path()).expect("read"));
        // The target of a link need not exist: the link alone counts.
        symlink("/var/cache/none", dir.path().join(name)).expect("link");
        assert!(waits(dir.path()).expect("read"), "{name}");
        std::fs::remove_file(dir.path().join(name)).expect("remove");
        std::fs::write(dir.path().join(name), b"").expect("file");
        assert!(waits(dir.path()).expect("read"), "{name}");
    }
}

#[test]
fn a_link_on_the_volume_does_not_lead_to_the_decoy() {
    let decoy = tempfile::tempdir().expect("a directory");
    symlink("/var/x", decoy.path().join("system-update")).expect("link");
    let dir = tempfile::tempdir().expect("a directory");
    symlink(decoy.path(), dir.path().join("etc")).expect("link");
    assert!(!waits(dir.path()).expect("read"));
}

#[test]
fn a_root_that_does_not_read_refuses() {
    let file = tempfile::NamedTempFile::new().expect("a file");
    assert_eq!(waits(file.path()).expect_err("no directory").id, "unreadable");
}

#[test]
fn the_note_names_the_tripwires_own_limit() {
    assert_eq!(UPDATE, 2 * 60 * 60);
    assert!(UPDATE_NOTE.contains("after two hours at the latest"));
    assert!(!UPDATE_NOTE.to_lowercase().contains("other system"));
}
