// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};

/// A `/run` with the decoy's NetworkManager and resolved per-link state, and
/// one profile NetworkManager holds in memory.
fn run_with_state() -> tempfile::TempDir {
    let run = tempfile::tempdir().unwrap();
    let r = run.path();
    fs::create_dir_all(r.join("NetworkManager/devices")).unwrap();
    fs::write(
        r.join("NetworkManager/devices/2"),
        "[device]\nmanaged=true\n",
    )
    .unwrap();
    fs::create_dir_all(r.join("NetworkManager/system-connections")).unwrap();
    fs::write(
        r.join("NetworkManager/system-connections/lo.nmconnection"),
        "[connection]\nid=lo\n",
    )
    .unwrap();
    fs::create_dir_all(r.join("systemd/resolve/netif")).unwrap();
    fs::write(r.join("systemd/resolve/netif/2"), "DNS=10.0.2.3\n").unwrap();
    run
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn paths(entries: &[RunEntry]) -> Vec<&Path> {
    entries.iter().map(|entry| entry.path.as_path()).collect()
}

#[test]
fn the_copy_holds_each_entry_with_its_owner_and_mode_parents_first() {
    let run = run_with_state();
    let r = run.path();
    set_mode(&r.join("systemd/resolve/netif"), 0o700);
    set_mode(&r.join("systemd/resolve/netif/2"), 0o644);
    let copy = snapshot(r).unwrap();
    assert_eq!(
        paths(&copy),
        [
            Path::new("NetworkManager/devices"),
            Path::new("NetworkManager/devices/2"),
            Path::new("NetworkManager/system-connections"),
            Path::new("NetworkManager/system-connections/lo.nmconnection"),
            Path::new("systemd/resolve/netif"),
            Path::new("systemd/resolve/netif/2"),
        ]
    );
    let netif = &copy[4];
    let meta = fs::metadata(r.join("systemd/resolve/netif")).unwrap();
    assert_eq!((netif.uid, netif.gid), (meta.uid(), meta.gid()));
    assert_eq!(netif.mode, 0o700);
    assert_eq!(netif.kind, Kind::Dir);
    assert_eq!(copy[5].mode, 0o644);
    assert_eq!(copy[5].kind, Kind::File(b"DNS=10.0.2.3\n".to_vec()));
}

#[test]
fn an_absent_runtime_directory_is_skipped_while_a_present_one_is_still_copied() {
    // NetworkManager state is present; systemd/resolve/netif does not exist.
    let run = tempfile::tempdir().unwrap();
    let r = run.path();
    fs::create_dir_all(r.join("NetworkManager/devices")).unwrap();
    fs::write(r.join("NetworkManager/devices/2"), "[device]\n").unwrap();
    // The absent directory reads as NotFound and is simply skipped, so the
    // present directory's state still makes it into the copy. A guard that
    // does not recognise NotFound would give no copy at all.
    let copy = snapshot(r).unwrap();
    assert!(
        paths(&copy).contains(&Path::new("NetworkManager/devices/2")),
        "{copy:?}"
    );
}

#[test]
fn state_that_cannot_be_read_gives_no_copy_rather_than_an_empty_one() {
    // NetworkManager is a plain file, so reading NetworkManager/devices below
    // it fails with a not-a-directory error, which is not NotFound. The
    // systemd state is present and would be copied if that error were wrongly
    // swallowed as a missing directory.
    let run = tempfile::tempdir().unwrap();
    let r = run.path();
    fs::write(r.join("NetworkManager"), "not a directory").unwrap();
    fs::create_dir_all(r.join("systemd/resolve/netif")).unwrap();
    fs::write(r.join("systemd/resolve/netif/2"), "DNS=10.0.2.3\n").unwrap();
    // An empty copy would read as a decoy without this state, and the way
    // back would delete the decoy's.
    assert_eq!(snapshot(r), None);
}

#[test]
fn state_at_the_size_limit_is_copied_but_past_it_gives_no_copy() {
    // A file of exactly MAX_BYTES is within budget and is copied.
    let at = tempfile::tempdir().unwrap();
    let a = at.path();
    fs::create_dir_all(a.join("NetworkManager/devices")).unwrap();
    fs::write(
        a.join("NetworkManager/devices/at_limit"),
        vec![b'x'; MAX_BYTES],
    )
    .unwrap();
    let copy = snapshot(a).unwrap();
    assert!(
        paths(&copy).contains(&Path::new("NetworkManager/devices/at_limit")),
        "a file at exactly the limit is kept"
    );

    // One byte past the budget gives no copy.
    let over = tempfile::tempdir().unwrap();
    let o = over.path();
    fs::create_dir_all(o.join("NetworkManager/devices")).unwrap();
    fs::write(
        o.join("NetworkManager/devices/over"),
        vec![b'x'; MAX_BYTES + 1],
    )
    .unwrap();
    assert_eq!(snapshot(o), None);
}

#[test]
fn a_socket_is_never_copied() {
    let run = tempfile::tempdir().unwrap();
    let r = run.path();
    fs::create_dir_all(r.join("NetworkManager/devices")).unwrap();
    let socket = r.join("NetworkManager/devices/control.sock");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &socket,
        rustix::fs::FileType::Socket,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let copy = snapshot(r).unwrap();
    assert_eq!(paths(&copy), [Path::new("NetworkManager/devices")]);
}

#[test]
fn a_copy_that_fails_is_tried_again_and_given_up_after_the_last_attempt() {
    let mut calls = 0;
    let copy = retry(ATTEMPTS, || {
        calls += 1;
        if calls < ATTEMPTS {
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        } else {
            Ok(calls)
        }
    });
    assert_eq!(copy, Some(ATTEMPTS), "the last attempt succeeds");

    let mut calls = 0;
    let copy: Option<()> = retry(ATTEMPTS, || {
        calls += 1;
        Err(std::io::Error::other("still renaming"))
    });
    assert_eq!(copy, None);
    assert_eq!(calls, ATTEMPTS);
}

#[test]
fn the_copy_stops_at_the_maximum_depth() {
    let run = tempfile::tempdir().unwrap();
    let r = run.path();
    // NetworkManager/devices is depth 0; a/b/c/d descends to MAX_DEPTH, and
    // `e` sits one level below that, past the limit.
    let at_limit = r.join("NetworkManager/devices/a/b/c/d");
    fs::create_dir_all(&at_limit).unwrap();
    fs::write(at_limit.join("e"), "too deep\n").unwrap();

    let copy = snapshot(r).unwrap();
    let copied = paths(&copy);
    assert!(
        copied.contains(&Path::new("NetworkManager/devices/a/b/c/d")),
        "the directory at the maximum depth is still copied: {copy:?}"
    );
    assert!(
        !copied.contains(&Path::new("NetworkManager/devices/a/b/c/d/e")),
        "nothing below the maximum depth is copied: {copy:?}"
    );
}
