// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use rustix::fd::AsFd;
use std::cell::RefCell;

#[test]
fn without_the_mode_any_system_fits() {
    assert!(fits(Network::None, None).is_ok());
    assert!(fits(Network::None, Some("tor\n")).is_ok());
}

#[test]
fn the_mode_needs_a_system_whose_marker_names_it() {
    assert!(fits(Network::Tor, Some("tor\n")).is_ok());
    assert!(fits(Network::Tor, Some("tor")).is_ok());
    for marker in [None, Some(""), Some("none\n"), Some("tor tor\n")] {
        let refused = fits(Network::Tor, marker).expect_err("no marker of the mode");
        assert_eq!(refused.id, "network-mode", "{marker:?}");
        // Nothing on the decoy's terminal names the mode.
        assert!(!refused.text.to_lowercase().contains("tor"), "{}", refused.text);
        assert!(
            refused.text.contains("a network mode the system was not built with: run init again")
        );
    }
}

/// A volume with a Nix profile whose link is absolute, as on a real volume,
/// and the marker `marker` in its system, if any.
fn volume(marker: Option<&str>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    let system = dir.path().join("nix/store/0123-system");
    std::fs::create_dir_all(system.join("etc/nails")).expect("the system");
    let profiles = dir.path().join("nix/var/nix/profiles");
    std::fs::create_dir_all(&profiles).expect("the profiles");
    std::os::unix::fs::symlink("/nix/store/0123-system", profiles.join("system")).expect("a link");
    if let Some(marker) = marker {
        std::fs::write(system.join(MARKER), marker).expect("the marker");
    }
    dir
}

#[test]
fn the_profile_s_marker_is_read_inside_the_volume() {
    let dir = volume(Some("tor\n"));
    let root = kernel::open_root(dir.path()).expect("the root");
    let read = marker_of(root.as_fd(), PROFILE_INIT).expect("read");
    assert_eq!(read.as_deref(), Some("tor\n"));
    // Another system keeps it at the volume's top, where this one has none.
    assert_eq!(marker_of(root.as_fd(), kernel::FHS_INIT).expect("read"), None);
    std::fs::create_dir_all(dir.path().join("etc/nails")).expect("etc");
    std::fs::write(dir.path().join(MARKER), "tor\n").expect("the marker");
    assert_eq!(marker_of(root.as_fd(), kernel::FHS_INIT).expect("read").as_deref(), Some("tor\n"));
}

#[test]
fn a_system_without_the_marker_reads_as_none_and_an_unreadable_one_refuses() {
    let dir = volume(None);
    let root = kernel::open_root(dir.path()).expect("the root");
    assert_eq!(marker_of(root.as_fd(), PROFILE_INIT).expect("read"), None);
    let refused =
        fits(Network::Tor, marker_of(root.as_fd(), PROFILE_INIT).expect("read").as_deref());
    assert_eq!(refused.expect_err("no marker").id, "network-mode");
    // A directory in the marker's place does not read as text.
    std::fs::create_dir(dir.path().join("nix/store/0123-system").join(MARKER))
        .expect("a directory");
    assert_eq!(marker_of(root.as_fd(), PROFILE_INIT).expect_err("a directory").id, "unreadable");
}

#[test]
fn the_check_reads_the_marker_only_where_the_settings_ask_for_a_mode() {
    let dir = volume(None);
    let root = kernel::open_root(dir.path()).expect("the root");
    let refused = check(root.as_fd(), Network::Tor, PROFILE_INIT).expect_err("no marker");
    assert_eq!(refused.id, "network-mode");
    // A marker that does not read stops only a volume that needs it.
    std::fs::create_dir(dir.path().join("nix/store/0123-system").join(MARKER))
        .expect("a directory");
    assert!(check(root.as_fd(), Network::None, PROFILE_INIT).is_ok());
    assert!(check(root.as_fd(), Network::Tor, PROFILE_INIT).is_err());
    let built = volume(Some("tor\n"));
    let root = kernel::open_root(built.path()).expect("the root");
    assert!(check(root.as_fd(), Network::Tor, PROFILE_INIT).is_ok());
}

#[test]
fn status_inside_a_session_shows_the_mode_its_filter_and_tor() {
    let rows = status(Some("tor\n"), true, true);
    assert_eq!(rows[0], "network mode tor: packet filter unit active, tor running");
    assert_eq!(rows[1..], WARNING.iter().map(|line| line.to_string()).collect::<Vec<_>>()[..]);
    let rows = status(Some("tor\n"), false, false);
    assert_eq!(rows[0], "network mode tor: packet filter unit not active, tor not running");
    // The marker's text is escaped.
    assert!(status(Some("t\u{1b}r"), true, true)[0].contains("t\\u{1b}r"));
}

#[test]
fn status_on_a_system_without_the_marker_adds_nothing() {
    assert!(status(None, true, true).is_empty());
    let dir = tempfile::tempdir().expect("a directory");
    let asked = RefCell::new(Vec::new());
    let rows = running_status(dir.path(), |unit| {
        asked.borrow_mut().push(unit.to_string());
        true
    });
    assert!(rows.expect("read").is_empty());
    assert!(asked.borrow().is_empty(), "no unit is asked about on a decoy");
}

#[test]
fn status_reads_the_running_marker_and_asks_for_both_units() {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(dir.path().join("etc/nails")).expect("etc");
    std::fs::write(dir.path().join(MARKER), "tor\n").expect("the marker");
    let rows = running_status(dir.path(), |unit| unit == "ferm.service").expect("read");
    assert_eq!(rows[0], "network mode tor: packet filter unit active, tor not running");
    let rows = running_status(dir.path(), |unit| unit == "tor.service").expect("read");
    assert_eq!(rows[0], "network mode tor: packet filter unit not active, tor running");
    std::fs::remove_file(dir.path().join(MARKER)).expect("removed");
    std::fs::create_dir(dir.path().join(MARKER)).expect("a directory");
    assert_eq!(running_status(dir.path(), |_| true).expect_err("a directory").id, "unreadable");
}
