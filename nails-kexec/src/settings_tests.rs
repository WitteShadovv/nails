// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn the_settings_accept_by_serial_and_refuse_any_other_line() {
    let text = "# settings\n\naccept-drive-log S1\n  accept-drive-log S2  \n";
    let read_back = read(text).expect("read");
    assert_eq!(read_back.serials, ["S1", "S2"]);
    assert_eq!(read_back.network, Network::None);
    assert_eq!(read("").expect("read"), Settings::default());
    for bad in [
        "accept-drive-log",
        "accept-drive-log S1 S2",
        "accept-drive-logs S1",
        "accept-controller-log",
        "accept-controller-log a b",
        "yes",
        "network",
        "network none",
        "network tor now",
        "network Tor",
        "networks tor",
        "identity",
        "identity shared",
        "identity own now",
        "identity Own",
    ] {
        assert_eq!(read(bad).expect_err(bad).id, "settings-line", "{bad}");
    }
}

#[test]
fn a_controllers_line_names_its_computer_in_any_case() {
    let read_back = read("accept-controller-log 4C4C4544-0001\n").expect("read");
    assert_eq!(read_back.controllers, ["4c4c4544-0001"]);
    assert!(read_back.serials.is_empty());
}

#[test]
fn the_network_line_turns_the_mode_on_beside_the_drive_lines() {
    let text = "accept-drive-log S1\n  network   tor \n# network none\n";
    let read_back = read(text).expect("read");
    assert_eq!(read_back.network, Network::Tor);
    assert_eq!(read_back.serials, ["S1"]);
    assert_eq!(read("network tor\nnetwork tor\n").expect("twice").network, Network::Tor);
}

#[test]
fn the_modes_are_named_as_the_module_names_them() {
    assert_eq!(Network::None.name(), "none");
    assert_eq!(Network::Tor.name(), "tor");
    assert_eq!(Network::default(), Network::None);
}

#[test]
fn the_visible_header_line_is_left_to_the_header_check() {
    let text = format!("{}\naccept-drive-log S1\nnetwork tor\n", crate::header::ACCEPT);
    let read_back = read(&text).expect("read");
    assert_eq!(read_back.serials, ["S1"]);
    assert_eq!(read_back.network, Network::Tor);
    assert!(read(&format!("{} S1\n", crate::header::ACCEPT)).is_err());
}

#[test]
fn the_identity_line_gives_the_system_its_own() {
    assert_eq!(read("network tor\n").expect("read").identity, Identity::Shared);
    assert_eq!(read(" identity  own\n").expect("read").identity, Identity::Own);
    assert_eq!((Identity::Shared.name(), Identity::Own.name()), ("shared", "own"));
}
