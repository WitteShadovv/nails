// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

/// A sysfs with these supplies, each its name and its files.
fn sysfs(supplies: &[(&str, &[(&str, &str)])]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    for (name, files) in supplies {
        let at = dir.path().join(POWER_SUPPLY).join(name);
        std::fs::create_dir_all(&at).expect("mkdir");
        for (file, text) in *files {
            std::fs::write(at.join(file), format!("{text}\n")).expect("write");
        }
    }
    dir
}

#[test]
fn only_a_discharging_battery_of_the_computer_gets_the_note() {
    let battery = |status| sysfs(&[("BAT0", &[("type", "Battery"), ("status", status)])]);
    assert_eq!(note(battery("Discharging").path()), Some(NOTE));
    for status in ["Charging", "Full", "Not charging", "Unknown"] {
        assert_eq!(note(battery(status).path()), None, "{status}");
    }
    let mains = sysfs(&[("AC", &[("type", "Mains"), ("online", "0")])]);
    assert_eq!(note(mains.path()), None);
    let mouse = [("type", "Battery"), ("scope", "Device"), ("status", "Discharging")];
    assert_eq!(note(sysfs(&[("hidpp_battery_0", &mouse)]).path()), None);
    let second = sysfs(&[
        ("BAT0", &[("type", "Battery"), ("status", "Full")]),
        ("BAT1", &[("type", "Battery"), ("scope", "System"), ("status", "Discharging")]),
    ]);
    assert_eq!(note(second.path()), Some(NOTE));
    assert_eq!(note(tempfile::tempdir().expect("a directory").path()), None, "a desktop");
}

#[test]
fn a_battery_whose_state_does_not_read_gets_the_note() {
    let dir = sysfs(&[("BAT0", &[("type", "Battery")])]);
    assert_eq!(note(dir.path()), None, "a battery that shows no state");
    std::fs::create_dir(dir.path().join(POWER_SUPPLY).join("BAT0/status")).expect("mkdir");
    assert_eq!(note(dir.path()), Some(NOTE));
}

#[test]
fn the_note_comes_before_the_question() {
    let source = include_str!("activate.rs");
    let enter = source.find("fn enter(").expect("enter");
    let at = |call: &str| enter + source[enter..].find(call).expect(call);
    assert!(at("battery::note(&sys.root)") < at("confirm(&decoy"));
}
