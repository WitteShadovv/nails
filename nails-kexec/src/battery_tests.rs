// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

fn supply(kind: &str, online: Option<&str>, status: Option<&str>) -> Supply {
    Supply { kind: kind.into(), online: online.map(Into::into), status: status.map(Into::into) }
}

#[test]
fn battery_is_told_by_the_supplies() {
    let mains = |on: &str| supply("Mains\n", Some(on), None);
    let bat = |status: &str| supply("Battery\n", None, Some(status));
    assert!(!on_battery(Some(&[])), "a desktop has no battery");
    assert!(!on_battery(Some(&[mains("1\n"), bat("Charging\n")])));
    assert!(on_battery(Some(&[mains("0\n"), bat("Not charging\n")])));
    assert!(on_battery(Some(&[bat("Unknown")])), "no mains supply online");
    assert!(on_battery(Some(&[mains("1"), bat("Discharging")])));
    assert!(on_battery(None), "an unread supply counts as battery");
}

#[test]
fn the_warning_needs_battery_and_a_history() {
    let files = ["history-charge-BAT0.dat".to_owned()];
    assert!(warning(false, &files).is_none());
    assert!(warning(true, &[]).is_none());
    let text = warning(true, &files).unwrap();
    assert!(text.contains("/var/lib/upower/history-charge-BAT0.dat"));
    assert!(text.contains("connect the charger"));
}

#[test]
fn the_supplies_and_the_history_are_read_from_their_directories() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(supplies(&dir.path().join("none")), Some(Vec::new()));
    let ac = dir.path().join("AC");
    std::fs::create_dir_all(&ac).unwrap();
    std::fs::write(ac.join("type"), "Mains\n").unwrap();
    std::fs::write(ac.join("online"), "1\n").unwrap();
    assert_eq!(supplies(dir.path()), Some(vec![supply("Mains\n", Some("1\n"), None)]));
    std::fs::create_dir_all(dir.path().join("broken")).unwrap();
    assert_eq!(supplies(dir.path()), None, "a supply without a type is unreadable");
    let upower = tempfile::tempdir().unwrap();
    assert!(history(&upower.path().join("none")).is_empty());
    std::fs::write(upower.path().join("history-rate-BAT0.dat"), "").unwrap();
    std::fs::write(upower.path().join("other"), "").unwrap();
    assert_eq!(history(upower.path()), ["history-rate-BAT0.dat"]);
}
