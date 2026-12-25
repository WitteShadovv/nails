// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

/// An Identify Controller page with `serial`, `model` and LPA `lpa`.
fn page(serial: &str, model: &str, lpa: u8) -> Vec<u8> {
    let mut page = vec![0u8; 4096];
    page[4..24].copy_from_slice(format!("{serial:<20}").as_bytes());
    page[24..64].copy_from_slice(format!("{model:<40}").as_bytes());
    page[261] = lpa;
    page
}

fn drive(serial: &str, event_log: bool) -> Drive {
    Drive { model: format!("M-{serial}"), serial: serial.into(), event_log }
}

#[test]
fn only_a_logging_drive_not_accepted_by_its_serial_refuses() {
    let none: Vec<String> = Vec::new();
    assert!(check(&[], &none).is_ok(), "no NVMe drive");
    assert!(check(&[drive("S1", false)], &none).is_ok(), "no event log");
    assert!(check(&[drive("S1", true)], &["S1".to_string()]).is_ok(), "accepted");
    let refused = check(&[drive("S1", true)], &none).expect_err("not accepted");
    assert_eq!(refused.id, "drive-log");
    assert!(refused.text.contains("`accept-drive-log S1`"), "{}", refused.text);
    let other = check(&[drive("S1", true)], &["S2".to_string()]).expect_err("another drive");
    assert_eq!(other.id, "drive-log");
}

#[test]
fn every_logging_drive_needs_its_own_line_and_one_refusal_names_them_all() {
    let all = [drive("S1", true), drive("S2", false), drive("S3", true)];
    let refused = check(&all, &[]).expect_err("two keep a log");
    for part in ["M-S1 (S1)", "M-S3 (S3)", "`accept-drive-log S1`", "`accept-drive-log S3`"] {
        assert!(refused.text.contains(part), "{part}: {}", refused.text);
    }
    assert!(!refused.text.contains("S2"), "{}", refused.text);
    assert!(refused.text.contains(" each keep a "), "{}", refused.text);
    let one = check(&all, &["S1".to_string()]).expect_err("the other still does");
    assert!(!one.text.contains("S1") && one.text.contains("S3"), "{}", one.text);
    assert!(one.text.contains(" keeps a "), "{}", one.text);
    assert!(check(&all, &["S3".to_string(), "S1".to_string()]).is_ok());
}

/// A serial number may hold blanks inside. The line the refusal prints must
/// lift it, or that computer could never be entered.
#[test]
fn the_line_for_a_serial_with_blanks_inside_is_accepted() {
    let dir = class(&[("nvme0", "pcie")]);
    let found = drives(dir.path(), |_| Ok(page(" AB  12 3", "Some  Drive", 0x10))).expect("read");
    let [line]: [String; 1] = lines(&found, &[]).try_into().expect("one line");
    assert_eq!(line, "accept-drive-log AB 12 3");
    let refused = check(&found, &[]).expect_err("not accepted");
    assert!(refused.text.contains(&format!("`{line}`")), "{}", refused.text);
    for written in [line, "  accept-drive-log  AB  12 3 ".to_string()] {
        let settings = crate::settings::read(&format!("{written}\nnetwork tor\n")).expect("read");
        assert_eq!(settings.serials, ["AB 12 3"], "{written}");
        assert_eq!(check(&found, &settings.serials), Ok(()), "{written}");
    }
    let other = crate::settings::read("accept-drive-log AB 12\n").expect("read");
    assert_eq!(check(&found, &other.serials).expect_err("another drive").id, "drive-log");
}

/// A `/sys/class/nvme` with these controllers and their transports.
fn class(controllers: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    for (name, transport) in controllers {
        std::fs::create_dir(dir.path().join(name)).expect("mkdir");
        let at = dir.path().join(name).join("transport");
        std::fs::write(at, format!("{transport}\n")).expect("write");
    }
    dir
}

#[test]
fn every_local_controller_is_asked_and_a_remote_one_is_not() {
    let dir = class(&[("nvme1", "pcie"), ("nvme0", "pcie"), ("nvme2", "tcp")]);
    let identify = |name: &str| match name {
        "nvme0" => Ok(page("S0", "volume", 0x0e)),
        "nvme1" => Ok(page("S1", "decoy", 0x1e)),
        other => panic!("{other} was asked"),
    };
    let found = drives(dir.path(), identify).expect("read");
    let serials: Vec<_> = found.iter().map(|d| (d.serial.as_str(), d.event_log)).collect();
    assert_eq!(serials, [("S0", false), ("S1", true)]);
    assert_eq!(check(&found, &["S0".into()]).expect_err("the decoy's").id, "drive-log");
    let none = drives(&dir.path().join("none"), identify).expect("no class");
    assert!(none.is_empty(), "a computer without NVMe");
    // Only a class that is not there has no drives: one that does not list
    // is an error, never a computer whose drives keep no log.
    let unlisted = dir.path().join("nvme0/transport/nvme");
    assert!(drives(&unlisted, identify).is_err(), "a file on the way");
}

#[test]
fn a_controller_that_does_not_answer_or_cannot_be_named_is_an_error() {
    let dir = class(&[("nvme0", "pcie")]);
    let dead = drives(dir.path(), |_| Err(io::Error::from_raw_os_error(5)));
    assert!(dead.expect_err("EIO").to_string().contains("nvme0"));
    assert!(drives(dir.path(), |_| Ok(page("", "x", 0x10))).is_err(), "a log and no serial");
    assert!(drives(dir.path(), |_| Ok(vec![0; 261])).is_err(), "a short answer");
    let quiet = drives(dir.path(), |_| Ok(page("", "x", 0x0f))).expect("no log, no serial");
    assert!(quiet.is_empty());
    std::fs::remove_file(dir.path().join("nvme0/transport")).expect("rm");
    assert!(drives(dir.path(), |_| Ok(page("S", "x", 0))).is_err(), "no transport");
}
