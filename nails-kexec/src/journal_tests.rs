// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

fn key(entered: &str) -> Key {
    Key { running: "6.12.41".into(), entered: entered.into(), firmware: "1.31.0".into() }
}

fn attempted(entered: &str) -> String {
    format!("attempted {}\n", key(entered).words())
}

#[test]
fn a_key_is_one_word_per_value() {
    let k = Key { running: "6.12.41".into(), entered: " ".into(), firmware: "A05 rev 2".into() };
    assert_eq!(k.words(), "running=6.12.41 entered=- firmware=A05_rev_2");
}

#[test]
fn the_last_entry_is_read_from_the_lines_after_its_attempt() {
    assert_eq!(last(""), Last::None);
    assert_eq!(last(&attempted("6.18.2")), Last::Unknown);
    let arrived = format!("{}arrived display=1 wifi=0\n", attempted("6.18.2"));
    assert_eq!(last(&arrived), Last::Arrived("display=1 wifi=0".into()));
    let none = format!("{arrived}{}no-arrival\n", attempted("6.19.0"));
    assert_eq!(last(&none), Last::NoArrival);
    // A record with no attempt before it changes nothing.
    assert_eq!(last("arrived display=1 wifi=1\n"), Last::None);
    // A second record for one attempt is ignored.
    let twice = format!("{}no-arrival\narrived display=1 wifi=1\n", attempted("6.19.0"));
    assert_eq!(last(&twice), Last::NoArrival);
}

#[test]
fn after_an_entry_that_did_not_arrive_the_last_one_that_did_is_named() {
    let text = format!(
        "{}arrived display=1 wifi=1\n{}no-arrival\n",
        attempted("6.18.2"),
        attempted("6.19.0")
    );
    assert_eq!(last_arrived_kernel(&text).as_deref(), Some("6.18.2"));
    let said = about_last(&text).unwrap();
    assert!(said.contains("did not reach"), "{said}");
    assert!(said.ends_with("--kernel 6.18.2 is the last one that arrived"), "{said}");
    let silent = format!("{text}{}", attempted("6.19.1"));
    assert!(about_last(&silent).unwrap().contains("left no record"));
    assert_eq!(
        about_last(&attempted("6.19.0")).unwrap(),
        "the last entry left no record of reaching its session; no earlier entry arrived"
    );
    assert_eq!(about_last(&format!("{}arrived display=1 wifi=1\n", attempted("6.18.2"))), None);
    assert_eq!(about_last(""), None);
}

#[test]
fn a_key_is_known_only_when_an_entry_on_it_arrived() {
    let text = format!("{}no-arrival\n", attempted("6.18.2"));
    assert!(!known(&text, &key("6.18.2")));
    let text = format!("{text}{}arrived display=0 wifi=0\n", attempted("6.18.2"));
    assert!(known(&text, &key("6.18.2")));
    assert!(!known(&text, &key("6.19.0")));
    let other = Key { firmware: "1.32.0".into(), ..key("6.18.2") };
    assert!(!known(&text, &other));
}

#[test]
fn an_attempt_is_appended_and_read_back() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(read(dir.path()).unwrap(), "");
    attempt(dir.path(), &key("6.18.2")).unwrap();
    attempt(dir.path(), &key("6.19.0")).unwrap();
    let text = read(dir.path()).unwrap();
    assert_eq!(text, format!("{}{}", attempted("6.18.2"), attempted("6.19.0")));
    assert_eq!(last(&text), Last::Unknown);
}

#[test]
fn a_journal_that_cannot_be_read_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(PATH)).unwrap();
    assert!(read(dir.path()).is_err());
    assert!(attempt(dir.path(), &key("6.18.2")).is_err());
}

#[test]
fn the_texts_say_wait_never_hold() {
    assert!(TRIAL.contains("wait"));
    assert!(TRIAL.contains("never hold"));
}

#[test]
fn status_names_the_last_entry_and_a_loaded_kernel() {
    assert_eq!(status("", false), ["no entry yet", "no kernel is loaded"]);
    let arrived = format!("{}arrived display=1 wifi=0\n", attempted("6.18.2"));
    assert_eq!(status(&arrived, false)[0], "the last entry arrived (display=1 wifi=0)");
    let none = format!("{arrived}{}no-arrival\n", attempted("6.19.0"));
    assert!(status(&none, true)[0].contains("--kernel 6.18.2"));
    assert!(status(&none, true)[1].contains("activate --cancel"));
}
