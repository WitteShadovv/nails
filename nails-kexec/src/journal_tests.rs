// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use rustix::fd::AsFd;

fn root(dir: &tempfile::TempDir) -> File {
    File::open(dir.path()).unwrap()
}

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
    let r = root(&dir);
    assert_eq!(read(r.as_fd()).unwrap().0, "");
    attempt(r.as_fd(), &key("6.18.2")).unwrap();
    attempt(r.as_fd(), &key("6.19.0")).unwrap();
    let text = read(r.as_fd()).unwrap().0;
    assert_eq!(text, format!("{}{}", attempted("6.18.2"), attempted("6.19.0")));
    assert_eq!(last(&text), Last::Unknown);
    let mode = std::fs::metadata(dir.path().join(PATH)).unwrap().permissions();
    assert_eq!(std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777, 0o600);
}

#[test]
fn a_torn_last_line_does_not_swallow_the_next_attempt() {
    let dir = tempfile::tempdir().unwrap();
    let r = root(&dir);
    attempt(r.as_fd(), &key("6.18.2")).unwrap();
    let path = dir.path().join(PATH);
    let mut torn = std::fs::read_to_string(&path).unwrap();
    torn.push_str("arrived display=1 wi");
    std::fs::write(&path, &torn).unwrap();
    attempt(r.as_fd(), &key("6.19.0")).unwrap();
    let text = read(r.as_fd()).unwrap().0;
    assert_eq!(last(&text), Last::Unknown);
    assert!(text.ends_with(&format!("wi\n{}", attempted("6.19.0"))), "{text}");
}

#[test]
fn links_on_the_volume_never_lead_out_of_it() {
    let outside = tempfile::tempdir().unwrap();
    // var/lib/entry an absolute link: it resolves inside the volume.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("var/lib")).unwrap();
    std::os::unix::fs::symlink(outside.path(), dir.path().join("var/lib/entry")).unwrap();
    let r = root(&dir);
    assert!(attempt(r.as_fd(), &key("6.18.2")).is_err());
    assert!(std::fs::read_dir(outside.path()).unwrap().next().is_none());
    // The journal an absolute link to a file outside: refused, read or written.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("var/lib/entry")).unwrap();
    let target = outside.path().join("journal");
    std::fs::write(&target, "attempted running=x entered=y firmware=z\n").unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join(PATH)).unwrap();
    let r = root(&dir);
    assert!(read(r.as_fd()).is_err());
    assert!(attempt(r.as_fd(), &key("6.18.2")).is_err());
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        "attempted running=x entered=y firmware=z\n"
    );
}

#[test]
fn a_journal_that_cannot_be_read_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(PATH)).unwrap();
    let r = root(&dir);
    assert!(read(r.as_fd()).is_err());
    assert!(attempt(r.as_fd(), &key("6.18.2")).is_err());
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

#[test]
fn a_fifo_in_the_journals_place_is_refused_at_once() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("var/lib/entry")).unwrap();
    let fifo = dir.path().join(PATH);
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        Mode::RUSR | Mode::WUSR,
        0,
    )
    .unwrap();
    let r = root(&dir);
    assert!(read(r.as_fd()).is_err());
    assert!(attempt(r.as_fd(), &key("6.18.2")).is_err());
}

#[test]
fn a_line_that_is_no_text_is_skipped_and_counted() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("var/lib/entry")).unwrap();
    let mut bytes = attempted("6.18.2").into_bytes();
    bytes.extend(b"arrived display=1 wifi=\xff\n");
    bytes.extend(attempted("6.19.0").into_bytes());
    std::fs::write(dir.path().join(PATH), bytes).unwrap();
    let r = root(&dir);
    let (text, skipped) = read(r.as_fd()).unwrap();
    assert_eq!(skipped, 1);
    assert_eq!(text, format!("{}{}", attempted("6.18.2"), attempted("6.19.0")));
    assert!(about_skipped(1).unwrap().contains("skipped"));
    assert_eq!(about_skipped(0), None);
    attempt(r.as_fd(), &key("6.20.0")).unwrap();
    assert_eq!(read(r.as_fd()).unwrap().1, 1);
}

#[test]
fn an_absolute_link_resolves_inside_the_volume() {
    // The link's target exists only inside the volume, so the attempt
    // lands there only when names resolve under its root.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("var/lib/inside-only")).unwrap();
    std::os::unix::fs::symlink("/var/lib/inside-only", dir.path().join("var/lib/entry")).unwrap();
    let r = root(&dir);
    attempt(r.as_fd(), &key("6.18.2")).unwrap();
    let inside = std::fs::read_to_string(dir.path().join("var/lib/inside-only/journal")).unwrap();
    assert_eq!(inside, attempted("6.18.2"));
    assert_eq!(read(r.as_fd()).unwrap().0, attempted("6.18.2"));
}

#[test]
fn the_journals_text_reaches_the_terminal_escaped() {
    let text = format!("{}arrived display=1 \u{1b}[2J\n", attempted("6.18.2"));
    assert_eq!(status(&text, false)[0], "the last entry arrived (display=1 \\u{1b}[2J)");
    let key = Key { entered: "6.18\u{7}".into(), ..key("x") };
    let none = format!(
        "attempted {}\narrived display=1 wifi=1\n{}no-arrival\n",
        key.words(),
        attempted("6.19.0")
    );
    assert!(about_last(&none).unwrap().contains("--kernel 6.18\\u{7}"));
}
