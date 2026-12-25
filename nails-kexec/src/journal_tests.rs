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
fn a_start_into_an_offline_update_is_no_failed_start() {
    let arrived = format!("{}arrived display=1 wifi=1\n", attempted("6.18.2"));
    let update = format!("{arrived}{}\nupdate\n", attempted("6.19.0"));
    assert_eq!(last(&update), Last::Update);
    // Its kernel is not blamed, and no older one is offered in its place.
    assert!(!failed(&update, "6.19.0"));
    assert_eq!(offer(&update, "6.19.0"), None);
    assert_eq!(about_last(&update).as_deref(), Some(UPDATED));
    assert_eq!(status(&update, false)[0], UPDATED);
    // Nor does it count as an arrival.
    assert!(!known(&update, &key("6.19.0")));
    assert_eq!(last_arrived_kernel(&update).as_deref(), Some("6.18.2"));
    // One that ran into its limit is named, and its kernel is not blamed either.
    let hung = format!("{update}\nno-arrival\n");
    assert_eq!(last(&hung), Last::CutOff);
    assert!(!failed(&hung, "6.19.0"));
    assert_eq!(offer(&hung, "6.19.0"), None);
    assert_eq!(about_last(&hung).as_deref(), Some(CUT_OFF));
    assert_eq!(status(&hung, false)[0], CUT_OFF);
    assert_eq!(nails_tripwire::effects::UPDATE, 2 * 60 * 60, "the sentence's two hours");
    assert!(!known(&hung, &key("6.19.0")));
    // The start after it is judged by itself again.
    let next = format!("{hung}{}no-arrival\n", attempted("6.19.0"));
    assert_eq!(last(&next), Last::NoArrival);
    assert_eq!(offer(&next, "6.19.0").as_deref(), Some("6.18.2"));
    // A login still counts.
    let login = format!("{update}arrived display=1 wifi=1\n");
    assert_eq!(last(&login), Last::Arrived("display=1 wifi=1".into()));
    // After a settled entry, or with no attempt, the line changes nothing.
    assert_eq!(last(&format!("{arrived}update\n")), Last::Arrived("display=1 wifi=1".into()));
    assert_eq!(last("update\n"), Last::None);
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
    assert_eq!(said, "The last start did not finish. Kernel 6.18.2 worked before.");
    let silent = format!("{text}{}", attempted("6.19.1"));
    assert_eq!(about_last(&silent), Some(said));
    assert_eq!(about_last(&attempted("6.19.0")).unwrap(), "The last start did not finish.");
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

/// The mode of `path` below `dir`.
fn mode(dir: &tempfile::TempDir, path: &str) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(dir.path().join(path)).unwrap().permissions().mode() & 0o7777
}

#[test]
fn only_the_journals_own_directory_is_closed_to_others() {
    let name = nails_core::test_path!(only_the_journals_own_directory_is_closed_to_others);
    // In a process of its own: the umask is the whole process's.
    let _ = nails_core::test_support::Rerun::new(name).run(|| {
        for umask in [0o022, 0o077, 0] {
            rustix::process::umask(Mode::from_raw_mode(umask));
            // A fresh volume, where a service that is not root's must reach its
            // state below /var/lib in the very first session.
            let dir = tempfile::tempdir().unwrap();
            attempt(root(&dir).as_fd(), &key("6.18.2")).unwrap();
            let modes = ["var", "var/lib", "var/lib/entry"].map(|path| mode(&dir, path));
            assert_eq!(modes, [0o755, 0o755, 0o700], "umask {umask:03o}");
        }
    });
}

#[test]
fn a_directory_that_was_there_keeps_its_mode() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("var/lib/entry")).unwrap();
    for (path, own) in [("var", 0o711), ("var/lib", 0o750), ("var/lib/entry", 0o711)] {
        let own = std::fs::Permissions::from_mode(own);
        std::fs::set_permissions(dir.path().join(path), own).unwrap();
    }
    attempt(root(&dir).as_fd(), &key("6.18.2")).unwrap();
    let modes = ["var", "var/lib", "var/lib/entry"].map(|path| mode(&dir, path));
    assert_eq!(modes, [0o711, 0o750, 0o711]);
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
    assert!(TRIAL.contains("Do not hold the power button before that"));
    assert!(TRIAL.contains("about ten minutes"));
}

#[test]
fn status_names_the_last_entry_and_a_loaded_kernel() {
    assert_eq!(status("", false), ["No start yet.", "No kernel is loaded."]);
    let arrived = format!("{}arrived display=1 wifi=0\n", attempted("6.18.2"));
    assert_eq!(status(&arrived, false)[0], "The last start finished (display=1 wifi=0).");
    let none = format!("{arrived}{}no-arrival\n", attempted("6.19.0"));
    assert!(status(&none, true)[0].contains("Kernel 6.18.2"));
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
    assert_eq!(status(&text, false)[0], "The last start finished (display=1 \\u{1b}[2J).");
    let key = Key { entered: "6.18\u{7}".into(), ..key("x") };
    let none = format!(
        "attempted {}\narrived display=1 wifi=1\n{}no-arrival\n",
        key.words(),
        attempted("6.19.0")
    );
    assert!(about_last(&none).unwrap().contains("Kernel 6.18\\u{7}"));
}

#[test]
fn the_kernel_that_arrived_last_is_offered_only_after_a_start_that_did_not_finish() {
    let arrived = format!("{}arrived display=1 wifi=1\n", attempted("6.18.2"));
    // The last start finished, or none was made: nothing to offer.
    assert_eq!(offer(&arrived, "6.19.0"), None);
    assert_eq!(offer("", "6.19.0"), None);
    // It did not finish: the release that arrived, unless it is the one picked.
    let none = format!("{arrived}{}no-arrival\n", attempted("6.19.0"));
    assert_eq!(offer(&none, "6.19.0").as_deref(), Some("6.18.2"));
    assert_eq!(offer(&none, "6.18.2"), None);
    let silent = format!("{arrived}{}", attempted("6.19.0"));
    assert_eq!(offer(&silent, "6.19.0").as_deref(), Some("6.18.2"));
    // No start ever arrived: nothing to offer.
    assert_eq!(offer(&attempted("6.19.0"), "6.18.2"), None);
}

#[test]
fn a_failed_kernel_is_judged_by_its_own_newest_start() {
    // 6.19.0 failed, the offered 6.18.2 arrived after it: the last entry
    // arrived, but 6.19.0, picked again by default, is still offered against.
    let arrived = |r| format!("{}arrived display=1 wifi=1\n", attempted(r));
    let text =
        format!("{}{}no-arrival\n{}", arrived("6.18.2"), attempted("6.19.0"), arrived("6.18.2"));
    assert!(failed(&text, "6.19.0"));
    assert!(!failed(&text, "6.18.2"));
    assert_eq!(offer(&text, "6.19.0").as_deref(), Some("6.18.2"));
    assert_eq!(about_picked("6.19.0"), "The last start with kernel 6.19.0 did not finish.");
    // It was seen, so it is no first start, though it never arrived.
    assert!(seen(&text, &key("6.19.0")) && !known(&text, &key("6.19.0")));
    assert!(!seen(&text, &key("6.20.0")));
    // Once 6.19.0 arrives, its earlier failure no longer counts.
    let later = format!("{text}{}", arrived("6.19.0"));
    assert!(!failed(&later, "6.19.0"));
    assert_eq!(offer(&later, "6.19.0"), None);
    // A kernel never started has not failed.
    assert!(!failed(&text, "6.20.0"));
}

#[test]
fn the_offer_asks_once_and_takes_an_empty_answer_as_yes() {
    assert_eq!(
        offer_question("6.19.0", "6.18.2"),
        "The last start with kernel 6.19.0 did not finish. Start with kernel 6.18.2, which worked before? [Y/n]"
    );
    assert!(offer_question("6.19\u{1b}", "6.18\u{1b}").matches("\\u{1b}").count() == 2);
    for yes in ["", "\n", "y\n", "Y", "yes", " YES \n"] {
        assert!(accepts(yes), "{yes:?}");
    }
    for no in ["n", "no\n", "N", "yess", "x"] {
        assert!(!accepts(no), "{no:?}");
    }
}

#[test]
fn a_volume_with_no_room_or_no_write_refuses_before_the_question() {
    let dir = tempfile::tempdir().expect("a directory");
    let good = rustix::fs::statvfs(dir.path()).expect("statvfs");
    let judged = |change: &dyn Fn(&mut StatVfs)| {
        let mut stat = StatVfs { f_flag: StatVfsMountFlags::empty(), ..good };
        (stat.f_frsize, stat.f_blocks, stat.f_bfree) = (4096, 49, 16);
        (stat.f_files, stat.f_ffree) = (100, INODES);
        change(&mut stat);
        judge_room(&stat).err().map(|refusal| refusal.id)
    };
    assert_eq!(judged(&|_| {}), None, "exactly enough");
    assert_eq!(judged(&|stat| stat.f_bfree = 15), Some("volume-full"));
    assert_eq!(judged(&|stat| stat.f_ffree = INODES - 1), Some("volume-full"));
    // ext4 counts what it keeps back as free: a fiftieth, 4096 blocks at most.
    let sized = |blocks, free| judged(&|stat| (stat.f_blocks, stat.f_bfree) = (blocks, free));
    assert_eq!(sized(5000, 115), Some("volume-full"));
    assert_eq!(sized(5000, 116), None);
    assert_eq!(sized(100_000_000, 4111), Some("volume-full"));
    assert_eq!(sized(100_000_000, 4112), None);
    // btrfs counts no inodes.
    assert_eq!(judged(&|stat| (stat.f_files, stat.f_ffree) = (0, 0)), None);
    // Only root may use the rest, and root it is.
    assert_eq!(judged(&|stat| stat.f_bavail = 0), None);
    assert_eq!(judged(&|stat| stat.f_flag = StatVfsMountFlags::RDONLY), Some("journal-write"));
}

#[test]
fn a_start_whose_close_failed_counts_as_none() {
    let old = "attempted running=a entered=6.1 firmware=c\narrived display=1 wifi=1\n";
    let text = format!("{old}attempted running=a entered=6.2 firmware=c\nstopped\n");
    assert_eq!(last(&text), last(old));
    assert!(!failed(&text, "6.2"));
    assert_eq!(offer(&text, "6.2"), None, "no older kernel for a program that held the volume");
    // Only the attempt right before it: what arrived, or did not, stays.
    assert_eq!(last(&format!("{old}stopped\n")), last(old));
    let lost = "attempted running=a entered=6.2 firmware=c\nno-arrival\n";
    assert!(failed(&format!("{lost}stopped\n"), "6.2"));
}

#[test]
fn an_attempt_is_taken_back_only_on_the_volume_itself() {
    let dir = tempfile::tempdir().expect("a directory");
    let key = Key { running: "a".into(), entered: "6.2".into(), firmware: "c".into() };
    let root = File::open(dir.path()).expect("the root");
    attempt(root.as_fd(), &key).expect("the attempt");
    let stat = rustix::fs::fstat(&root).expect("stat");
    let dev =
        DevNum { major: rustix::fs::major(stat.st_dev), minor: rustix::fs::minor(stat.st_dev) };
    let other = DevNum { major: dev.major, minor: dev.minor + 1 };
    let busy = || Refusal::new("close", "busy");
    // Unmounted, the path is the decoy's own folder: nothing is written.
    let gone = Volume { root: dir.path().to_path_buf(), dev: other };
    assert_eq!(take_back(&gone, busy()).id, "close");
    assert!(failed(&read(root.as_fd()).expect("reads").0, "6.2"));
    let volume = Volume { root: dir.path().to_path_buf(), dev };
    assert_eq!(take_back(&volume, busy()).id, "close");
    assert_eq!(last(&read(root.as_fd()).expect("reads").0), Last::None);
    // No journal: none is made.
    let empty = tempfile::tempdir().expect("a directory");
    let volume = Volume { root: empty.path().to_path_buf(), dev };
    take_back(&volume, busy());
    assert_eq!(std::fs::read_dir(empty.path()).expect("reads").count(), 0);
}
