// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::cell::RefCell;

/// A sysfs root whose SMBIOS table lists a controller (type 38) or none.
fn sys(controller: bool) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    let mut table = Vec::new();
    if controller {
        table.extend([38, 4, 0, 0, 0, 0]);
    }
    table.extend([127, 4, 0, 0, 0, 0]);
    for (path, bytes) in [
        ("firmware/dmi/tables/DMI", table.as_slice()),
        ("class/dmi/id/product_uuid", &b"ABCD-1\n"[..]),
    ] {
        let at = dir.path().join(path);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("mkdir");
        std::fs::write(at, bytes).expect("write");
    }
    dir
}

fn drive(serial: &str) -> Drive {
    Drive { model: format!("M-{serial}"), serial: serial.to_string(), event_log: true }
}

fn header() -> Result<(), Refusal> {
    Err(Refusal::new("visible-header", "a header"))
}

#[test]
fn one_run_names_every_refusal_and_its_lines_lift_them_all() {
    let server = sys(true);
    let drives = [drive("S1"), drive("S2")];
    let all = Accepts::judge(&drives, server.path(), header(), &Settings::default()).expect("all");
    let ids: Vec<&str> = all.refused.iter().map(|refusal| refusal.id).collect();
    assert_eq!(ids, ["drive-log", "management-log", "visible-header"]);
    let text = all.lines.join("\n");
    assert_eq!(
        text,
        "accept-drive-log S1\naccept-drive-log S2\naccept-controller-log abcd-1\n\
         accept-visible-header"
    );
    // The lines, added as printed, leave nothing to refuse.
    let settings = crate::settings::read(&text).expect("lines this version reads");
    assert!(header::accepted(&text));
    let none = Accepts::judge(&drives, server.path(), Ok(()), &settings).expect("none");
    assert!(none.refused.is_empty() && none.lines.is_empty());
    assert_eq!(none.block(Path::new("/mnt/x")), None);
    assert!(none.refuse(Path::new("/mnt/x"), |line| panic!("{line}")).is_ok());
}

#[test]
fn the_refusals_and_one_block_are_said_before_the_first_refuses() {
    let server = sys(true);
    let judge = || {
        Accepts::judge(&[drive("S1")], server.path(), header(), &Settings::default()).expect("all")
    };
    let said = RefCell::new(Vec::new());
    let say = |line: &str| said.borrow_mut().push(line.to_string());
    let first = judge().refuse(Path::new("/mnt/x"), say).expect_err("refused");
    assert_eq!(first.id, "drive-log");
    let lines = said.take();
    assert_eq!(lines.len(), 3, "{lines:?}");
    // The caller prints the first, so it is not said here too.
    assert!(!lines.iter().any(|line| line.contains("(drive-log)")), "{lines:?}");
    assert!(lines[0].ends_with("(management-log)"), "{lines:?}");
    assert!(lines[1].ends_with("(visible-header)"), "{lines:?}");
    assert!(lines[2].contains(" /mnt/x/etc/nails/kexec.conf, before "), "{}", lines[2]);
    assert!(
        lines[2].ends_with(
            ":\n  accept-drive-log S1\n  accept-controller-log abcd-1\n  accept-visible-header"
        ),
        "{}",
        lines[2]
    );
    judge().warn(Path::new("/mnt/x"), |line| said.borrow_mut().push(line.to_string()));
    let warned = said.take();
    assert_eq!(warned.len(), 5, "{warned:?}");
    assert!(warned[0].starts_with("warning: "), "{}", warned[0]);
    assert!(warned[4].ends_with("  accept-visible-header"), "{}", warned[4]);
}

/// A clone refuses a volume that holds the settings file already, so the
/// block says so while the volume holds no system. `init` and the clone print
/// it as they run, where that is no news.
#[test]
fn the_block_says_when_to_write_the_file_only_before_a_system_is_there() {
    let laptop = sys(false);
    let all =
        Accepts::judge(&[drive("S1")], laptop.path(), Ok(()), &Settings::default()).expect("one");
    let volume = tempfile::tempdir().expect("a directory");
    let when = "after `init --clone`, which takes only an empty volume";
    assert!(all.block(volume.path()).expect("a block").contains(when));
    let said = RefCell::new(String::new());
    all.warn(volume.path(), |line| said.borrow_mut().push_str(line));
    assert!(!said.borrow().contains("init --clone"), "{}", said.borrow());
    std::fs::create_dir(volume.path().join("etc")).expect("mkdir");
    let block = all.block(volume.path()).expect("a block");
    assert!(!block.contains("init --clone"), "{block}");
    assert!(block.contains("/etc/nails/kexec.conf (make the file"), "{block}");
}

#[test]
fn only_what_is_not_accepted_is_listed_and_a_clean_computer_says_nothing() {
    let laptop = sys(false);
    let judge = |drives: &[Drive], header, settings: &Settings| {
        Accepts::judge(drives, laptop.path(), header, settings).expect("judged")
    };
    let settings = Settings { serials: vec!["S1".into()], ..Settings::default() };
    let left = judge(&[drive("S1"), drive("S2")], Ok(()), &settings);
    assert_eq!(left.lines, ["accept-drive-log S2"]);
    let clean = judge(&[], Ok(()), &Settings::default());
    clean.warn(Path::new("/mnt/x"), |line| panic!("{line}"));
    let header = Err(Refusal::new("visible-header", "seen"));
    let asked = judge(&[drive("S1")], header, &Settings::default()).without_header();
    assert_eq!(asked.lines, ["accept-drive-log S1"], "the clone asks about the header");
    let ids: Vec<&str> = asked.refused.iter().map(|refusal| refusal.id).collect();
    assert_eq!(ids, ["drive-log"]);
}

/// The judgement on the computer's own files: what stands refused comes
/// back, and an unknown line of the settings or a table that does not read
/// refuses on its own.
#[test]
fn what_this_computer_must_accept_is_read_from_its_files() {
    let server = sys(true);
    std::fs::create_dir_all(server.path().join("dev/block/8:0")).expect("mkdir");
    let below = nails_fence::sysfs::Sysfs { root: server.path().to_path_buf() };
    let volume = tempfile::tempdir().expect("a directory");
    let file = volume.path().join(nails_enter::drive::SETTINGS);
    std::fs::create_dir_all(file.parent().expect("a parent")).expect("mkdir");
    let judge = |settings: &str| {
        std::fs::write(&file, settings).expect("write");
        let root = std::fs::File::open(volume.path()).expect("open");
        let disk = nails_fence::sysfs::DevNum { major: 8, minor: 0 };
        crate::activate::to_accept(&below, (disk, 1), &root)
    };
    // The header is accepted, so no disk is read.
    let (nobind, left) = judge("accept-visible-header\n").expect("judged");
    assert!(nobind.is_empty(), "no NVMe drive");
    assert_eq!(left.lines, ["accept-controller-log abcd-1"]);
    let ids: Vec<&str> = left.refused.iter().map(|refusal| refusal.id).collect();
    assert_eq!(ids, ["management-log"]);
    let both = "accept-visible-header\naccept-controller-log abcd-1\n";
    assert!(judge(both).expect("judged").1.refused.is_empty());
    assert!(judge("accept-everything\n").is_err());
    std::fs::remove_file(server.path().join("firmware/dmi/tables/DMI")).expect("unlink");
    assert!(judge(both).is_err(), "a table that does not read");
}

#[test]
fn a_refusal_no_line_lifts_comes_back_alone() {
    let laptop = sys(false);
    let unread = Err(Refusal::new("stack-unreadable", "no"));
    let refused = Accepts::judge(&[drive("S1")], laptop.path(), unread, &Settings::default());
    assert_eq!(refused.expect_err("refused").id, "stack-unreadable");
    let gone = laptop.path().join("nothing");
    let refused = Accepts::judge(&[], &gone, Ok(()), &Settings::default());
    assert_eq!(refused.expect_err("refused").id, "unreadable");
}

#[test]
fn the_block_names_the_file_the_entry_reads() {
    assert_eq!(FILE.shown(), nails_enter::drive::SETTINGS);
}
