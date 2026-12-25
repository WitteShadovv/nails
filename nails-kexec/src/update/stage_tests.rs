// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::super::place::tests::{A, B, listed, put, text, version, volume};
use super::*;
use std::path::Path;

/// The archive of `version` as the release build makes it, with what `fill`
/// puts in its one folder.
pub(in crate::update) fn archive(named: &str, fill: impl Fn(&Path)) -> File {
    let dir = tempfile::tempdir().unwrap();
    let name = folder(version(named));
    std::fs::create_dir(dir.path().join(&name)).unwrap();
    fill(&dir.path().join(&name));
    let tar = nails_sys::tools::find(None, "tar").expect("tar");
    let made = Command::new(tar).args(["-cz", "-C"]).arg(dir.path()).arg(name).output().unwrap();
    assert!(made.status.success());
    held(&made.stdout)
}

fn held(bytes: &[u8]) -> File {
    nails_enter::memfd::copy(&mut &*bytes).unwrap()
}

/// All files of an archive of `version`.
fn all(version: &'static str) -> impl Fn(&Path) {
    move |top| {
        for name in [PROGRAM, INIT, "gui/bin/session", "README.md", "docs/cli.md"] {
            put(top, name, &text(name, version));
        }
    }
}

fn staged(root: &Path) -> Vec<(String, String)> {
    listed(&root.join(DIR))
}

fn take(top: &Top, archive: &File, named: &str) -> Result<(), Refusal> {
    stage(top, archive, version(named), version(A))
}

#[test]
fn an_archive_is_laid_ready_with_the_old_programs_and_nothing_in_place_changes() {
    for clone in [true, false] {
        let (dir, top) = volume(clone);
        let before = listed(dir.path());
        take(&top, &archive(B, all(B)), B).unwrap();
        let files = staged(dir.path());
        let names: Vec<&str> = files.iter().map(|(name, _)| name.as_str()).collect();
        // Neither a hook nor a window where the volume has none.
        let mut want =
            vec!["ready/nails", "ready/nails-init", "ready/old/nails", "ready/old/nails-init"];
        want.extend(["ready/old/version", "ready/version"]);
        if clone {
            want.extend(["ready/gui/bin/session", "ready/old/power-off", "ready/power-off"]);
        }
        want.sort_unstable();
        assert_eq!(names, want);
        for (name, text) in &files {
            assert_eq!(text.contains("0.5.0"), name.contains("/old/"), "{name}");
        }
        std::fs::remove_dir_all(dir.path().join(DIR)).unwrap();
        assert_eq!(listed(dir.path()), before);
    }
}

#[test]
fn a_second_update_takes_the_place_of_the_first_only_once_it_is_whole() {
    let (dir, top) = volume(true);
    put(dir.path(), &format!("{DIR}/{NEW}/half"), "x");
    take(&top, &archive(B, all(B)), B).unwrap();
    let first = staged(dir.path());
    let next = "0.5.2";
    let broken = archive(next, |top| put(top, PROGRAM, &text(PROGRAM, next)));
    assert_eq!(take(&top, &broken, next).expect_err("no nails-init").id, "update-write");
    assert_eq!(staged(dir.path()), first);
    take(&top, &archive(next, all(next)), next).unwrap();
    let second = staged(dir.path());
    assert_eq!(second.len(), first.len());
    assert!(second.iter().any(|(name, text)| name == "ready/version" && text.starts_with(next)));
}

#[test]
fn an_archive_that_is_not_what_it_says_lays_nothing_ready() {
    let (dir, top) = volume(true);
    let without = |name: &'static str| {
        move |top: &Path| {
            all(B)(top);
            let path = top.join(name);
            if path.is_dir() { std::fs::remove_dir_all(path) } else { std::fs::remove_file(path) }
                .unwrap();
        }
    };
    let link = |top: &Path| {
        without(PROGRAM)(top);
        std::os::unix::fs::symlink("nails-init", top.join(PROGRAM)).unwrap();
    };
    for (what, bytes) in [
        ("no program", archive(B, without(PROGRAM))),
        ("no start program", archive(B, without(INIT))),
        ("no window", archive(B, without(WINDOW))),
        ("a link", archive(B, link)),
        ("another version's programs", archive(B, all(A))),
        ("another version's folder", archive(A, all(B))),
        ("no archive", held(b"no archive")),
        ("nothing", held(b"")),
    ] {
        assert_eq!(take(&top, &bytes, B).expect_err(what).id, "update-write", "{what}");
        assert_eq!(staged(dir.path()), [], "{what}");
    }
}

#[test]
fn a_begun_update_another_run_or_a_link_on_the_way_refuses() {
    let (dir, top) = volume(true);
    let bytes = archive(B, all(B));
    let held = top.lock().unwrap().expect("free");
    assert_eq!(take(&top, &bytes, B).expect_err("held").id, "update-busy");
    drop(held);
    put(dir.path(), &format!("{DIR}/{PLACING}/{PROGRAM}"), "x");
    let refused = take(&top, &bytes, B).expect_err("begun");
    assert!(refused.text.contains("not finished yet"), "{}", refused.text);
    std::fs::remove_dir_all(dir.path().join(DIR)).unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(outside.path(), dir.path().join(DIR)).unwrap();
    assert_eq!(take(&top, &bytes, B).expect_err("a link").id, "update-write");
    assert_eq!(listed(outside.path()), []);
}
