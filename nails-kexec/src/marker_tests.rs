// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::fs::PermissionsExt;

/// The `say` of a copy that gets its marker: nothing is said.
fn marked(line: &str) {
    panic!("{line}");
}

#[test]
fn the_image_is_the_teal_stripe_at_its_size() {
    let image = svg(1920, 1080);
    assert!(image.contains("width=\"1920\" height=\"1080\""), "{image}");
    assert!(image.contains("fill=\"#0b4f4a\""), "{image}");
    assert!(image.contains("patternTransform=\"rotate(45)\""), "{image}");
    assert!(image.contains("<rect width=\"1920\" height=\"1080\" fill=\"url(#p)\"/>"));
    assert!(svg(128, 128).contains("width=\"128\" height=\"128\""));
}

#[test]
fn every_key_of_the_keyfile_is_locked() {
    assert_eq!(
        locks(KEYFILE_TEXT),
        "/org/gnome/desktop/background/picture-uri\n\
         /org/gnome/desktop/background/picture-uri-dark\n\
         /org/gnome/desktop/background/picture-options\n\
         /org/gnome/desktop/background/primary-color\n\
         /org/gnome/desktop/screensaver/picture-uri\n\
         /org/gnome/desktop/screensaver/picture-options\n\
         /org/gnome/desktop/screensaver/primary-color\n\
         /org/gnome/desktop/interface/accent-color\n\
         /org/gnome/login-screen/logo\n"
    );
}

#[test]
fn the_profile_line_is_added_once_and_the_old_lines_stay() {
    assert_eq!(
        with_profile_line("user-db:user\nsystem-db:local").as_deref(),
        Some("user-db:user\nsystem-db:local\nsystem-db:marker\n")
    );
    assert_eq!(
        with_profile_line(DEFAULT_USER_PROFILE).as_deref(),
        Some("user-db:user\nsystem-db:marker\n")
    );
    assert_eq!(with_profile_line("user-db:user\nsystem-db:marker\n"), None);
}

#[test]
fn a_block_is_appended_once_after_the_old_text() {
    let block = "[General][$i]\nA=1\n";
    assert_eq!(appended("", block).as_deref(), Some(block));
    assert_eq!(appended("[X]\nB=2", block).as_deref(), Some("[X]\nB=2\n\n[General][$i]\nA=1\n"));
    assert_eq!(appended("[X]\n\n[General][$i]\nA=1\n", block), None);
}

#[test]
fn no_text_or_name_says_what_wrote_it() {
    let mut all: Vec<String> = [
        WALLPAPER,
        LOGO,
        HAS_DCONF,
        HAS_PLASMA,
        DCONF_DB,
        DCONF_KEYS,
        KEYFILE,
        LOCKFILE,
        PROFILE_LINE,
        KEYFILE_TEXT,
        PLASMA_UPDATE,
        PLASMA_SCRIPT,
    ]
    .map(String::from)
    .into();
    all.extend(KDE_APPENDS.iter().flat_map(|(rel, block)| [rel.to_string(), block.to_string()]));
    all.push(svg(1, 1));
    all.push(locks(KEYFILE_TEXT));
    for text in all {
        assert!(!text.to_lowercase().contains("nails"), "{text}");
    }
}

/// A fake dconf that writes `db` to the database it is given.
fn fake_dconf(dir: &Path, code: u8) -> String {
    let path = dir.join("dconf");
    let script =
        format!("#!/bin/sh\n[ \"$1\" = compile ] || exit 9\nprintf db > \"$2\"\nexit {code}\n");
    nails_sys::test_support::write_executable(&path, script, 0o755);
    path.to_string_lossy().into_owned()
}

fn file(root: &Path, rel: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir");
    std::fs::write(path, "").expect("write");
}

fn mode(root: &Path, rel: &str) -> u32 {
    std::fs::metadata(root.join(rel)).expect("stat").permissions().mode() & 0o7777
}

fn read(root: &Path, rel: &str) -> String {
    std::fs::read_to_string(root.join(rel)).expect("read")
}

#[test]
fn a_gnome_copy_gets_the_locked_database_and_both_profiles() {
    let root = tempfile::tempdir().expect("a directory");
    let tools = tempfile::tempdir().expect("a directory");
    let root = root.path();
    file(root, HAS_DCONF);
    std::fs::create_dir_all(root.join("etc/dconf/profile")).expect("mkdir");
    std::fs::write(root.join("etc/dconf/profile/user"), "user-db:user\nsystem-db:local\n")
        .expect("write");
    std::fs::set_permissions(
        root.join("etc/dconf/profile/user"),
        std::fs::Permissions::from_mode(0o640),
    )
    .expect("chmod");
    std::fs::create_dir_all(root.join("usr/share/dconf/profile")).expect("mkdir");
    std::fs::write(root.join("usr/share/dconf/profile/gdm"), "user-db:user\nsystem-db:gdm\n")
        .expect("write");
    apply(root, &fake_dconf(tools.path(), 0), marked).expect("marked");
    assert_eq!(read(root, WALLPAPER), svg(1920, 1080));
    assert_eq!(read(root, LOGO), svg(128, 128));
    assert_eq!(read(root, KEYFILE), KEYFILE_TEXT);
    assert_eq!(read(root, LOCKFILE), locks(KEYFILE_TEXT));
    assert_eq!(read(root, DCONF_DB), "db");
    assert_eq!(
        read(root, "etc/dconf/profile/user"),
        "user-db:user\nsystem-db:local\nsystem-db:marker\n"
    );
    assert_eq!(mode(root, "etc/dconf/profile/user"), 0o640, "the old mode stays");
    assert_eq!(
        read(root, "etc/dconf/profile/gdm"),
        "user-db:user\nsystem-db:gdm\nsystem-db:marker\n"
    );
    for rel in [WALLPAPER, LOGO, KEYFILE, LOCKFILE, DCONF_DB, "etc/dconf/profile/gdm"] {
        assert_eq!(mode(root, rel), 0o644, "{rel}");
    }
    assert!(!root.join(PLASMA_UPDATE).exists(), "no Plasma, no Plasma files");
}

#[test]
fn a_copy_without_a_user_profile_gets_one() {
    let root = tempfile::tempdir().expect("a directory");
    let tools = tempfile::tempdir().expect("a directory");
    file(root.path(), HAS_DCONF);
    apply(root.path(), &fake_dconf(tools.path(), 0), marked).expect("marked");
    assert_eq!(read(root.path(), "etc/dconf/profile/user"), "user-db:user\nsystem-db:marker\n");
    assert!(!root.path().join("etc/dconf/profile/gdm").exists(), "no gdm profile, none made");
}

#[test]
fn a_failing_dconf_fails_the_marker() {
    let root = tempfile::tempdir().expect("a directory");
    let tools = tempfile::tempdir().expect("a directory");
    file(root.path(), HAS_DCONF);
    assert!(apply(root.path(), &fake_dconf(tools.path(), 1), marked).is_err());
}

#[test]
fn a_plasma_copy_keeps_its_settings_and_gets_the_kiosk_groups() {
    let root = tempfile::tempdir().expect("a directory");
    let root = root.path();
    file(root, HAS_PLASMA);
    std::fs::create_dir_all(root.join("etc/xdg")).expect("mkdir");
    std::fs::write(root.join("etc/xdg/kdeglobals"), "[General]\nColorScheme=Breeze")
        .expect("write");
    apply(root, "/nonexistent/dconf", marked).expect("marked without dconf");
    let (globals, locker) = (KDE_APPENDS[0], KDE_APPENDS[1]);
    assert_eq!(read(root, globals.0), format!("[General]\nColorScheme=Breeze\n\n{}", globals.1));
    assert_eq!(read(root, locker.0), locker.1);
    assert_eq!(read(root, PLASMA_UPDATE), PLASMA_SCRIPT);
    assert_eq!(mode(root, locker.0), 0o644);
    assert!(read(root, WALLPAPER).contains(TEAL));
    assert!(!root.join(KEYFILE).exists(), "no dconf, no database");
    apply(root, "/nonexistent/dconf", marked).expect("marked again");
    assert_eq!(read(root, locker.0), locker.1, "appended once");
}

#[test]
fn a_copy_that_gets_no_marker_is_left_as_it_is_and_the_clone_says_so() {
    let root = tempfile::tempdir().expect("a directory");
    let said = std::cell::RefCell::new(Vec::new());
    let say = |line: &str| said.borrow_mut().push(line.to_string());
    apply(root.path(), "/nonexistent/dconf", say).expect("nothing to do");
    assert_eq!(std::fs::read_dir(root.path()).expect("list").count(), 0);
    // GNOME without the program that compiles its settings.
    file(root.path(), "usr/bin/gnome-shell");
    apply(root.path(), "/nonexistent/dconf", say).expect("nothing to do");
    assert!(!root.path().join(WALLPAPER).exists());
    assert_eq!(*said.borrow(), [NONE, NONE]);
    let call = "crate::marker::apply(&root, crate::marker::DCONF, say)";
    assert!(include_str!("clone.rs").contains(call), "the clone prints it");
}

#[test]
fn every_marker_write_stays_inside_the_copy() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().expect("a directory");
    let decoy = tempfile::tempdir().expect("the system the copy came from");
    let tools = tempfile::tempdir().expect("a directory");
    file(root.path(), HAS_DCONF);
    file(root.path(), HAS_PLASMA);
    // The copy's own links, absolute as the decoy may hold them, point at
    // the decoy's directories; resolved inside the copy they lead nowhere.
    std::fs::create_dir_all(root.path().join("usr/share")).expect("mkdir");
    symlink(decoy.path(), root.path().join("usr/share/backgrounds")).expect("symlink");
    std::fs::create_dir_all(root.path().join("etc")).expect("mkdir");
    symlink(decoy.path(), root.path().join("etc/xdg")).expect("symlink");
    symlink(decoy.path(), root.path().join("etc/dconf")).expect("symlink");
    let _ = apply(root.path(), &fake_dconf(tools.path(), 0), marked);
    let outside: Vec<_> = std::fs::read_dir(decoy.path()).expect("list").collect();
    assert!(outside.is_empty(), "nothing written outside the copy: {outside:?}");
}
