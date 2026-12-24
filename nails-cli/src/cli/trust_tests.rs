// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use std::os::unix::fs::PermissionsExt;

use super::*;

fn own() -> u32 {
    nix::unistd::getuid().as_raw()
}

#[test]
fn a_link_is_never_followed() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::write(&real, b"").unwrap();
    let link = dir.path().join("program");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    // Opened as the link itself, which is no regular file.
    let error = Trusted::open(&link, own()).unwrap_err();
    assert!(error.contains("not an executable regular file"));
}

#[test]
fn a_program_under_a_writable_directory_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("program");
    std::fs::write(&program, b"").unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    let error = Trusted::open(&program, own()).unwrap_err();
    assert!(error.starts_with(&dir.path().display().to_string()));
}

#[test]
fn a_program_of_another_owner_refuses() {
    // Under the test's own uid nothing here belongs to root: 0 refuses.
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("program");
    std::fs::write(&program, b"").unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    if own() != 0 {
        let error = Trusted::open(&program, 0).unwrap_err();
        assert!(error.contains("must belong to root"));
    }
}

#[test]
fn a_relative_path_refuses() {
    assert!(Trusted::open(Path::new("nails"), own()).is_err());
}

/// The open file is how the command runs, and it stays open as long as the
/// command can still start: a command whose descriptor was closed first
/// cannot run at all.
#[test]
fn the_command_runs_the_open_file_it_judged() {
    let mut launch = Trusted::unjudged(Path::new("/bin/sh")).into_command();
    let status = launch.command.args(["-c", "exit 7"]).status().unwrap();
    assert_eq!(status.code(), Some(7));
}

/// A link is never followed and no automount fires, by the flags
/// themselves.
#[test]
fn the_program_and_its_directories_are_read_without_following_or_mounting() {
    assert!(OPEN.contains(OFlag::O_NOFOLLOW));
    assert!(OPEN.contains(OFlag::O_PATH));
    assert!(OPEN.contains(OFlag::O_CLOEXEC));
    assert!(LOOK.contains(AtFlags::AT_SYMLINK_NOFOLLOW));
    assert!(LOOK.contains(AtFlags::AT_NO_AUTOMOUNT));
}

#[test]
fn a_program_its_runner_could_read_is_refused_with_its_fix() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("session");
    std::fs::write(&path, "").unwrap();
    let judged = |mode: u32| {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let mut program = Trusted::unjudged(&path);
        program.mode = fstat(&program.fd).unwrap().st_mode;
        program.unreadable_by_others()
    };
    assert_eq!(judged(0o711), Ok(()));
    for mode in [0o755, 0o751, 0o715] {
        let why = judged(mode).unwrap_err();
        assert!(why.contains("sudo chmod go-r "), "{mode:o}: {why}");
    }
}
