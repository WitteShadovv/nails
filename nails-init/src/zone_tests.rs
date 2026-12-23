// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::fs::symlink;
use std::sync::mpsc::RecvTimeoutError;

fn sysroot() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(dir.path().join("etc")).expect("mkdir");
    std::fs::create_dir_all(dir.path().join("usr/share/zoneinfo/Europe")).expect("mkdir");
    std::fs::write(dir.path().join("usr/share/zoneinfo/Europe/Zurich"), "TZif").expect("write");
    std::fs::write(dir.path().join("usr/share/zoneinfo/UTC"), "TZif").expect("write");
    symlink("/usr/share/zoneinfo/UTC", dir.path().join("etc/localtime")).expect("symlink");
    std::fs::write(dir.path().join("etc/adjtime"), "0.1 2 3.0\n4\nUTC\n").expect("write");
    dir
}

#[test]
fn the_decoys_local_clock_and_zone_are_written_into_the_hidden_root() {
    let root = sysroot();
    let clock = Clock { local: true, zone: Some("Europe/Zurich".into()) };
    apply(root.path(), Some(&clock)).expect("applied");
    let adjtime = std::fs::read_to_string(root.path().join("etc/adjtime")).expect("adjtime");
    assert_eq!(adjtime.lines().nth(2), Some("LOCAL"));
    let link = std::fs::read_link(root.path().join("etc/localtime")).expect("the link");
    assert_eq!(link, Path::new("../usr/share/zoneinfo/Europe/Zurich"));
    assert!(!root.path().join("etc/localtime.nails").exists());
    apply(root.path(), Some(&Clock { local: false, zone: None })).expect("applied");
    let adjtime = std::fs::read_to_string(root.path().join("etc/adjtime")).expect("adjtime");
    assert_eq!(adjtime, "0.1 2 3.0\n4\nUTC\n", "the drift lines are kept");
    assert_eq!(std::fs::read_link(root.path().join("etc/localtime")).expect("kept"), link);
}

#[test]
fn nothing_is_written_without_a_clock_or_for_a_zone_the_root_lacks() {
    let root = sysroot();
    apply(root.path(), None).expect("nothing to do");
    let adjtime = std::fs::read_to_string(root.path().join("etc/adjtime")).expect("adjtime");
    assert_eq!(adjtime, "0.1 2 3.0\n4\nUTC\n");
    apply(root.path(), Some(&Clock { local: false, zone: Some("Mars/Olympus".into()) }))
        .expect("applied");
    let link = std::fs::read_link(root.path().join("etc/localtime")).expect("the link");
    assert_eq!(link, Path::new("/usr/share/zoneinfo/UTC"), "a missing zone leaves the link");
}

#[test]
fn a_link_out_of_the_root_is_not_followed() {
    let root = sysroot();
    let outside = tempfile::tempdir().expect("a directory");
    let victim = outside.path().join("adjtime");
    std::fs::write(&victim, "keep").expect("write");
    std::fs::remove_file(root.path().join("etc/adjtime")).expect("unlink");
    symlink(&victim, root.path().join("etc/adjtime")).expect("symlink");
    assert_eq!(apply(root.path(), Some(&Clock { local: true, zone: None })), Err(Why::Zone));
    assert_eq!(std::fs::read_to_string(&victim).expect("read"), "keep");
}

#[test]
fn an_etc_that_links_out_is_resolved_inside_the_root() {
    let root = sysroot();
    let outside = tempfile::tempdir().expect("a directory");
    std::fs::write(outside.path().join("adjtime"), "keep").expect("write");
    std::fs::rename(root.path().join("etc"), root.path().join("etc-real")).expect("move");
    symlink(outside.path(), root.path().join("etc")).expect("symlink");
    let applied = apply(root.path(), Some(&Clock { local: true, zone: None }));
    assert_eq!(std::fs::read_to_string(outside.path().join("adjtime")).expect("read"), "keep");
    assert!(!outside.path().join("adjtime.nails").exists());
    assert_eq!(applied, Err(Why::Zone), "inside the root that path is no directory");
}

#[test]
fn nothing_changes_where_nothing_differs() {
    use std::os::unix::fs::MetadataExt;
    let root = sysroot();
    let clock = Clock { local: true, zone: Some("Europe/Zurich".into()) };
    apply(root.path(), Some(&clock)).expect("applied");
    let inode = |name: &str| std::fs::symlink_metadata(root.path().join(name)).expect("stat").ino();
    let (adjtime, localtime) = (inode("etc/adjtime"), inode("etc/localtime"));
    apply(root.path(), Some(&clock)).expect("applied again");
    assert_eq!(inode("etc/adjtime"), adjtime);
    assert_eq!(inode("etc/localtime"), localtime);
}

#[test]
fn a_linked_adjtime_stops_the_entry() {
    let root = sysroot();
    std::fs::remove_file(root.path().join("etc/adjtime")).expect("unlink");
    symlink("static/adjtime", root.path().join("etc/adjtime")).expect("symlink");
    assert_eq!(apply(root.path(), Some(&Clock { local: true, zone: None })), Err(Why::Zone));
}

#[test]
fn the_mode_line_is_replaced_and_the_drift_lines_kept() {
    assert_eq!(adjtime(None, true), "0.0 0 0.0\n0\nLOCAL\n");
    assert_eq!(adjtime(Some("1.5 3 4.0\n9\nUTC\n"), true), "1.5 3 4.0\n9\nLOCAL\n");
    assert_eq!(adjtime(Some("junk"), false), "0.0 0 0.0\n0\nUTC\n");
}

#[test]
fn the_clock_file_has_one_spelling() {
    let zurich = Clock { local: true, zone: Some("Europe/Zurich".into()) };
    assert_eq!(parse("local Europe/Zurich\n"), Some(zurich));
    assert_eq!(parse("utc\n"), Some(Clock { local: false, zone: None }));
    for bad in [
        "",
        "local",
        "cmos\n",
        "local \n",
        "local ../etc\n",
        "local /UTC\n",
        "local a b\n",
        "utc\nutc\n",
        "LOCAL\n",
    ] {
        assert_eq!(parse(bad), None, "{bad:?}");
    }
}

#[test]
fn zone_names_are_zoneinfo_paths_only() {
    for good in ["UTC", "Europe/Zurich", "America/Argentina/Buenos_Aires", "Etc/GMT+5"] {
        assert!(zone_name(good), "{good}");
    }
    for bad in ["", "/UTC", "Europe//Zurich", "..", "Europe/../x", "a b", "Europe/Zürich", "x\n"] {
        assert!(!zone_name(bad), "{bad:?}");
    }
    assert!(!zone_name(&"x".repeat(65)));
}

#[test]
fn no_file_is_no_convention_and_a_file_that_does_not_read_stops() {
    let ram = tempfile::tempdir().expect("a directory");
    assert_eq!(read(ram.path()), Ok(None));
    std::fs::write(ram.path().join("clock"), "utc Etc/UTC\n").expect("write");
    assert_eq!(read(ram.path()), Ok(Some(Clock { local: false, zone: Some("Etc/UTC".into()) })));
    std::fs::write(ram.path().join("clock"), "nonsense\n").expect("write");
    assert_eq!(read(ram.path()), Err(Why::Zone));
    std::fs::remove_file(ram.path().join("clock")).expect("unlink");
    std::fs::create_dir(ram.path().join("clock")).expect("a directory where the file belongs");
    assert_eq!(read(ram.path()), Err(Why::Zone));
}

#[test]
fn a_relative_link_out_of_the_root_stays_inside_it() {
    let outer = tempfile::tempdir().expect("a directory");
    let (root, outside) = (outer.path().join("root"), outer.path().join("outside"));
    std::fs::create_dir(&root).expect("mkdir");
    std::fs::create_dir(&outside).expect("mkdir");
    std::fs::write(outside.join("adjtime"), "keep").expect("write");
    symlink("../outside", root.join("etc")).expect("symlink");
    let applied = apply(&root, Some(&Clock { local: true, zone: None }));
    assert_eq!(std::fs::read_to_string(outside.join("adjtime")).expect("read"), "keep");
    assert_eq!(applied, Err(Why::Zone));
}

#[test]
fn names_resolve_inside_the_root_on_one_mount_without_magic_links() {
    assert_eq!(
        RESOLVE,
        ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV
    );
}

#[test]
fn a_fifo_as_adjtime_stops_without_waiting_for_a_writer() {
    use rustix::fs::{CWD, FileType, mknodat};
    let root = sysroot();
    let adjtime = root.path().join("etc/adjtime");
    std::fs::remove_file(&adjtime).expect("unlink");
    mknodat(CWD, &adjtime, FileType::Fifo, Mode::from_raw_mode(0o600), 0).expect("mkfifo");
    assert_eq!(apply(root.path(), Some(&Clock { local: true, zone: None })), Err(Why::Zone));
}

#[test]
fn a_link_in_the_new_adjtimes_place_is_not_written_through() {
    let root = sysroot();
    let outside = tempfile::tempdir().expect("a directory");
    let victim = outside.path().join("victim");
    std::fs::write(&victim, "keep").expect("write");
    symlink(&victim, root.path().join("etc/adjtime.nails")).expect("symlink");
    assert_eq!(apply(root.path(), Some(&Clock { local: true, zone: None })), Err(Why::Zone));
    assert_eq!(std::fs::read_to_string(&victim).expect("read"), "keep");
}

/// `apply` with `clock`, in a thread: an open that waits for a FIFO's
/// writer fails the test instead of hanging it.
fn applied_within(root: &Path, clock: Clock) -> Result<Result<(), Why>, RecvTimeoutError> {
    let (done, answer) = std::sync::mpsc::channel();
    let root = root.to_path_buf();
    std::thread::spawn(move || done.send(apply(&root, Some(&clock))));
    answer.recv_timeout(std::time::Duration::from_secs(10))
}

fn fifo(path: &Path) {
    use rustix::fs::{CWD, FileType, mknodat};
    mknodat(CWD, path, FileType::Fifo, Mode::from_raw_mode(0o600), 0).expect("a FIFO");
}

#[test]
fn a_fifo_for_the_hidden_root_stops_without_waiting() {
    let dir = tempfile::tempdir().expect("a directory");
    let root = dir.path().join("root");
    fifo(&root);
    let clock = Clock { local: true, zone: None };
    assert_eq!(applied_within(&root, clock), Ok(Err(Why::Zone)));
}

/// The zone's file is looked up, never opened for reading: one that is a
/// FIFO is linked like any other, at once.
#[test]
fn the_zone_file_is_not_opened() {
    let root = sysroot();
    let zone = root.path().join("usr/share/zoneinfo/Europe/Zurich");
    std::fs::remove_file(&zone).expect("unlink");
    fifo(&zone);
    let clock = Clock { local: false, zone: Some("Europe/Zurich".into()) };
    assert_eq!(applied_within(root.path(), clock), Ok(Ok(())));
    let link = std::fs::read_link(root.path().join("etc/localtime")).expect("the link");
    assert_eq!(link, Path::new("../usr/share/zoneinfo/Europe/Zurich"));
}

/// The hidden root and its `etc` are refused where they are opened when they
/// are no directory, and the descriptor goes to no program.
#[test]
fn only_a_directory_opens_as_one() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join("file");
    std::fs::write(&file, "").expect("write");
    symlink(&file, dir.path().join("link")).expect("symlink");
    for name in ["file", "link"] {
        let opened = open_dir(CWD, &dir.path().join(name), ResolveFlags::empty());
        assert_eq!(opened.expect_err(name).raw_os_error(), Some(libc::ENOTDIR), "{name}");
    }
    let opened = open_dir(CWD, dir.path(), ResolveFlags::empty()).expect("a directory");
    let flags = rustix::io::fcntl_getfd(&opened).expect("the flags");
    assert!(flags.contains(rustix::io::FdFlags::CLOEXEC), "{flags:?}");
}
