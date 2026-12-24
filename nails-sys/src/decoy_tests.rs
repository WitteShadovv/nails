// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the decoy's reader does without the right to change mounts: the
//! reads through a copy of the mounts, which need root, are in
//! nails-core's `privileged_mounts.rs` and in the VM cell `kexec-flow-p1`.

use super::*;
use crate::noatime::may_spawn_without_access_times;
use std::os::unix::fs::{MetadataExt, symlink};
use std::time::{Duration, SystemTime};

/// Set the access time of `path` a while back and give it.
fn aged(path: &Path) -> i64 {
    let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    let times = std::fs::FileTimes::new().set_accessed(old);
    std::fs::File::open(path).unwrap().set_times(times).unwrap();
    atime(path)
}

fn atime(path: &Path) -> i64 {
    std::fs::metadata(path).unwrap().atime()
}

#[test]
fn a_read_and_a_listing_change_no_access_time() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("b.conf");
    std::fs::write(&file, "text").unwrap();
    std::fs::write(dir.path().join("a"), "").unwrap();
    let before = (aged(&file), aged(dir.path()));
    assert_eq!(read(&file).unwrap(), b"text");
    assert_eq!(read_text(&file).unwrap(), "text");
    assert_eq!(names(dir.path()).unwrap(), ["a", "b.conf"]);
    assert_eq!((atime(&file), atime(dir.path())), before);
    // The control, where the file system keeps access times at all.
    std::fs::read(&file).unwrap();
    if atime(&file) == before.0 {
        eprintln!("the temporary directory keeps no access times: the test proved nothing");
    }
}

/// The kernel refuses `O_NOATIME` on another's file to a process without the
/// right: that is an error, never a second try that stamps the file.
#[test]
fn another_owners_file_is_refused_where_it_would_be_stamped() {
    let passwd = Path::new("/etc/passwd");
    if rustix::process::geteuid().is_root() || std::fs::metadata(passwd).is_err() {
        return;
    }
    let refused = read(passwd).unwrap_err();
    assert_eq!(refused.raw_os_error(), Some(libc::EPERM), "{refused}");
    // Nothing of /proc is on a disk, whoever owns it.
    assert!(!read(Path::new("/proc/version")).unwrap().is_empty());
}

#[test]
fn bytes_that_are_no_text_and_a_masked_file_read() {
    let dir = tempfile::tempdir().unwrap();
    let (file, masked) = (dir.path().join("f"), dir.path().join("masked"));
    std::fs::write(&file, b"# caf\xe9\nkey=1\n").unwrap();
    assert_eq!(read_text(&file).unwrap(), "# caf\u{fffd}\nkey=1\n");
    assert_eq!(read(Path::new("/dev/null")).unwrap(), b"");
    symlink("/dev/zero", &masked).unwrap();
    assert!(read(&masked).is_err());
}

#[test]
fn a_fifo_and_a_directory_are_errors_and_do_not_wait() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("fifo");
    rustix::fs::mknodat(CWD, &fifo, FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();
    assert_eq!(read(&fifo).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert!(read(dir.path()).is_err());
    let gone = read(&dir.path().join("gone")).unwrap_err();
    assert_eq!(gone.kind(), io::ErrorKind::NotFound);
}

#[test]
fn a_links_text_reads_and_a_file_is_no_link() {
    let dir = tempfile::tempdir().unwrap();
    let link = dir.path().join("link");
    symlink("some where", &link).unwrap();
    assert_eq!(read_link(&link).unwrap(), Path::new("some where"));
    let file = dir.path().join("file");
    std::fs::write(&file, "").unwrap();
    let no_link = read_link(&file).unwrap_err();
    assert_eq!(no_link.raw_os_error(), Some(libc::EINVAL));
}

/// A copy opened by hand stands in for the quiet one: `/` itself, through
/// which absolute links and `..` stay at the root.
#[test]
fn a_lookup_in_a_view_follows_links_from_its_root() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("etc")).unwrap();
    std::fs::write(dir.path().join("etc/real"), "mine").unwrap();
    symlink("/etc/real", dir.path().join("link")).unwrap();
    symlink("../../../etc/real", dir.path().join("etc/up")).unwrap();
    let view = rustix::fs::open(dir.path(), OFlags::PATH | OFlags::DIRECTORY, Mode::empty());
    let view = view.unwrap();
    for name in ["/etc/real", "/link", "/etc/up"] {
        let fd = open_in(&view, Path::new(name), OFlags::RDONLY).unwrap();
        let mut text = String::new();
        std::fs::File::from(fd).read_to_string(&mut text).unwrap();
        assert_eq!(text, "mine", "{name}");
    }
    // Nothing of the system is written through a view.
    for flags in [OFlags::WRONLY, OFlags::RDWR, OFlags::RDONLY | OFlags::TRUNC] {
        let refused = open_in(&view, Path::new("/etc/real"), flags).unwrap_err();
        assert_eq!(refused.raw_os_error(), Some(libc::EINVAL));
    }
    let top = open_in(&view, Path::new("/"), OFlags::PATH).unwrap();
    let ino = |stat: rustix::fs::Stat| stat.st_ino;
    let same = ino(rustix::fs::fstat(&top).unwrap()) == ino(rustix::fs::fstat(&view).unwrap());
    assert!(same);
}

#[test]
fn without_the_right_to_change_mounts_no_copy_is_kept() {
    if may_spawn_without_access_times() {
        return;
    }
    let _quiet = quiet().unwrap();
    assert!(open_kept(Path::new("/etc"), OFlags::PATH).is_none());
    assert!(read_link_kept(Path::new("/etc")).is_none());
    assert!(canonicalize_kept(Path::new("/etc")).is_none());
}

/// Under a guard the mounts are copied, or the right to is asked, once.
#[test]
fn a_guard_makes_one_copy_for_every_read() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("a");
    std::fs::write(&file, "text").unwrap();
    let _quiet = quiet().unwrap();
    let before = copies();
    for _ in 0..3 {
        assert_eq!(read(&file).unwrap(), b"text");
        assert!(crate::nomount::is_file(&file));
        drop(quiet().unwrap());
    }
    assert_eq!(copies(), before);
}
