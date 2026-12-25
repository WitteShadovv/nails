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

/// Whether `fd` closes in a program this process starts.
fn closes_on_exec(fd: &OwnedFd) -> bool {
    let flags = rustix::io::fcntl_getfd(fd).unwrap();
    flags.contains(rustix::io::FdFlags::CLOEXEC)
}

/// The flags a caller gives stay, and the descriptor never reaches a
/// program this process starts, also where the caller asked for that itself.
#[test]
fn an_open_keeps_the_callers_flags_and_closes_on_exec() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("f");
    std::fs::write(&file, "text").unwrap();
    let view = rustix::fs::open(dir.path(), OFlags::PATH, Mode::empty()).unwrap();
    for more in [OFlags::empty(), OFlags::CLOEXEC] {
        let flags = OFlags::PATH | more;
        for fd in [
            open(&file, flags).unwrap(),
            open(Path::new("/proc/version"), flags).unwrap(),
            open_in(&view, Path::new("/f"), flags).unwrap(),
        ] {
            assert!(closes_on_exec(&fd));
            let set = rustix::fs::fcntl_getfl(&fd).unwrap();
            assert!(set.contains(OFlags::PATH), "{set:?}");
        }
    }
    let fd = open(&file, OFlags::RDONLY | OFlags::NOATIME).unwrap();
    let set = rustix::fs::fcntl_getfl(&fd).unwrap();
    assert!(set.contains(OFlags::NOATIME), "{set:?}");
}

#[test]
fn a_device_other_than_null_is_no_file() {
    let refused = read(Path::new("/dev/zero")).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
}

/// A socket cannot be opened for reading (`ENXIO`), so the error shows that
/// the open asked for a directory, and a FIFO there would not block it.
#[test]
fn only_a_directory_is_listed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s");
    let _socket = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let refused = names(&path).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::NotADirectory);
}

/// The kernel gives a lookup through `..` up when a rename races it, about
/// one in twenty here; none may fail.
#[test]
fn lookups_in_a_view_survive_concurrent_renames() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("etc")).unwrap();
    std::fs::write(dir.path().join("real"), "").unwrap();
    symlink("../real", dir.path().join("etc/up")).unwrap();
    let view = rustix::fs::open(dir.path(), OFlags::PATH, Mode::empty()).unwrap();
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    std::fs::write(&a, "").unwrap();
    let stop = AtomicBool::new(false);
    let failed = std::thread::scope(|scope| {
        scope.spawn(|| {
            while !stop.load(Ordering::Relaxed) {
                std::fs::rename(&a, &b).unwrap();
                std::fs::rename(&b, &a).unwrap();
            }
        });
        let look = |_: &usize| open_in(&view, Path::new("/etc/up"), OFlags::PATH).is_err();
        let looks = std::panic::AssertUnwindSafe(|| (0..20_000).filter(look).count());
        // The renames end also when a lookup panics: the scope waits for them.
        let failed = std::panic::catch_unwind(looks);
        stop.store(true, Ordering::Relaxed);
        failed.expect("no lookup panics")
    });
    assert_eq!(failed, 0);
}

/// Every reader goes through the copy while a guard keeps one, until the last
/// guard goes, and makes its own after that. A directory opened by hand stands
/// in for the copy. All of the process shares it, so the test runs in a
/// process of its own.
#[test]
fn every_reader_uses_the_kept_copy_until_the_last_guard_goes() {
    const CHILD: &str = "NAILS_SYS_KEPT_COPY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let name = std::thread::current().name().unwrap().to_string();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&child.stdout);
        assert!(child.status.success(), "{said}");
        assert!(said.contains("1 passed"), "{said}");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let top = dir.path().canonicalize().unwrap();
    std::fs::create_dir(top.join("etc")).unwrap();
    std::fs::write(top.join("etc/only-here"), "mine").unwrap();
    symlink("/etc/only-here", top.join("link")).unwrap();
    let (file, link) = (Path::new("/etc/only-here"), Path::new("/link"));
    let view = rustix::fs::open(&top, OFlags::PATH, Mode::empty()).unwrap();
    *shared() = Some(Kept {
        view: Some(Arc::new(view)),
        guards: 1,
    });
    let first = Quiet(());
    let second = quiet().unwrap();

    assert_eq!(read(file).unwrap(), b"mine");
    assert_eq!(read_link(link).unwrap(), file);
    assert_eq!(read_link_kept(link).unwrap().unwrap(), file);
    let real = canonicalize_kept(link).unwrap().unwrap();
    assert_eq!(real, top.join("etc/only-here"));
    let kind = |follow| {
        let seen = look_kept(link, follow, StatxFlags::TYPE).unwrap().unwrap();
        FileType::from_raw_mode(seen.stx_mode.into())
    };
    assert_eq!(kind(true), FileType::RegularFile);
    assert_eq!(kind(false), FileType::Symlink);
    // What is on no disk is read as it is.
    assert!(open_kept(Path::new("/proc/version"), OFlags::PATH).is_none());

    drop(second);
    assert_eq!(read(file).unwrap(), b"mine", "the first guard still lives");
    drop(first);
    assert!(shared().is_none());
    let own = top.join("etc/only-here");
    let before = copies();
    for made in 1..=3 {
        read(&own).unwrap();
        assert_eq!(copies(), before + made);
    }
}
