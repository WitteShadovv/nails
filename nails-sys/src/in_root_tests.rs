// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Lookups inside a root, without privileges.

use super::*;
use std::os::unix::fs::symlink;

#[test]
fn files_are_read_through_symlinks_resolved_inside_the_root() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("etc/static")).unwrap();
    std::fs::write(root.path().join("etc/static/fstab"), "inside\n").unwrap();
    symlink("/etc/static/fstab", root.path().join("etc/fstab")).unwrap();
    assert_eq!(
        read_in_root(root.path(), Path::new("/etc/fstab")).unwrap(),
        b"inside\n"
    );
    assert!(read_in_root(root.path(), Path::new("/etc/absent")).is_err());
}

/// Lookups through a `..` link while another thread renames files: the
/// kernel gives some of them up with `EAGAIN` (about one in twenty here
/// without the retry), and none of them may fail.
#[test]
fn lookups_through_a_parent_link_survive_concurrent_renames() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("usr/lib")).unwrap();
    std::fs::write(root.path().join("usr/lib/os-release"), "ID=debian\n").unwrap();
    std::fs::create_dir_all(root.path().join("etc")).unwrap();
    symlink("../usr/lib/os-release", root.path().join("etc/os-release")).unwrap();
    std::fs::create_dir_all(root.path().join("home/alice/dotfiles/config")).unwrap();
    symlink("dotfiles/config", root.path().join("home/alice/.config")).unwrap();
    symlink("../home/alice/.config", root.path().join("home/.shared")).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let renamer = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let dir = tempfile::tempdir().unwrap();
            let (a, b) = (dir.path().join("a"), dir.path().join("b"));
            std::fs::write(&a, "x").unwrap();
            while !stop.load(Ordering::Relaxed) {
                std::fs::rename(&a, &b).unwrap();
                std::fs::rename(&b, &a).unwrap();
            }
        })
    };
    let mut failures = Vec::new();
    for _ in 0..20_000 {
        if let Err(e) = read_in_root(root.path(), Path::new("/etc/os-release")) {
            failures.push(e.to_string());
        }
        if resolve_in_root(root.path(), Path::new("/home/.shared"))
            != Some(PathBuf::from("/home/alice/dotfiles/config"))
        {
            failures.push("a path through a parent link did not resolve".to_string());
        }
    }
    stop.store(true, Ordering::Relaxed);
    renamer.join().unwrap();
    assert!(
        failures.is_empty(),
        "{} lookups failed, first: {}",
        failures.len(),
        failures[0]
    );
}

#[test]
fn a_raced_lookup_is_tried_again_until_it_answers() {
    for raced in [2, AT_ONCE + 3] {
        let mut calls = 0;
        let late = retry_lookup(|| {
            calls += 1;
            if calls <= raced {
                Err(rustix::io::Errno::AGAIN)
            } else {
                Ok(calls)
            }
        });
        assert_eq!(late, Ok(raced + 1));
    }
}

#[test]
fn a_lookup_that_stays_raced_is_given_up_after_a_while() {
    let started = Instant::now();
    let mut calls = 0;
    let always = retry_lookup(|| {
        calls += 1;
        Err::<(), _>(rustix::io::Errno::AGAIN)
    });
    assert_eq!(always, Err(rustix::io::Errno::AGAIN));
    assert!(started.elapsed() >= WAIT, "{:?}", started.elapsed());
    assert!(calls > AT_ONCE + 1, "{calls} tries");

    // Without the wait, only the tries at once.
    let mut calls = 0;
    let at_once = retry_raced(3, Duration::ZERO, || {
        calls += 1;
        Err::<(), _>(rustix::io::Errno::AGAIN)
    });
    assert_eq!((at_once, calls), (Err(rustix::io::Errno::AGAIN), 4));
}

#[test]
fn another_error_is_the_answer_at_once() {
    let mut calls = 0;
    let refused = retry_lookup(|| {
        calls += 1;
        Err::<(), _>(rustix::io::Errno::XDEV)
    });
    assert_eq!((refused, calls), (Err(rustix::io::Errno::XDEV), 1));
}

#[test]
fn a_scoped_open_closes_on_exec_and_creates_for_the_owner_alone() {
    let root = tempfile::tempdir().unwrap();
    let dir = open_root(root.path()).unwrap();
    for given in [OFlags::empty(), OFlags::CLOEXEC] {
        let flags = given | OFlags::WRONLY | OFlags::CREATE;
        let fd = open_scoped(&dir, "new", flags, ResolveFlags::IN_ROOT).unwrap();
        assert!(
            rustix::io::fcntl_getfd(&fd)
                .unwrap()
                .contains(rustix::io::FdFlags::CLOEXEC)
        );
        let mode = rustix::fs::fstat(&fd).unwrap().st_mode;
        assert_eq!(mode & 0o7777, 0o600);
    }
}

#[test]
fn resolving_follows_symlinked_mount_points() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("var/home/alice")).unwrap();
    // The decoy's /home is a link to var/home (as on an ostree host).
    symlink("var/home", root.path().join("home")).unwrap();

    let resolved = |p: &str| resolve_in_root(root.path(), Path::new(p));
    // A symlinked mount point resolves to its real path inside the root, and so
    // does a path through it, whether or not the tail exists yet.
    assert_eq!(resolved("/home"), Some(PathBuf::from("/var/home")));
    assert_eq!(
        resolved("/home/alice"),
        Some(PathBuf::from("/var/home/alice"))
    );
    assert_eq!(
        resolved("/home/bob/x"),
        Some(PathBuf::from("/var/home/bob/x"))
    );
    // A plain path with no symlink on the way is unchanged.
    assert_eq!(resolved("/var/home"), Some(PathBuf::from("/var/home")));
    assert_eq!(resolved("/srv/data"), Some(PathBuf::from("/srv/data")));
}

#[test]
fn a_path_that_does_not_resolve_inside_the_root_resolves_to_nothing() {
    // An absolute link out of the root whose target lies below a folder of
    // the link's own name, as a /home link to a folder under /home does:
    // inside the root it leads back through itself. A reader that looks it
    // up on the running system would follow the link out of the root.
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("etc")).unwrap();
    symlink("/home/runner/outside", root.path().join("home")).unwrap();
    let history = Path::new("/home/alice/.bash_history");
    assert_eq!(resolve_in_root(root.path(), history), None);
    // A root that cannot be opened resolves nothing either.
    assert_eq!(
        resolve_in_root(&root.path().join("absent"), Path::new("/etc")),
        None
    );
    // What is not there yet resolves by the folder it would be in.
    assert_eq!(
        resolve_in_root(root.path(), Path::new("/etc/fstab")),
        Some(PathBuf::from("/etc/fstab"))
    );
}

#[test]
fn resolving_follows_a_link_whose_target_is_not_there_yet() {
    // systemd's fstab generator follows a link to a mount point that does not
    // exist yet and mounts at the target, so the unit to mask is the target's.
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("var")).unwrap();
    symlink("var/data", root.path().join("data")).unwrap();
    // An absolute link resolves inside the root, also when it leads nowhere.
    symlink("/srv/backup", root.path().join("backup")).unwrap();
    // A link to a link that leads nowhere is followed through both.
    symlink("data", root.path().join("data2")).unwrap();
    // A loop of links resolves to nothing.
    symlink("loop-b", root.path().join("loop-a")).unwrap();
    symlink("loop-a", root.path().join("loop-b")).unwrap();

    let resolved = |p: &str| resolve_in_root(root.path(), Path::new(p));
    assert_eq!(resolved("/data"), Some(PathBuf::from("/var/data")));
    assert_eq!(resolved("/data/sub"), Some(PathBuf::from("/var/data/sub")));
    assert_eq!(resolved("/backup"), Some(PathBuf::from("/srv/backup")));
    assert_eq!(resolved("/data2"), Some(PathBuf::from("/var/data")));
    assert_eq!(resolved("/loop-a"), None);
    assert_eq!(resolved("/loop-a/x"), None);
}

#[test]
fn a_file_the_caller_does_not_own_is_read_without_o_noatime() {
    // The kernel refuses O_NOATIME (EPERM) on a file the caller neither
    // owns nor holds CAP_FOWNER for, and the read falls back to a plain
    // open. /proc/version is root's and has no access time to protect; as
    // root the first open already succeeds.
    let text = read_in_root(Path::new("/"), Path::new("/proc/version")).unwrap();
    assert!(text.starts_with(b"Linux version"), "{text:?}");
}

/// The root is only looked at, and must be a directory: a socket, which
/// `O_PATH` alone would take and a reader could not open (`ENXIO`), is
/// refused as none. Every descriptor closes in a program this process starts.
#[test]
fn the_root_is_a_directory_and_no_descriptor_is_inherited() {
    let root = tempfile::tempdir().unwrap();
    let socket = root.path().join("s");
    let _socket = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let refused = open_root(&socket).unwrap_err();
    assert_eq!(refused.kind(), io::ErrorKind::NotADirectory);
    let mut opened = vec![open_root(root.path()).unwrap()];
    for more in [OFlags::empty(), OFlags::CLOEXEC] {
        let flags = OFlags::PATH | more;
        opened.push(open_in_root(root.path(), Path::new("/s"), flags).unwrap());
    }
    for fd in &opened {
        let flags = rustix::io::fcntl_getfd(fd).unwrap();
        assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
        assert!(rustix::fs::fcntl_getfl(fd).unwrap().contains(OFlags::PATH));
    }
}

/// The walk only looks at a directory (`O_PATH`), so one this user may not
/// read is no obstacle. Root reads every directory: skipped there.
#[test]
fn a_link_in_a_directory_that_cannot_be_read_is_followed() {
    use std::os::unix::fs::PermissionsExt;
    if rustix::process::geteuid().is_root() {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let closed = root.path().join("closed");
    std::fs::create_dir(&closed).unwrap();
    symlink("/srv/not-there", closed.join("link")).unwrap();
    let mode = |mode| std::fs::set_permissions(&closed, PermissionsExt::from_mode(mode)).unwrap();
    mode(0o311);
    let resolved = resolve_in_root(root.path(), Path::new("/closed/link"));
    mode(0o755);
    assert_eq!(resolved, Some(PathBuf::from("/srv/not-there")));
}

#[test]
fn a_read_in_a_root_keeps_the_access_time_of_the_callers_own_file() {
    use std::os::unix::fs::MetadataExt;
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("fstab");
    std::fs::write(&file, "text").unwrap();
    let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
    let times = std::fs::FileTimes::new().set_accessed(old);
    std::fs::File::open(&file)
        .unwrap()
        .set_times(times)
        .unwrap();
    let atime = || std::fs::metadata(&file).unwrap().atime();
    assert_eq!(
        read_in_root(root.path(), Path::new("/fstab")).unwrap(),
        b"text"
    );
    assert_eq!(atime(), 1_000_000_000);
    // The control, where the file system keeps access times at all.
    std::fs::read(&file).unwrap();
    if atime() == 1_000_000_000 {
        eprintln!("the temporary directory keeps no access times: the test proved nothing");
    }
}

/// A FIFO in the place of a table would block the read for good and a file
/// without end would fill the memory. Each is an error at once. A table
/// linked to `/dev/null` is one that is switched off: it holds nothing.
#[test]
fn only_a_regular_file_of_a_bounded_length_is_read_in_a_root() {
    use rustix::fs::{CWD, FileType, mknodat};
    let root = tempfile::tempdir().unwrap();
    let fifo = root.path().join("fifo");
    mknodat(CWD, &fifo, FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();
    let long = std::fs::File::create(root.path().join("long")).unwrap();
    long.set_len(MOST_IN_ROOT + 1).unwrap();
    let kind = |path: &str| {
        read_in_root(root.path(), Path::new(path))
            .unwrap_err()
            .kind()
    };
    assert_eq!(kind("/fifo"), io::ErrorKind::InvalidInput);
    assert_eq!(kind("/"), io::ErrorKind::InvalidInput);
    assert_eq!(kind("/long"), io::ErrorKind::FileTooLarge);

    let zero = read_in_root(Path::new("/"), Path::new("/dev/zero")).unwrap_err();
    assert_eq!(zero.kind(), io::ErrorKind::InvalidInput);
    let null = read_in_root(Path::new("/"), Path::new("/dev/null")).unwrap();
    assert!(null.is_empty());
}
