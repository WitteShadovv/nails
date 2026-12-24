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
