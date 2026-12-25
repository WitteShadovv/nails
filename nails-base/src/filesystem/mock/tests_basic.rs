// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::MockFilesystem;
use super::PathKind;
use crate::filesystem::Filesystem;
use std::path::{Path, PathBuf};

#[test]
fn test_mock_filesystem_new_starts_empty() {
    let fs = MockFilesystem::new();
    assert!(fs.get_mounted_paths().is_empty());
}

#[test]
fn test_mock_filesystem_reset_clears_state() {
    let fs = MockFilesystem::new();
    fs.mock_set_mounted(Path::new("/home"), true);
    fs.reset();
    assert!(fs.get_mounted_paths().is_empty());
}

#[test]
fn test_mock_filesystem_clone_shares_state() {
    let fs1 = MockFilesystem::new();
    fs1.mock_set_mounted(Path::new("/home"), true);

    let fs2 = fs1.clone();
    assert!(fs2.is_mounted(Path::new("/home")).unwrap());

    fs2.mock_set_mounted(Path::new("/tmp"), true);
    assert!(fs1.is_mounted(Path::new("/tmp")).unwrap());
}

#[test]
fn test_mock_set_mounted_can_unmount() {
    let fs = MockFilesystem::new();
    let path = Path::new("/test/mount");

    fs.mock_set_mounted(path, true);
    assert!(fs.is_mounted(path).unwrap());

    fs.mock_set_mounted(path, false);
    assert!(!fs.is_mounted(path).unwrap());
}

#[test]
fn test_mock_set_swap_enabled_drives_classifier() {
    use crate::preflight::{SwapSeverity, classify_swap};

    let fs = MockFilesystem::new();
    // No /proc/swaps seeded: nothing is active.
    assert_eq!(classify_swap(&fs).severity, SwapSeverity::Pass);

    fs.mock_set_swap_enabled(true);
    assert_eq!(classify_swap(&fs).severity, SwapSeverity::Fail);

    fs.mock_set_swap_enabled(false);
    assert_eq!(classify_swap(&fs).severity, SwapSeverity::Pass);
}

#[test]
fn test_mock_filesystem_directory_operations() {
    let fs = MockFilesystem::new();
    let path = Path::new("/test/dir");

    fs.mock_set_path_exists("/test/dir", true);
    fs.mock_set_path_type("/test/dir", PathKind::Dir);

    assert!(fs.path_exists(path).unwrap());
    assert!(fs.is_directory(path).unwrap());
}

#[test]
fn test_mock_filesystem_file_permissions() {
    let fs = MockFilesystem::new();
    let path = Path::new("/test/file");

    fs.mock_set_path_exists("/test/file", true);
    fs.mock_set_readable("/test/file", true);
    fs.mock_set_writable("/test/file", true);

    assert!(fs.is_readable(path).unwrap());
    assert!(fs.is_writable(path).unwrap());
}

#[test]
fn test_write_user_file_new_file_gets_target_owner_and_mode() {
    let fs = MockFilesystem::new();
    let user = crate::TargetUser::for_test(1000, 100, "operator", "/home/operator", "/bin/bash");
    let path = Path::new("/home/operator/.bashrc");

    fs.write_user_file(path, "export X=1", &user, 0o644)
        .unwrap();

    assert_eq!(fs.get_written_content(path).as_deref(), Some("export X=1"));
    assert_eq!(fs.mock_get_owner(path), Some((1000, 100)));
    assert_eq!(fs.mock_get_permissions(path), Some(0o644));
}

#[test]
fn test_write_user_file_existing_file_keeps_owner_and_mode() {
    let fs = MockFilesystem::new();
    let first = crate::TargetUser::for_test(1000, 100, "operator", "/home/operator", "/bin/bash");
    let path = Path::new("/home/operator/.bashrc");

    // First write establishes owner 1000:100 and mode 0644.
    fs.write_user_file(path, "first", &first, 0o644).unwrap();

    // A later write by a different user with a different default must not change
    // the recorded owner or mode of the now-existing file.
    let second = crate::TargetUser::for_test(2000, 2000, "intruder", "/home/intruder", "/bin/sh");
    fs.write_user_file(path, "second", &second, 0o600).unwrap();

    assert_eq!(fs.get_written_content(path).as_deref(), Some("second"));
    assert_eq!(fs.mock_get_owner(path), Some((1000, 100)));
    assert_eq!(fs.mock_get_permissions(path), Some(0o644));
}

#[test]
fn test_write_user_file_creates_user_owned_parents() {
    let fs = MockFilesystem::new();
    let user = crate::TargetUser::for_test(1000, 100, "operator", "/home/operator", "/bin/bash");
    // /home/operator exists already; the autostart chain below it does not.
    fs.mock_set_path_exists("/home/operator", true);
    let path = Path::new("/home/operator/.config/autostart/nails-notify.desktop");

    fs.write_user_file(path, "[Desktop Entry]\n", &user, 0o644)
        .unwrap();

    // The directories NAILS created are owned by the operator, 0700.
    assert_eq!(
        fs.mock_get_owner(Path::new("/home/operator/.config")),
        Some((1000, 100))
    );
    assert_eq!(
        fs.mock_get_owner(Path::new("/home/operator/.config/autostart")),
        Some((1000, 100))
    );
    assert_eq!(
        fs.mock_get_permissions(Path::new("/home/operator/.config/autostart")),
        Some(0o700)
    );
    // The pre-existing home is left untouched.
    assert_eq!(fs.mock_get_owner(Path::new("/home/operator")), None);
    // The file itself is operator-owned with the requested mode.
    assert_eq!(fs.mock_get_owner(path), Some((1000, 100)));
    assert_eq!(fs.mock_get_permissions(path), Some(0o644));
}

#[test]
fn canonicalize_without_links_returns_the_path() {
    let fs = MockFilesystem::new();
    assert_eq!(
        fs.canonicalize(Path::new("/mnt/hv/state.json")).unwrap(),
        Path::new("/mnt/hv/state.json")
    );
}

#[test]
fn canonicalize_follows_recorded_links_in_any_component() {
    let fs = MockFilesystem::new();
    fs.create_symlink(Path::new("/media/veracrypt1"), Path::new("/mnt/hv"))
        .unwrap();
    fs.create_symlink(Path::new("/mnt/hv"), Path::new("/srv/link"))
        .unwrap();

    assert_eq!(
        fs.canonicalize(Path::new("/mnt/hv/logs")).unwrap(),
        Path::new("/media/veracrypt1/logs")
    );
    // A chain of links resolves to the final target.
    assert_eq!(
        fs.canonicalize(Path::new("/srv/link")).unwrap(),
        Path::new("/media/veracrypt1")
    );
}

#[test]
fn canonicalize_resolves_relative_link_targets_against_the_link_directory() {
    let fs = MockFilesystem::new();
    fs.create_symlink(Path::new("real"), Path::new("/media/alias"))
        .unwrap();

    assert_eq!(
        fs.canonicalize(Path::new("/media/alias/state.json"))
            .unwrap(),
        Path::new("/media/real/state.json")
    );
}

#[test]
fn read_link_gives_the_recorded_target_as_written() {
    let fs = MockFilesystem::new();
    fs.create_symlink(Path::new("../net/home"), Path::new("/home/bob"))
        .unwrap();

    assert_eq!(
        fs.read_link(Path::new("/home/bob")).unwrap(),
        Path::new("../net/home")
    );
    // What is no recorded link is no link to read, as for readlink(2).
    fs.mock_set_path_type("/home/alice", PathKind::Dir);
    for path in ["/home/alice", "/home/missing"] {
        let error = fs.read_link(Path::new(path)).unwrap_err();
        assert_eq!(
            error.io_kind(),
            Some(std::io::ErrorKind::InvalidInput),
            "{error}"
        );
    }
}

#[test]
fn canonicalize_refuses_a_link_loop() {
    let fs = MockFilesystem::new();
    fs.create_symlink(Path::new("/b"), Path::new("/a")).unwrap();
    fs.create_symlink(Path::new("/a"), Path::new("/b")).unwrap();

    assert!(fs.canonicalize(Path::new("/a/x")).is_err());
}

#[test]
fn a_whiteout_is_no_regular_file() {
    let fs = MockFilesystem::new();
    let file = Path::new("/upper/etc/sddm.conf");
    let link = Path::new("/upper/etc/link.conf");
    fs.mock_set_file_content("/upper/etc/sddm.conf", "[Autologin]\n");
    fs.create_symlink(file, link).unwrap();
    assert!(fs.is_regular_file(file).unwrap());
    assert!(fs.is_regular_file(link).unwrap());

    // `stat` finds the 0:0 character device a real upper holds, through a
    // link too.
    fs.mock_set_whiteout("/upper/etc/sddm.conf");
    assert!(fs.is_overlay_whiteout(file).unwrap());
    assert!(!fs.is_regular_file(file).unwrap());
    assert!(!fs.is_regular_file(link).unwrap());
}

#[test]
fn mock_filesystem_default_matches_new() {
    let fs = MockFilesystem::default();
    assert!(fs.get_mounted_paths().is_empty());
}

#[test]
fn mock_filesystem_is_shared_across_threads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<MockFilesystem>();

    let fs = MockFilesystem::new();
    let other = fs.clone();
    std::thread::spawn(move || other.mock_set_mounted(Path::new("/home"), true))
        .join()
        .unwrap();
    assert!(fs.is_mounted(Path::new("/home")).unwrap());
}

#[test]
fn mock_disk_usage_reports_the_seeded_sizes() {
    let fs = MockFilesystem::new();
    let path = Path::new("/mnt/hidden-volume");
    fs.mock_set_disk_usage(path, 4 << 30, 1 << 30);

    let usage = fs.disk_usage(path).unwrap();
    assert_eq!((usage.total, usage.available), (4 << 30, 1 << 30));
    assert_eq!(usage.used(), 3 << 30);
}

#[test]
fn mock_byte_read_answers_with_the_seeded_text() {
    // A file seeded as text reads as its text's bytes: a check that reads a
    // package database as bytes sees what a test seeded, and a missing file
    // is an error, not empty bytes.
    let fs = MockFilesystem::new();
    let status = "/var/lib/dpkg/status";
    fs.mock_add_file(status, "Package: cryptsetup\nVersion: 2:2.7.5-1\n");

    assert_eq!(
        fs.read_file_bytes(Path::new(status)).unwrap(),
        b"Package: cryptsetup\nVersion: 2:2.7.5-1\n"
    );
    assert!(fs.read_file_bytes(Path::new("/var/lib/missing")).is_err());
}

#[test]
fn mock_writable_and_readable_follow_the_seeds() {
    let fs = MockFilesystem::new();
    assert!(!fs.is_readable(Path::new("/untracked")).unwrap());
    fs.mock_set_writable("/mnt/hidden-volume", true);
    assert!(fs.is_writable(Path::new("/mnt/hidden-volume")).unwrap());
    fs.mock_set_writable("/mnt/hidden-volume", false);
    assert!(!fs.is_writable(Path::new("/mnt/hidden-volume")).unwrap());
}

#[test]
fn a_file_of_bytes_reads_as_bytes_and_in_ranges_but_not_as_text() {
    let fs = MockFilesystem::new();
    let path = "/usr/lib/sysimage/rpm/rpmdb.sqlite";
    fs.mock_set_file_bytes(path, &[0xff, 0, 1, 2]);
    assert_eq!(
        fs.read_file_bytes(Path::new(path)).unwrap(),
        [0xff, 0, 1, 2]
    );
    assert_eq!(fs.file_size(Path::new(path)).unwrap(), 4);
    assert!(fs.path_exists(Path::new(path)).unwrap());
    let start = |limit| fs.read_file_start(Path::new(path), limit).unwrap();
    assert_eq!(start(3), (vec![0xff, 0, 1], true));
    assert_eq!(start(4), (vec![0xff, 0, 1, 2], false));
    assert_eq!(fs.read_file_range(Path::new(path), 1, 2).unwrap(), [0, 1]);
    assert_eq!(fs.read_file_range(Path::new(path), 3, 9).unwrap(), [2]);
    assert!(
        fs.read_file_range(Path::new(path), u64::MAX, 1)
            .unwrap()
            .is_empty()
    );
    let error = fs.read_file_content(Path::new(path)).unwrap_err();
    assert!(
        error.to_string().contains("holds bytes, not text"),
        "{error}"
    );
}

#[test]
fn a_mount_root_is_what_the_test_says_and_unknown_otherwise() {
    let fs = MockFilesystem::new();
    use crate::filesystem::MountRoot;
    assert_eq!(
        fs.mount_root(Path::new("/var")).unwrap(),
        MountRoot::Entry(None)
    );
    fs.mock_set_mount_root("/var", true);
    fs.mock_set_mount_root("/var/lib", false);
    assert_eq!(
        fs.mount_root(Path::new("/var")).unwrap(),
        MountRoot::Entry(Some(true))
    );
    assert_eq!(
        fs.mount_root(Path::new("/var/lib")).unwrap(),
        MountRoot::Entry(Some(false))
    );
    fs.mock_set_mount_root_error("/var/lib/missing", std::io::ErrorKind::NotFound);
    let error = fs.mount_root(Path::new("/var/lib/missing")).unwrap_err();
    assert_eq!(error.io_kind(), Some(std::io::ErrorKind::NotFound));
    // A link is one whatever else is said of it, and an automount point is
    // one.
    fs.mock_set_path_type("/var/run", crate::PathKind::Symlink);
    fs.mock_set_mount_root("/var/run", true);
    assert_eq!(
        fs.mount_root(Path::new("/var/run")).unwrap(),
        MountRoot::Link
    );
    fs.mock_set_automount("/boot/efi");
    assert_eq!(
        fs.mount_root(Path::new("/boot/efi")).unwrap(),
        MountRoot::Automount
    );
}

#[test]
fn a_device_node_is_one_the_test_sets_or_a_whiteout() {
    let fs = MockFilesystem::new();
    assert!(!fs.is_device_node(Path::new("/srv/node")).unwrap());
    fs.mock_set_device_node("/srv/node");
    assert!(fs.is_device_node(Path::new("/srv/node")).unwrap());
    // A device node is no regular file, and a whiteout is the character
    // device it is.
    assert!(!fs.is_regular_file(Path::new("/srv/node")).unwrap());
    fs.mock_set_whiteout("/upper/gone");
    assert!(fs.is_device_node(Path::new("/upper/gone")).unwrap());
    // A link is none, and a lookup that fails for mount_root fails here.
    fs.create_symlink(Path::new("/srv/node"), Path::new("/srv/link"))
        .unwrap();
    assert!(!fs.is_device_node(Path::new("/srv/link")).unwrap());
    fs.mock_set_mount_root_error("/srv/missing", std::io::ErrorKind::NotFound);
    let error = fs.is_device_node(Path::new("/srv/missing")).unwrap_err();
    assert_eq!(error.io_kind(), Some(std::io::ErrorKind::NotFound));
}

#[test]
fn inode_reports_a_set_inode_an_error_or_a_distinct_default() {
    let fs = MockFilesystem::new();
    let file = Path::new("/a/file");
    let other = Path::new("/a/other");
    assert_eq!(fs.inode(file).unwrap(), None, "nothing is there");

    fs.mock_set_path_type("/a/file", PathKind::File);
    fs.mock_set_path_type("/a/other", PathKind::File);
    let first = fs.inode(file).unwrap().expect("a path that exists has one");
    assert_eq!(fs.inode(file).unwrap(), Some(first), "stable");
    assert_ne!(fs.inode(other).unwrap(), Some(first), "distinct per path");

    fs.mock_set_inode(other, first);
    assert_eq!(fs.inode(other).unwrap(), Some(first));

    fs.mock_set_inode_error(file, std::io::ErrorKind::PermissionDenied);
    assert_eq!(
        fs.inode(file).unwrap_err().io_kind(),
        Some(std::io::ErrorKind::PermissionDenied)
    );
}

#[test]
fn a_file_of_a_root_is_read_and_placed_below_it_without_links() {
    // The mock records no links inside a root: a path of the root is the
    // same path below it.
    let fs = MockFilesystem::new();
    let root = Path::new("/mnt/decoy");
    fs.mock_add_file("/mnt/decoy/etc/fstab", "UUID=1 / ext4 defaults 0 1\n");
    assert_eq!(
        fs.read_file_in_root(root, Path::new("/etc/fstab")).unwrap(),
        "UUID=1 / ext4 defaults 0 1\n"
    );
    assert!(
        fs.read_file_in_root(root, Path::new("/etc/passwd"))
            .is_err()
    );
    assert_eq!(
        fs.resolve_in_root(root, Path::new("/home/alice")),
        Some(PathBuf::from("/home/alice"))
    );
}

#[test]
fn change_time_is_what_a_test_set_and_the_epoch_otherwise() {
    use std::time::{Duration, UNIX_EPOCH};

    let fs = MockFilesystem::new();
    let apt = Path::new("/etc/apt");
    assert_eq!(fs.change_time(apt).unwrap(), UNIX_EPOCH);
    let at = UNIX_EPOCH + Duration::from_secs(2_000_000_000);
    fs.mock_set_change_time("/etc/apt", at);
    assert_eq!(fs.change_time(apt).unwrap(), at);
    assert_eq!(
        fs.change_time(Path::new("/etc/apt/apt.conf")).unwrap(),
        UNIX_EPOCH
    );
    fs.reset();
    assert_eq!(fs.change_time(apt).unwrap(), UNIX_EPOCH);
}

#[test]
fn a_record_lock_holder_is_what_a_test_set_and_none_for_a_plain_file() {
    use std::io::ErrorKind;

    let fs = MockFilesystem::new();
    let lock = Path::new("/run/unattended-upgrades.lock");
    let kind = |path: &Path| fs.record_lock_holder(path).unwrap_err().io_kind();
    assert_eq!(kind(lock), Some(ErrorKind::NotFound));
    fs.mock_add_file("/run/unattended-upgrades.lock", "");
    assert_eq!(fs.record_lock_holder(lock).unwrap(), None);
    fs.mock_set_record_lock_holder(lock, Some(812));
    assert_eq!(fs.record_lock_holder(lock).unwrap(), Some(812));
    fs.mock_set_record_lock_error(lock, ErrorKind::PermissionDenied);
    assert_eq!(kind(lock), Some(ErrorKind::PermissionDenied));
    // A directory, and a link, which the query does not follow.
    fs.mock_set_path_type("/run", PathKind::Dir);
    assert_eq!(kind(Path::new("/run")), Some(ErrorKind::InvalidInput));
    fs.create_symlink(lock, Path::new("/run/link")).unwrap();
    assert_eq!(kind(Path::new("/run/link")), Some(ErrorKind::InvalidInput));
    fs.reset();
    assert_eq!(kind(lock), Some(ErrorKind::NotFound));
}
