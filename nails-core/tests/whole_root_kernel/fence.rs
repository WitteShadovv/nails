// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The write fence's own kernel calls on a filesystem a test may change: a
//! tmpfs in a user and mount namespace of the test's own. The fence makes a
//! filesystem read-only at its superblock through a mount a lookup reaches,
//! leaves that mount's own flags as they were, and the mount table then shows
//! the superblock read-only.

use nails_core::test_path;
use nails_core::test_support::{Rerun, ScratchTmpfs};
use nails_teardown::mountinfo::{read_mountinfo, top_mount_at};
use nails_teardown::whole_root::fence::{FenceKernel, Superblock};
use nails_teardown::whole_root::fence_kernel::KERNEL;

#[test]
fn the_fence_makes_a_filesystem_read_only_through_a_mount_it_reaches() {
    let _ = Rerun::new(test_path!(
        the_fence_makes_a_filesystem_read_only_through_a_mount_it_reaches
    ))
    .in_user_mount_ns()
    .run(|| {
        let fs = ScratchTmpfs::new("");
        std::fs::write(fs.path().join("before"), "decoy").unwrap();
        let mounts = read_mountinfo().unwrap();
        let mount = top_mount_at(&mounts, fs.path()).unwrap();
        let sb = Superblock {
            sb_dev: mount.dev.clone(),
            fstype: mount.fstype.clone(),
            device: None,
            read_write: true,
        };
        assert_eq!(KERNEL.superblock_read_only(&sb), Some(false));
        let scratch = tempfile::tempdir().unwrap();

        KERNEL.reconfigure(&sb, scratch.path()).unwrap();

        assert_eq!(KERNEL.superblock_read_only(&sb), Some(true));
        let error = std::fs::write(fs.path().join("after"), "session").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ReadOnlyFilesystem);
        assert_eq!(
            std::fs::read_to_string(fs.path().join("before")).unwrap(),
            "decoy"
        );
        // The mount's own flags are as they were: only the superblock changed.
        let after = read_mountinfo().unwrap();
        let again = top_mount_at(&after, fs.path()).unwrap();
        assert_eq!(again.mount_opts.split(',').next(), Some("rw"));
        // A superblock no mount shows, and with no device to mount for a
        // moment, is an error rather than a success.
        let unseen = Superblock {
            sb_dev: "0:9999".into(),
            fstype: "tmpfs".into(),
            device: None,
            read_write: true,
        };
        assert!(KERNEL.reconfigure(&unseen, scratch.path()).is_err());
    });
}

#[test]
fn a_filesystem_a_process_writes_to_stays_read_write_and_the_reason_names_it() {
    let _ = Rerun::new(test_path!(
        a_filesystem_a_process_writes_to_stays_read_write_and_the_reason_names_it
    ))
    .in_user_mount_ns()
    .run(|| {
        use std::io::Write;
        let fs = ScratchTmpfs::new("");
        let mut held = std::fs::File::create(fs.path().join("open-for-writing")).unwrap();
        held.write_all(b"decoy").unwrap();
        let mounts = read_mountinfo().unwrap();
        let mount = top_mount_at(&mounts, fs.path()).unwrap();
        let sb = Superblock {
            sb_dev: mount.dev.clone(),
            fstype: mount.fstype.clone(),
            device: None,
            read_write: true,
        };
        let scratch = tempfile::tempdir().unwrap();

        let error = KERNEL.reconfigure(&sb, scratch.path()).unwrap_err();

        // The kernel refuses a filesystem with a file open for writing, and
        // the reason names the process and the file, as the switch reports it.
        assert_eq!(error.kind(), std::io::ErrorKind::ResourceBusy, "{error}");
        let reason = error.to_string();
        assert!(reason.contains("(held: "), "{reason}");
        assert!(reason.contains("open-for-writing"), "{reason}");
        assert_eq!(KERNEL.superblock_read_only(&sb), Some(false));
        drop(held);
    });
}
