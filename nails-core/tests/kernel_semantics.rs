// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Real-kernel semantics the mocks cannot show, without root.
//!
//! Each test re-runs itself in a fresh, unprivileged user + mount namespace (see
//! `nails_core::test_support`), mounts real tmpfs and overlayfs there, and asks
//! the production code to read the result back from the kernel. Every mount is
//! private to the child and vanishes when it exits. A host without user
//! namespaces skips the tests with a message; `NAILS_REQUIRE_USERNS=1` (set in
//! CI and by `just kernel-tests`) turns that skip into a failure.
//!
//! The overlays here are mounted with the production option string. Directory
//! whiteouts and opaque directories need `trusted.*` xattrs, which a user
//! namespace cannot set, so those stay in the root-only `privileged_mounts`
//! suite and the VM tests.

// Tests look at their own temporary directories, never at the decoy.
#![allow(clippy::disallowed_methods)]
use nails_core::filesystem::{Filesystem, RealFilesystem, parse_overlay_opts, read_mountinfo};
use nails_core::test_path;
use nails_core::test_support::{Rerun, ScratchTmpfs};
use std::path::Path;
use std::time::{Duration, SystemTime};

/// The `mnt_id:` the kernel reports for an fd open on `path`.
fn fd_mount_id(file: &std::fs::File) -> i32 {
    use std::os::fd::AsRawFd;
    let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))
        .expect("read fdinfo");
    fdinfo
        .lines()
        .find_map(|l| l.strip_prefix("mnt_id:"))
        .and_then(|v| v.trim().parse().ok())
        .expect("fdinfo has a mnt_id line")
}

#[test]
fn live_overlay_mountinfo_round_trips_awkward_layer_paths() {
    let _ = Rerun::new(test_path!(
        live_overlay_mountinfo_round_trips_awkward_layer_paths
    ))
    .in_user_mount_ns()
    .run(|| {
        let scratch = ScratchTmpfs::new("");
        // Every character the overlay option parser or mountinfo escapes.
        let lower = scratch.mkdir("lower, with:colon");
        let upper = scratch.mkdir("upper\\dir");
        let work = scratch.mkdir("work dir");
        let target = scratch.mkdir("merged\tview");
        std::fs::write(lower.join("seed"), "from the lower").unwrap();

        let fs = RealFilesystem;
        nails_teardown::whole_root::nextroot::mount_overlay(&lower, &upper, &work, &target)
            .expect("mount the overlay");

        let entry = read_mountinfo()
            .unwrap()
            .into_iter()
            .find(|e| e.mount_point == target)
            .expect("the overlay is listed at its decoded mount point");
        assert_eq!(entry.fstype, "overlay");
        let opts = parse_overlay_opts(&entry.super_opts);
        assert_eq!(opts.lowerdir, vec![lower.clone()], "{}", entry.super_opts);
        assert_eq!(opts.upperdir.as_deref(), Some(upper.as_path()));
        assert_eq!(opts.workdir.as_deref(), Some(work.as_path()));
        assert_eq!(
            fs.get_filesystem_type(&target).unwrap().as_deref(),
            Some("overlay")
        );

        // An fd opened through the overlay carries exactly this mount id.
        let file = std::fs::File::open(target.join("seed")).unwrap();
        assert_eq!(fd_mount_id(&file), entry.mount_id);
        drop(file);

        nix::mount::umount(&target).expect("unmount the overlay");
        assert!(!fs.is_mounted(&target).unwrap());
    });
}

#[test]
fn live_overlay_pins_the_feature_options_off() {
    let _ = Rerun::new(test_path!(live_overlay_pins_the_feature_options_off))
        .in_user_mount_ns()
        .run(|| {
            let scratch = ScratchTmpfs::new("");
            let lower = scratch.mkdir("lower");
            let upper = scratch.mkdir("upper");
            let work = scratch.mkdir("work");
            let target = scratch.mkdir("merged");

            nails_teardown::whole_root::nextroot::mount_overlay(&lower, &upper, &work, &target)
                .expect("mount the overlay");

            let entry = read_mountinfo()
                .unwrap()
                .into_iter()
                .find(|e| e.mount_point == target)
                .expect("the overlay is listed");
            let opts = &entry.super_opts;
            // The kernel echoes a feature option only when it differs from its
            // own compiled default, so which of the three appears depends on
            // the kernel. `redirect_dir` is echoed here, which proves the
            // pinned string reached the kernel; whichever appear, the dangerous
            // on-states must never be among them, on any kernel's defaults
            // (Arch turns index/metacopy/redirect_dir on, where the off-states
            // would then be echoed instead).
            assert!(opts.contains("redirect_dir=nofollow"), "{opts}");
            assert!(!opts.contains("redirect_dir=follow"), "{opts}");
            assert!(!opts.contains("index=on"), "{opts}");
            assert!(!opts.contains("metacopy=on"), "{opts}");

            nix::mount::umount(&target).expect("unmount the overlay");
        });
}

#[test]
fn copy_tree_leaves_source_atimes_untouched_on_a_strictatime_fs() {
    let _ = Rerun::new(test_path!(
        copy_tree_leaves_source_atimes_untouched_on_a_strictatime_fs
    ))
    .in_user_mount_ns()
    .run(|| {
        // strictatime: every read updates atime, so the control below proves
        // the filesystem would record a plain read. On a noatime host fs the
        // in-crate unit test passes whether or not O_NOATIME is used.
        let scratch = ScratchTmpfs::strictatime();
        let src = scratch.mkdir("src");
        let dst = scratch.mkdir("dst");
        let file = src.join("secret.txt");
        std::fs::write(&file, "watch my atime").unwrap();
        std::fs::write(src.join("control.txt"), "read me plainly").unwrap();
        let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        for path in [&file, &src.join("control.txt")] {
            std::fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_times(std::fs::FileTimes::new().set_accessed(old))
                .unwrap();
        }
        set_dir_atime(&src, old);
        let atime = |p: &Path| std::fs::metadata(p).unwrap().accessed().unwrap();

        std::fs::read(src.join("control.txt")).unwrap();
        assert_ne!(
            atime(&src.join("control.txt")),
            old,
            "control: a plain read updates atime on this filesystem"
        );

        RealFilesystem.copy_tree(&src, &dst).expect("copy the tree");

        assert_eq!(atime(&file), old, "the copied file's atime is untouched");
        assert_eq!(atime(&src), old, "listing the source dir left its atime");
        assert_eq!(
            std::fs::read_to_string(dst.join("secret.txt")).unwrap(),
            "watch my atime"
        );
    });
}

#[test]
fn reading_the_fstab_in_a_root_leaves_its_atime_on_a_relatime_fs() {
    let _ = Rerun::new(test_path!(
        reading_the_fstab_in_a_root_leaves_its_atime_on_a_relatime_fs
    ))
    .in_user_mount_ns()
    .run(|| {
        // relatime, the kernel's default: a read updates an atime older than a
        // day, which the control below proves for this filesystem.
        let scratch = ScratchTmpfs::new("");
        let etc = scratch.mkdir("etc");
        let fstab = etc.join("fstab");
        let control = etc.join("control");
        std::fs::write(&fstab, "UUID=0a1b / ext4 defaults 0 1\n").unwrap();
        std::fs::write(&control, "read me plainly").unwrap();
        let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        for path in [&fstab, &control] {
            std::fs::File::open(path)
                .unwrap()
                .set_times(std::fs::FileTimes::new().set_accessed(old))
                .unwrap();
        }
        let atime = |p: &Path| std::fs::metadata(p).unwrap().accessed().unwrap();

        std::fs::read(&control).unwrap();
        assert_ne!(
            atime(&control),
            old,
            "control: a plain read updates atime on this filesystem"
        );

        let text = nails_teardown::whole_root::nextroot::read_in_root(
            scratch.path(),
            Path::new("/etc/fstab"),
        )
        .expect("read the fstab in the root");
        assert_eq!(text, b"UUID=0a1b / ext4 defaults 0 1\n");
        assert_eq!(atime(&fstab), old, "the fstab's atime is untouched");
    });
}

#[test]
fn deciding_the_decoy_s_own_units_leaves_the_atimes_of_their_directories() {
    let _ = Rerun::new(test_path!(
        deciding_the_decoy_s_own_units_leaves_the_atimes_of_their_directories
    ))
    .in_user_mount_ns()
    .run(|| {
        // `nails check` and the readiness report read the decoy root's own
        // unit directories. strictatime: every listing updates atime, which
        // the control below proves for this filesystem.
        use nails_core::session::{checks, mount_units};
        let decoy = ScratchTmpfs::strictatime();
        let run = ScratchTmpfs::new("");
        let units = decoy.mkdir("etc/systemd/system");
        let wants = decoy.mkdir("etc/systemd/system/local-fs.target.wants");
        let dropins = decoy.mkdir("etc/systemd/system/srv-native.mount.d");
        let control = decoy.mkdir("control");
        let unit = units.join("srv-native.mount");
        std::fs::write(
            &unit,
            "[Mount]\nWhat=/dev/disk/by-id/nails-test-no-such-disk\nWhere=/srv/native\nType=ext4\n",
        )
        .unwrap();
        let dropin = dropins.join("50-own.conf");
        std::fs::write(&dropin, "[Mount]\nOptions=noatime\n").unwrap();
        std::os::unix::fs::symlink("../srv-native.mount", wants.join("srv-native.mount")).unwrap();
        let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        for dir in [&units, &wants, &dropins, &control] {
            set_dir_atime(dir, old);
        }
        for file in [&unit, &dropin] {
            std::fs::File::open(file)
                .unwrap()
                .set_times(std::fs::FileTimes::new().set_accessed(old))
                .unwrap();
        }
        let atime = |p: &Path| std::fs::metadata(p).unwrap().accessed().unwrap();

        assert_eq!(std::fs::read_dir(&control).unwrap().count(), 0);
        assert_ne!(
            atime(&control),
            old,
            "control: a plain listing updates atime on this filesystem"
        );

        let dirs = mount_units::UnitDirs {
            root: decoy.path(),
            run: run.path(),
            guard: None,
        };
        let decisions = checks::decoy_units(dirs, &[], &[], Path::new("/mnt/data"));
        assert_eq!(decisions.len(), 1, "{decisions:?}");
        assert_eq!(decisions[0].masked_units(), ["srv-native.mount"]);
        for path in [&units, &wants, &dropins, &unit, &dropin] {
            assert_eq!(atime(path), old, "{} was stamped", path.display());
        }
    });
}

#[test]
fn the_mount_queries_answer_for_the_mount_a_lookup_reaches() {
    let _ = Rerun::new(test_path!(
        the_mount_queries_answer_for_the_mount_a_lookup_reaches
    ))
    .in_user_mount_ns()
    .run(|| {
        let scratch = ScratchTmpfs::new("");
        let a = scratch.path().canonicalize().unwrap().join("a");
        let x = a.join("x");
        std::fs::create_dir_all(&x).unwrap();
        let tmpfs = |source: &str, target: &Path, flags: nix::mount::MsFlags| {
            nix::mount::mount(Some(source), target, Some("tmpfs"), flags, Some("size=1M"))
                .expect("mount a tmpfs in the namespace");
        };
        let source = |path: &Path| {
            RealFilesystem
                .mount_source(path)
                .unwrap()
                .and_then(|source| source.device)
        };
        let fs = RealFilesystem;

        // A tmpfs at a/x, then one at a: the first is covered.
        tmpfs("first", &x, nix::mount::MsFlags::empty());
        tmpfs("second", &a, nix::mount::MsFlags::empty());
        assert!(
            !fs.is_mounted(&x).unwrap(),
            "the covered mount is not visible"
        );
        assert_eq!(fs.get_filesystem_type(&x).unwrap(), None);
        assert!(
            fs.mount_table()
                .unwrap()
                .iter()
                .any(|entry| entry.mount_point == x),
            "though the kernel still lists it"
        );
        assert_eq!(source(&a).as_deref(), Some("second"));

        // A read-only tmpfs stacked on a answers for a.
        tmpfs("third", &a, nix::mount::MsFlags::MS_RDONLY);
        assert_eq!(source(&a).as_deref(), Some("third"));
        assert!(fs.is_mount_read_only(&a).unwrap());
        assert!(fs.is_mounted(&a).unwrap());
    });
}

fn set_dir_atime(dir: &Path, when: SystemTime) {
    std::fs::File::open(dir)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_accessed(when))
        .unwrap();
}
