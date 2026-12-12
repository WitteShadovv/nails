// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The decoy's `/boot` as the entry reads it under lockdown, on real mounts
//! in a user and mount namespace (the kernel lane): on the root's file
//! system, as a file system of its own, and as a link. An automount point
//! is refused by its type (`kernel::is_automount`); a namespace of this kind
//! cannot make one.

use nails_core::test_path;
use nails_core::test_support::{Rerun, ScratchTmpfs};
use nails_enter::kernel::{open_boot, open_in, open_root};
use rustix::fs::OFlags;
use std::io::Read;
use std::os::fd::AsFd;
use std::path::Path;

const NAME: &str = "vmlinuz-6.12.57+deb13-amd64";

fn read(file: rustix::fd::OwnedFd) -> String {
    let mut text = String::new();
    std::fs::File::from(file).read_to_string(&mut text).expect("read");
    text
}

fn tmpfs_at(path: &Path) {
    nix::mount::mount(
        Some("tmpfs"),
        path,
        Some("tmpfs"),
        nix::mount::MsFlags::empty(),
        None::<&str>,
    )
    .expect("mount a tmpfs");
}

#[test]
fn boot_on_the_roots_file_system_is_read() {
    let _ = Rerun::new(test_path!(boot_on_the_roots_file_system_is_read)).in_user_mount_ns().run(
        || {
            let root = ScratchTmpfs::new("");
            let boot = root.mkdir("boot");
            std::fs::write(boot.join(NAME), "stock").expect("write");
            let view = open_root(root.path()).expect("open");
            let file = open_boot(view.as_fd(), NAME, OFlags::RDONLY).expect("open");
            assert_eq!(read(file), "stock");
        },
    );
}

#[test]
fn a_separate_boot_is_read_beneath_its_own_mount() {
    let _ = Rerun::new(test_path!(a_separate_boot_is_read_beneath_its_own_mount))
        .in_user_mount_ns()
        .run(|| {
            let root = ScratchTmpfs::new("");
            let boot = root.mkdir("boot");
            tmpfs_at(&boot);
            std::fs::write(boot.join(NAME), "separate").expect("write");
            let view = open_root(root.path()).expect("open");
            // The lookup every other read makes stays on the root's mount.
            let crossed = open_in(view.as_fd(), &format!("boot/{NAME}"), OFlags::RDONLY);
            assert_eq!(crossed.err().and_then(|e| e.raw_os_error()), Some(libc::EXDEV));
            let file = open_boot(view.as_fd(), NAME, OFlags::RDONLY).expect("open beneath");
            assert_eq!(read(file), "separate");
            // A mount below /boot is not crossed.
            let deeper = boot.join("efi");
            std::fs::create_dir(&deeper).expect("mkdir");
            tmpfs_at(&deeper);
            std::fs::write(deeper.join("x"), "x").expect("write");
            let below = open_boot(view.as_fd(), "efi/x", OFlags::RDONLY);
            assert_eq!(below.err().and_then(|e| e.raw_os_error()), Some(libc::EXDEV));
        });
}

#[test]
fn boot_as_a_link_is_not_followed() {
    let _ = Rerun::new(test_path!(boot_as_a_link_is_not_followed)).in_user_mount_ns().run(|| {
        let root = ScratchTmpfs::new("");
        let elsewhere = root.mkdir("elsewhere");
        std::fs::write(elsewhere.join(NAME), "elsewhere").expect("write");
        std::os::unix::fs::symlink("elsewhere", root.path().join("boot")).expect("symlink");
        let view = open_root(root.path()).expect("open");
        assert!(open_boot(view.as_fd(), NAME, OFlags::RDONLY).is_err());
    });
}
