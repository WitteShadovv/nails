// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The decoy's `/boot` as the entry reads it under lockdown, on real mounts
//! in a user and mount namespace (the kernel lane): on the root's file
//! system, as a file system of its own, and as a link. An automount point
//! needs real root, so that one test is `#[ignore]`d and runs in the
//! privileged-mounts job: an idle direct autofs at `boot` must be refused
//! without a single request reaching its daemon's pipe.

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

/// Root only (the privileged-mounts job, in a private mount namespace).
#[test]
#[ignore = "needs root: mounts a real autofs"]
fn an_idle_automount_at_boot_is_refused_and_never_fired() {
    use std::io::ErrorKind;
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    let root = tempfile::tempdir().expect("a directory");
    let boot = root.path().join("boot");
    std::fs::create_dir(&boot).expect("mkdir");
    // The automount daemon: a process group of its own, so that this test's
    // lookups are not the daemon's and would post a request to its pipe.
    let mut daemon = std::process::Command::new("sleep")
        .arg("600")
        .process_group(0)
        .spawn()
        .expect("start the stand-in daemon");
    let (reader, writer) = std::io::pipe().expect("a pipe");
    let options =
        format!("fd={},pgrp={},minproto=5,maxproto=5,direct", writer.as_raw_fd(), daemon.id());
    nix::mount::mount(
        Some("nails-test"),
        &boot,
        Some("autofs"),
        nix::mount::MsFlags::empty(),
        Some(options.as_str()),
    )
    .expect("mount an autofs at boot");
    let view = open_root(root.path()).expect("open");
    let (done, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let opened = open_boot(view.as_fd(), NAME, OFlags::RDONLY);
        done.send(opened.err().map(|e| e.to_string())).expect("send");
    });
    // A lookup that fired the automount would wait for the daemon forever.
    let refused = answer.recv_timeout(std::time::Duration::from_secs(10));
    let empty = {
        let flags = rustix::fs::fcntl_getfl(&reader).expect("flags");
        rustix::fs::fcntl_setfl(&reader, flags | OFlags::NONBLOCK).expect("non-blocking");
        let mut byte = [0u8; 1];
        matches!((&reader).read(&mut byte), Err(e) if e.kind() == ErrorKind::WouldBlock)
    };
    let _ = nix::mount::umount2(&boot, nix::mount::MntFlags::MNT_DETACH);
    let _ = daemon.kill();
    let _ = daemon.wait();
    drop(writer);
    let refused = refused.expect("open_boot returned at once");
    assert!(refused.as_deref().is_some_and(|text| text.contains("automount")), "{refused:?}");
    assert!(empty, "no request reached the daemon's pipe");
}

/// Root only: the clone's walk refuses an idle automount point copied
/// alone (`/opt`) or nested in a tree (`/usr/share/x`) without firing it.
#[test]
#[ignore = "needs root: mounts a real autofs"]
fn the_clones_walk_refuses_an_idle_automount_without_firing_it() {
    use nails_kexec::clone::{Plan, walk};
    use std::io::ErrorKind;
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    for at in ["opt", "usr/share/x"] {
        let root = tempfile::tempdir().expect("a directory");
        for dir in ["usr/share/x", "usr/bin", "opt"] {
            std::fs::create_dir_all(root.path().join(dir)).expect("mkdir");
        }
        let point = root.path().join(at);
        let mut daemon = std::process::Command::new("sleep")
            .arg("600")
            .process_group(0)
            .spawn()
            .expect("start the stand-in daemon");
        let (reader, writer) = std::io::pipe().expect("a pipe");
        let options =
            format!("fd={},pgrp={},minproto=5,maxproto=5,direct", writer.as_raw_fd(), daemon.id());
        nix::mount::mount(
            Some("nails-test"),
            &point,
            Some("autofs"),
            nix::mount::MsFlags::empty(),
            Some(options.as_str()),
        )
        .expect("mount an autofs");
        let plan = Plan { trees: vec!["usr".into()], alone: vec!["opt".into()] };
        let from = root.path().to_path_buf();
        let (done, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            done.send(walk(&from, &plan).err().map(|e| e.to_string())).expect("send")
        });
        let refused = answer.recv_timeout(std::time::Duration::from_secs(10));
        let empty = {
            let flags = rustix::fs::fcntl_getfl(&reader).expect("flags");
            rustix::fs::fcntl_setfl(&reader, flags | OFlags::NONBLOCK).expect("non-blocking");
            let mut byte = [0u8; 1];
            matches!((&reader).read(&mut byte), Err(e) if e.kind() == ErrorKind::WouldBlock)
        };
        let _ = nix::mount::umount2(&point, nix::mount::MntFlags::MNT_DETACH);
        let _ = daemon.kill();
        let _ = daemon.wait();
        drop(writer);
        let refused = refused.expect("the walk returned at once");
        assert!(refused.as_deref().is_some_and(|t| t.contains("automount")), "{at}: {refused:?}");
        assert!(empty, "{at}: no request reached the daemon's pipe");
    }
}

/// Root only: an idle automount point on the way to a package manager's
/// lock file (`/var/lib/pacman`) refuses the busy check without firing it.
#[test]
#[ignore = "needs root: mounts a real autofs"]
fn the_busy_check_refuses_an_idle_automount_on_the_way_without_firing_it() {
    use nails_kexec::clone::check_idle;
    use std::io::ErrorKind;
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    let root = tempfile::tempdir().expect("a directory");
    let point = root.path().join("var/lib/pacman");
    std::fs::create_dir_all(&point).expect("mkdir");
    let mut daemon = std::process::Command::new("sleep")
        .arg("600")
        .process_group(0)
        .spawn()
        .expect("start the stand-in daemon");
    let (reader, writer) = std::io::pipe().expect("a pipe");
    let options =
        format!("fd={},pgrp={},minproto=5,maxproto=5,direct", writer.as_raw_fd(), daemon.id());
    nix::mount::mount(
        Some("nails-test"),
        &point,
        Some("autofs"),
        nix::mount::MsFlags::empty(),
        Some(options.as_str()),
    )
    .expect("mount an autofs");
    let from = root.path().to_path_buf();
    let (done, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(check_idle(&from).err()).expect("send"));
    let refused = answer.recv_timeout(std::time::Duration::from_secs(10));
    let empty = {
        let flags = rustix::fs::fcntl_getfl(&reader).expect("flags");
        rustix::fs::fcntl_setfl(&reader, flags | OFlags::NONBLOCK).expect("non-blocking");
        let mut byte = [0u8; 1];
        matches!((&reader).read(&mut byte), Err(e) if e.kind() == ErrorKind::WouldBlock)
    };
    let _ = nix::mount::umount2(&point, nix::mount::MntFlags::MNT_DETACH);
    let _ = daemon.kill();
    let _ = daemon.wait();
    drop(writer);
    let refused = refused.expect("the busy check returned at once").expect("refused");
    assert_eq!(refused.id, "clone-source");
    assert!(refused.text.contains("/var/lib/pacman is an idle automount point"), "{refused}");
    assert!(empty, "no request reached the daemon's pipe");
}
