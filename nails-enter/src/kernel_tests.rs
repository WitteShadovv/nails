// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::tests_deadline::within;
use std::io::Read;
use std::os::fd::AsFd;
use std::os::unix::fs::symlink;
use std::path::Path;

const VERSION: &str = "6.12.58 (nixbld@localhost) (gcc 14.3.0) #1-NixOS SMP PREEMPT_DYNAMIC";

/// An x86 boot image whose header points at `version`, `pointer` bytes
/// past 0x200.
fn image(version: &str, pointer: u16) -> Vec<u8> {
    let mut bytes = vec![0u8; 0x200 + usize::from(pointer) + version.len() + 64];
    bytes[0x202..0x206].copy_from_slice(b"HdrS");
    bytes[0x20e..0x210].copy_from_slice(&pointer.to_le_bytes());
    let at = 0x200 + usize::from(pointer);
    bytes[at..at + version.len()].copy_from_slice(version.as_bytes());
    bytes
}

/// A volume with a system profile as a Nix store lays it out: absolute
/// links from the profile into the store, one module tree per release.
fn volume(releases: &[&str], kernel: &[u8]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    let root = dir.path();
    let mkdir = |path: &str| std::fs::create_dir_all(root.join(path)).expect("mkdir");
    mkdir("nix/var/nix/profiles");
    mkdir("nix/store/aaa-system");
    mkdir("nix/store/bbb-linux");
    mkdir("nix/store/ccc-modules/lib/modules");
    for release in releases {
        mkdir(&format!("nix/store/ccc-modules/lib/modules/{release}"));
    }
    std::fs::write(root.join("nix/store/bbb-linux/bzImage"), kernel).expect("write");
    let link = |target: &str, at: &str| symlink(target, root.join(at)).expect("symlink");
    link("system-1-link", "nix/var/nix/profiles/system");
    link("/nix/store/aaa-system", "nix/var/nix/profiles/system-1-link");
    link("/nix/store/bbb-linux/bzImage", "nix/store/aaa-system/kernel");
    link("/nix/store/ccc-modules", "nix/store/aaa-system/kernel-modules");
    dir
}

fn root_of(dir: &Path) -> OwnedFd {
    open_root(dir).expect("open the volume's root")
}

/// The kernel of the volume at `dir`, with the release `wanted`, read
/// under a deadline.
fn kernel_of(dir: &Path, wanted: Option<&'static str>) -> Result<Kernel, Refusal> {
    let root = root_of(dir);
    within(move || profile_kernel(root.as_fd(), wanted))
}

#[test]
fn the_profiles_kernel_is_found_inside_the_volume() {
    let bytes = image(VERSION, 0x3c0);
    let dir = volume(&["6.12.58"], &bytes);
    let kernel = kernel_of(dir.path(), None).expect("the kernel");
    assert_eq!(kernel.release, "6.12.58");
    assert_eq!(kernel.modules, "nix/var/nix/profiles/system/kernel-modules/lib/modules/6.12.58");
    let mut copied = Vec::new();
    (&kernel.image).read_to_end(&mut copied).expect("read the copy");
    assert_eq!(copied, bytes);
    assert!(kernel.image.set_len(1).is_err(), "the copy is sealed");
}

#[test]
fn the_release_asked_for_must_be_the_volumes() {
    let dir = volume(&["6.12.58"], &image(VERSION, 0x3c0));
    assert!(kernel_of(dir.path(), Some("6.12.58")).is_ok());
    let refused = kernel_of(dir.path(), Some("6.12.59")).err().expect("refused");
    assert_eq!(refused.id, "kernel-release");
}

#[test]
fn one_module_tree_is_needed() {
    for releases in [&[][..], &["6.12.58", "6.18.3"][..]] {
        let dir = volume(releases, &image(VERSION, 0x3c0));
        let refused = kernel_of(dir.path(), None).err().expect("refused");
        assert_eq!(refused.id, "kernel-modules", "{releases:?}");
    }
}

#[test]
fn an_image_of_another_release_or_none_is_refused() {
    let other = "6.18.3 (nixbld@localhost) #1 SMP";
    let mut no_magic = image(VERSION, 0x3c0);
    no_magic[0x202] = b'X';
    for bytes in [image(other, 0x3c0), no_magic, image(VERSION, 0), b"HdrS".to_vec(), Vec::new()] {
        let dir = volume(&["6.12.58"], &bytes);
        let refused = kernel_of(dir.path(), None).err().expect("refused");
        assert_eq!(refused.id, "kernel-header");
    }
}

#[test]
fn a_link_out_of_the_volume_resolves_inside_it() {
    let outside = tempfile::tempdir().expect("a directory");
    let elsewhere = outside.path().join("bzImage");
    std::fs::write(&elsewhere, image(VERSION, 0x3c0)).expect("write");
    let dir = volume(&["6.12.58"], &image(VERSION, 0x3c0));
    let kernel = dir.path().join("nix/store/aaa-system/kernel");
    std::fs::remove_file(&kernel).expect("unlink");
    symlink(&elsewhere, &kernel).expect("symlink");
    let refused = kernel_of(dir.path(), None).err().expect("refused");
    assert_eq!(refused.id, "kernel-unreadable");
    std::fs::remove_file(&kernel).expect("unlink");
    symlink("../../../../../../../../../../bbb-linux/bzImage", &kernel).expect("symlink");
    let refused = kernel_of(dir.path(), None).err().expect("refused");
    assert_eq!(refused.id, "kernel-unreadable", "`..` stops at the volume's root");
}

#[test]
fn the_header_names_its_release() {
    assert_eq!(release_of(&image(VERSION, 0x3c0)).as_deref(), Some("6.12.58"));
    assert_eq!(release_of(&image("7.2.1", 0xfff0)).as_deref(), Some("7.2.1"));
    assert_eq!(release_of(&image(VERSION, 0)), None);
    assert_eq!(release_of(&image("", 0x3c0)), None);
    let mut cut = image(VERSION, 0x3c0);
    cut.truncate(0x20f);
    assert_eq!(release_of(&cut), None);
    let mut unterminated = image(VERSION, 0x3c0);
    unterminated.truncate(0x200 + 0x3c0 + 3);
    assert_eq!(release_of(&unterminated).as_deref(), Some("6.1"));
}

#[test]
fn only_a_decoy_without_lockdown_passes() {
    assert_eq!(lockdown_mode("[none] integrity confidentiality\n"), Some("none"));
    assert_eq!(lockdown_mode("none [integrity] confidentiality\n"), Some("integrity"));
    assert!(check_lockdown(None).is_ok());
    assert!(check_lockdown(Some("[none] integrity confidentiality\n")).is_ok());
    for text in ["none [integrity] confidentiality", "none integrity [confidentiality]", "", "x"] {
        assert_eq!(check_lockdown(Some(text)).err().map(|r| r.id), Some("kernel-lockdown"));
    }
}

#[test]
fn names_list_a_directory_inside_the_volume() {
    let dir = volume(&["6.12.58", "6.18.3"], &image(VERSION, 0x3c0));
    let root = root_of(dir.path());
    let names = names_in(root.as_fd(), "nix/var/nix/profiles/system/kernel-modules/lib/modules");
    assert_eq!(names.expect("listed"), ["6.12.58", "6.18.3"]);
}

#[test]
fn a_version_string_as_far_as_the_header_can_point_is_read() {
    let dir = volume(&["6.12.58"], &image(VERSION, 0xfff0));
    let kernel = kernel_of(dir.path(), None).expect("the kernel");
    assert_eq!(kernel.release, "6.12.58");
}

#[test]
fn a_file_opened_inside_the_volume_closes_on_exec() {
    let dir = volume(&["6.12.58"], &image(VERSION, 0x3c0));
    let root = root_of(dir.path());
    for flags in [OFlags::RDONLY, OFlags::RDONLY | OFlags::CLOEXEC] {
        let file = open_in(root.as_fd(), "nix/var/nix/profiles/system/kernel", flags);
        let flags_now = rustix::io::fcntl_getfd(file.expect("open")).expect("its flags");
        assert!(flags_now.contains(rustix::io::FdFlags::CLOEXEC), "{flags:?}");
    }
}

#[test]
fn a_fifo_where_a_directory_belongs_fails_at_once() {
    // Opened as anything but a directory, a FIFO would wait for a writer.
    let dir = volume(&[], &[]);
    let (fifo, mode) = (dir.path().join("fifo"), Mode::from_raw_mode(0o600));
    rustix::fs::mknodat(rustix::fs::CWD, fifo, rustix::fs::FileType::Fifo, mode, 0)
        .expect("mkfifo");
    let root = root_of(dir.path());
    let (done, listed) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(names_in(root.as_fd(), "fifo").is_err()));
    let refused = listed.recv_timeout(std::time::Duration::from_secs(10));
    assert_eq!(refused, Ok(true), "the listing ends with an error");
}

#[test]
fn the_volumes_root_is_a_directory_closed_on_exec() {
    let dir = volume(&[], &[]);
    let root = root_of(dir.path());
    let flags = rustix::io::fcntl_getfd(&root).expect("its flags");
    assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
    let file = dir.path().join("nix/store/bbb-linux/bzImage");
    assert_eq!(open_root(&file).err().and_then(|e| e.raw_os_error()), Some(libc::ENOTDIR));
}
