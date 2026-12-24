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

const DEBIAN: &str = "6.12.57+deb13-amd64 (debian-kernel@lists.debian.org) #1 SMP PREEMPT_DYNAMIC";

/// A volume laid out as Debian and Ubuntu lay out their kernels: images in
/// `boot/vmlinuz-<release>` behind the root's `vmlinuz` link, module trees
/// in `usr/lib/modules/<release>` behind the merged-usr `lib` link.
/// `trees` are (release, has modules.dep, image or none).
fn fhs(trees: &[(&str, bool, Option<Vec<u8>>)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    let root = dir.path();
    std::fs::create_dir_all(root.join("boot")).expect("mkdir");
    std::fs::create_dir_all(root.join("usr/lib/modules")).expect("mkdir");
    symlink("usr/lib", root.join("lib")).expect("symlink");
    std::fs::create_dir_all(root.join("usr/lib/systemd")).expect("mkdir");
    executable_file(&root.join("usr/lib/systemd/systemd"));
    for (release, dep, image) in trees {
        let tree = root.join("usr/lib/modules").join(release);
        std::fs::create_dir_all(&tree).expect("mkdir");
        if *dep {
            std::fs::write(tree.join("modules.dep"), "").expect("write");
        }
        if let Some(bytes) = image {
            std::fs::write(root.join(format!("boot/vmlinuz-{release}")), bytes).expect("write");
        }
    }
    dir
}

fn executable_file(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir");
    std::fs::write(path, "").expect("write");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn volume_kernel_of(dir: &Path, wanted: Option<&'static str>) -> Result<Kernel, Refusal> {
    started_by(dir, wanted).map(|(kernel, _)| kernel)
}

fn started_by(dir: &Path, wanted: Option<&'static str>) -> Result<(Kernel, String), Refusal> {
    let root = root_of(dir);
    within(move || volume_kernel(root.as_fd(), wanted))
}

/// A complete FHS release `release` in the volume at `dir`.
fn add_release(dir: &Path, release: &str, version: &str) {
    let tree = dir.join("usr/lib/modules").join(release);
    std::fs::create_dir_all(&tree).expect("mkdir");
    std::fs::write(tree.join("modules.dep"), "").expect("write");
    std::fs::create_dir_all(dir.join("boot")).expect("mkdir");
    std::fs::write(dir.join(format!("boot/vmlinuz-{release}")), image(version, 0x3c0))
        .expect("write");
}

#[test]
fn a_debian_volume_boots_its_kernel_from_boot() {
    let bytes = image(DEBIAN, 0x3c0);
    let dir = fhs(&[("6.12.57+deb13-amd64", true, Some(bytes.clone()))]);
    let kernel = volume_kernel_of(dir.path(), None).expect("the kernel");
    assert_eq!(kernel.release, "6.12.57+deb13-amd64");
    assert_eq!(kernel.modules, "usr/lib/modules/6.12.57+deb13-amd64");
    let mut copied = Vec::new();
    (&kernel.image).read_to_end(&mut copied).expect("read the copy");
    assert_eq!(copied, bytes);
}

#[test]
fn an_image_in_the_module_tree_comes_first() {
    let release = "6.12.57+deb13-amd64";
    let dir = fhs(&[(release, true, Some(b"not a kernel".to_vec()))]);
    let tree = dir.path().join("usr/lib/modules").join(release);
    std::fs::write(tree.join("vmlinuz"), image(DEBIAN, 0x3c0)).expect("write");
    assert_eq!(volume_kernel_of(dir.path(), None).expect("the kernel").release, release);
}

#[test]
fn the_newest_complete_release_is_taken() {
    let (old, new) = ("6.12.48+deb13-amd64", "6.12.57+deb13-amd64");
    let left = "6.12.99+deb13-amd64";
    let dir = fhs(&[
        (old, true, Some(image("6.12.48+deb13-amd64 #1", 0x3c0))),
        (new, true, Some(image(DEBIAN, 0x3c0))),
        // A tree a removed kernel left behind: modules without an image.
        (left, true, None),
        // An image whose tree lost its index.
        ("6.13.1+deb13-amd64", false, Some(image("6.13.1+deb13-amd64", 0x3c0))),
    ]);
    assert_eq!(volume_kernel_of(dir.path(), None).expect("the kernel").release, new);
    let asked = volume_kernel_of(dir.path(), Some("6.12.48+deb13-amd64")).expect("the kernel");
    assert_eq!(asked.release, old);
    let refused = volume_kernel_of(dir.path(), Some(left)).err().expect("refused");
    assert_eq!(refused.id, "kernel-release");
}

#[test]
fn releases_compare_by_their_numbers() {
    let mut list = [
        "6.8.0-155-generic",
        "6.8.0-47-generic",
        "6.10.1",
        "6.9.12",
        "6.8.0-1040-aws",
        "6.8.0-155-lowlatency",
        "6.12.9",
        "6.12",
    ];
    list.sort_by(|a, b| newer(a, b));
    let sorted = [
        "6.8.0-47-generic",
        "6.8.0-155-generic",
        "6.8.0-155-lowlatency",
        "6.8.0-1040-aws",
        "6.9.12",
        "6.10.1",
        "6.12",
        "6.12.9",
    ];
    assert_eq!(list, sorted);
    assert_eq!(newer("6.12", "6.12.9"), std::cmp::Ordering::Less, "a prefix comes first");
    assert_eq!(newer("6.12.9", "6.12"), std::cmp::Ordering::Greater);
    assert_eq!(newer("6.256", "6.255"), std::cmp::Ordering::Greater);
    assert_eq!(newer("6.010", "6.10"), "6.010".cmp("6.10"), "equal numbers fall back to bytes");
}

#[test]
fn release_order_is_total_for_any_length_of_number() {
    let long = "5".repeat(60);
    let mut names: Vec<String> = (0..200).map(|n| format!("6.{n}")).collect();
    names.extend([format!("6.{long}"), format!("6.0{long}"), format!("6.{long}9"), "6.9".into()]);
    names.sort_by(|a, b| newer(a, b));
    assert_eq!(names.last(), Some(&format!("6.{long}9")));
    for pair in names.windows(2) {
        assert_ne!(newer(&pair[0], &pair[1]), std::cmp::Ordering::Greater, "{pair:?}");
    }
}

#[test]
fn an_fhs_volume_without_a_kernel_is_refused() {
    let dir = fhs(&[("6.12.57+deb13-amd64", true, None)]);
    assert_eq!(volume_kernel_of(dir.path(), None).err().map(|r| r.id), Some("kernel-none"));
    let bad = fhs(&[("6.12.57+deb13-amd64", true, Some(image("6.12.58 #1", 0x3c0)))]);
    assert_eq!(volume_kernel_of(bad.path(), None).err().map(|r| r.id), Some("kernel-header"));
    let empty = tempfile::tempdir().expect("a directory");
    let refused = volume_kernel_of(empty.path(), None).err().expect("refused");
    assert_eq!(refused.id, "kernel-none");
    assert!(refused.text.contains("holds no system yet"), "{}", refused.text);
    // Under lockdown the volume is asked for the running kernel's modules.
    let refused = volume_fits(root_of(empty.path()).as_fd(), RUNNING).expect_err("refused");
    assert_eq!(refused.id, "kernel-none");
    assert!(refused.text.contains("holds no system yet"), "{}", refused.text);
    std::fs::create_dir_all(empty.path().join("usr/lib")).expect("a directory");
    std::fs::write(empty.path().join("usr/lib/modules"), "no directory").expect("write");
    let refused = volume_kernel_of(empty.path(), None).err().expect("refused");
    assert_eq!(refused.id, "kernel-unreadable");
}

#[test]
fn an_fhs_image_linked_out_of_the_volume_stays_inside_it() {
    let outside = tempfile::tempdir().expect("a directory");
    let elsewhere = outside.path().join("vmlinuz");
    std::fs::write(&elsewhere, image(DEBIAN, 0x3c0)).expect("write");
    let dir = fhs(&[("6.12.57+deb13-amd64", true, None)]);
    symlink(&elsewhere, dir.path().join("boot/vmlinuz-6.12.57+deb13-amd64")).expect("symlink");
    // Resolved inside the volume the link names no file, so no kernel is there.
    assert_eq!(volume_kernel_of(dir.path(), None).err().map(|r| r.id), Some("kernel-none"));
}

#[test]
fn a_nix_profile_wins_over_module_trees() {
    let dir = volume(&["6.12.58"], &image(VERSION, 0x3c0));
    std::fs::create_dir_all(dir.path().join("usr/lib/modules/6.18.3")).expect("mkdir");
    add_release(dir.path(), "6.18.3", "6.18.3 #1");
    executable_file(&dir.path().join("usr/lib/systemd/systemd"));
    let (kernel, init) = started_by(dir.path(), None).expect("the kernel");
    assert_eq!(kernel.release, "6.12.58");
    assert!(kernel.modules.starts_with(PROFILE));
    assert_eq!(init, PROFILE_INIT);
}

#[test]
fn a_broken_profile_is_refused_not_passed_over() {
    let unlink = |dir: &Path| std::fs::remove_file(dir.join(PROFILE)).expect("unlink");
    let dangling = volume(&["6.12.58"], &image(VERSION, 0x3c0));
    add_release(dangling.path(), "6.18.3", "6.18.3 #1");
    unlink(dangling.path());
    symlink("system-9-link", dangling.path().join(PROFILE)).expect("symlink");
    let looping = volume(&["6.12.58"], &image(VERSION, 0x3c0));
    add_release(looping.path(), "6.18.3", "6.18.3 #1");
    unlink(looping.path());
    symlink("system", looping.path().join(PROFILE)).expect("symlink");
    let file = volume(&["6.12.58"], &image(VERSION, 0x3c0));
    add_release(file.path(), "6.18.3", "6.18.3 #1");
    std::fs::remove_dir_all(file.path().join("nix")).expect("rm");
    std::fs::write(file.path().join("nix"), "").expect("write");
    for dir in [dangling, looping, file] {
        executable_file(&dir.path().join("usr/lib/systemd/systemd"));
        let refused = volume_kernel_of(dir.path(), None).err().expect("refused");
        assert_eq!(refused.id, "kernel-unreadable", "{}", refused.text);
    }
}

#[test]
fn an_fhs_volume_starts_only_systemd() {
    use std::os::unix::fs::PermissionsExt;
    let dir = fhs(&[("6.12.57+deb13-amd64", true, Some(image(DEBIAN, 0x3c0)))]);
    executable_file(&dir.path().join("usr/sbin/init"));
    let (_, init) = started_by(dir.path(), None).expect("the kernel");
    assert_eq!(init, "/usr/lib/systemd/systemd", "/sbin/init is never taken");
    let systemd = dir.path().join("usr/lib/systemd/systemd");
    std::fs::set_permissions(&systemd, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    assert_eq!(started_by(dir.path(), None).err().map(|r| r.id), Some("kernel-init"), "0644");
    // A sysvinit volume: an /sbin/init and no systemd.
    std::fs::remove_file(&systemd).expect("unlink");
    assert_eq!(started_by(dir.path(), None).err().map(|r| r.id), Some("kernel-init"), "sysvinit");
}

#[test]
fn a_fifo_as_the_image_is_refused_at_once() {
    let dir = fhs(&[("6.12.57+deb13-amd64", true, None)]);
    let tree = dir.path().join("usr/lib/modules/6.12.57+deb13-amd64");
    let mode = Mode::from_raw_mode(0o600);
    rustix::fs::mknodat(rustix::fs::CWD, tree.join("vmlinuz"), rustix::fs::FileType::Fifo, mode, 0)
        .expect("mkfifo");
    // Not a file, so not an image: the release has none.
    assert_eq!(volume_kernel_of(dir.path(), None).err().map(|r| r.id), Some("kernel-none"));
    let (done, loaded) = std::sync::mpsc::channel();
    let root = root_of(dir.path());
    let path = "usr/lib/modules/6.12.57+deb13-amd64/vmlinuz";
    std::thread::spawn(move || {
        done.send(load_checked(root.as_fd(), path, "x").err().map(|r| r.id))
    });
    let refused = loaded.recv_timeout(std::time::Duration::from_secs(10));
    assert_eq!(refused, Ok(Some("kernel-unreadable")));
}

#[test]
fn newer_releases_win_by_number_not_by_text() {
    let dir = fhs(&[]);
    add_release(dir.path(), "6.8.0-155-generic", "6.8.0-155-generic #1");
    add_release(dir.path(), "6.8.0-47-generic", "6.8.0-47-generic #1");
    assert_eq!(volume_kernel_of(dir.path(), None).expect("kernel").release, "6.8.0-155-generic");
}

const RUNNING: &str = "6.12.57+deb13-amd64";
const UTS_VERSION: &str = "#1 SMP PREEMPT_DYNAMIC Debian 6.12.57-1 (2025-11-05)";
const HEADER: &str = "6.12.57+deb13-amd64 (debian-kernel@lists.debian.org) #1 SMP PREEMPT_DYNAMIC Debian 6.12.57-1 (2025-11-05)";
const PROC: &str = "Linux version 6.12.57+deb13-amd64 (debian-kernel@lists.debian.org) (x86_64-linux-gnu-gcc-14 (Debian 14.2.0-19) 14.2.0, GNU ld (GNU Binutils for Debian) 2.44) #1 SMP PREEMPT_DYNAMIC Debian 6.12.57-1 (2025-11-05)\n";

fn decoy_of(dir: &Path, proc: &'static str) -> Result<Kernel, Refusal> {
    let root = root_of(dir);
    within(move || decoy_kernel(root.as_fd(), RUNNING, UTS_VERSION, proc))
}

#[test]
fn lockdown_decides_whose_kernel_boots() {
    assert_eq!(lockdown_on(None, true).ok(), Some(false));
    assert_eq!(lockdown_on(Some("[none] integrity confidentiality\n"), true).ok(), Some(false));
    assert_eq!(lockdown_on(Some("none [integrity] confidentiality\n"), true).ok(), Some(true));
    assert_eq!(lockdown_on(Some("none integrity [confidentiality]\n"), true).ok(), Some(true));
    for text in ["", "x", "none integrity", "[other]"] {
        let refused = lockdown_on(Some(text), true).err().map(|r| r.id);
        assert_eq!(refused, Some("kernel-lockdown"), "{text}");
    }
}

#[test]
fn no_lockdown_file_without_securityfs_tells_nothing() {
    assert_eq!(lockdown_on(None, false).err().map(|r| r.id), Some("kernel-lockdown"));
    // The file's text decides where there is one.
    assert_eq!(lockdown_on(Some("none [integrity] confidentiality"), false).ok(), Some(true));
}

#[test]
fn the_image_must_be_the_running_build() {
    assert!(same_build(HEADER, RUNNING, UTS_VERSION, PROC));
    let other_build = PROC.replace("#1 SMP", "#2 SMP");
    let other_host = PROC.replace("lists.debian.org", "example.org");
    let other_release = PROC.replace("6.12.57+deb13-amd64 (", "6.12.58+deb13-amd64 (");
    for proc in [other_build, other_host, other_release, String::new(), "Linux version".into()] {
        assert!(!same_build(HEADER, RUNNING, UTS_VERSION, &proc), "{proc}");
    }
    assert!(!same_build("6.12.57+deb13-amd64", RUNNING, UTS_VERSION, PROC), "no build");
    assert!(!same_build(HEADER, RUNNING, "#2 SMP", PROC), "another uname version");
    assert!(!same_build(HEADER, "6.12.57", UTS_VERSION, PROC), "a release prefix");
    // A version that starts inside the compiler text is not the version.
    let crafted = format!("{RUNNING} (debian-kernel@lists.debian.org) 2.44) {UTS_VERSION}");
    assert!(!same_build(&crafted, RUNNING, UTS_VERSION, PROC));
}

#[test]
fn the_running_kernel_is_read_from_boot_never_through_vmlinuz() {
    let dir = fhs(&[(RUNNING, true, Some(image(HEADER, 0x3c0)))]);
    // The root's link names another kernel: it must not be the one read.
    std::fs::write(dir.path().join("boot/vmlinuz-other"), image("9.9.9 #1", 0x3c0)).expect("write");
    symlink("boot/vmlinuz-other", dir.path().join("vmlinuz")).expect("symlink");
    let kernel = decoy_of(dir.path(), PROC).expect("the running kernel");
    assert_eq!(kernel.release, RUNNING);
    assert_eq!(kernel.modules, format!("usr/lib/modules/{RUNNING}"));
}

#[test]
fn a_running_kernel_of_another_build_or_without_modules_is_refused() {
    let dir = fhs(&[(RUNNING, true, Some(image(HEADER, 0x3c0)))]);
    let rebuilt: &'static str = Box::leak(PROC.replace("#1 SMP", "#2 SMP").into_boxed_str());
    assert_eq!(decoy_of(dir.path(), rebuilt).err().map(|r| r.id), Some("kernel-header"));
    let no_index = fhs(&[(RUNNING, false, Some(image(HEADER, 0x3c0)))]);
    assert_eq!(decoy_of(no_index.path(), PROC).err().map(|r| r.id), Some("kernel-none"));
    let no_image = fhs(&[(RUNNING, true, None)]);
    assert_eq!(decoy_of(no_image.path(), PROC).err().map(|r| r.id), Some("kernel-none"));
}

#[test]
fn the_image_in_the_tree_is_read_when_boot_has_none() {
    let dir = fhs(&[(RUNNING, true, None)]);
    let tree = dir.path().join("usr/lib/modules").join(RUNNING);
    std::fs::write(tree.join("vmlinuz"), image(HEADER, 0x3c0)).expect("write");
    assert_eq!(decoy_of(dir.path(), PROC).expect("the running kernel").release, RUNNING);
}

#[test]
fn boot_as_a_link_is_refused_not_followed() {
    let dir = fhs(&[(RUNNING, true, None)]);
    std::fs::remove_dir(dir.path().join("boot")).expect("rmdir");
    std::fs::create_dir(dir.path().join("elsewhere")).expect("mkdir");
    std::fs::write(dir.path().join(format!("elsewhere/vmlinuz-{RUNNING}")), image(HEADER, 0x3c0))
        .expect("write");
    symlink("elsewhere", dir.path().join("boot")).expect("symlink");
    assert_eq!(decoy_of(dir.path(), PROC).err().map(|r| r.id), Some("kernel-unreadable"));
}

#[test]
fn only_an_automount_point_is_refused_at_boot() {
    assert!(is_automount(0x0187));
    for f_type in [0xef53, 0x9123_683e, 0x5846_5342, 0x0102_1994, 0x4d44] {
        assert!(!is_automount(f_type), "{f_type:#x}");
    }
}

#[test]
fn under_lockdown_the_volume_must_fit_the_running_release() {
    let debian = fhs(&[(RUNNING, true, None)]);
    let fits = volume_fits(root_of(debian.path()).as_fd(), RUNNING);
    assert_eq!(fits.ok().as_deref(), Some(FHS_INIT));
    let older = fhs(&[("6.12.48+deb13-amd64", true, None)]);
    let refused = volume_fits(root_of(older.path()).as_fd(), RUNNING).expect_err("refused");
    assert_eq!(refused.id, "kernel-modules");
    assert!(refused.text.contains(RUNNING), "{}", refused.text);
    let no_init = fhs(&[(RUNNING, true, None)]);
    std::fs::remove_file(no_init.path().join("usr/lib/systemd/systemd")).expect("unlink");
    let refused = volume_fits(root_of(no_init.path()).as_fd(), RUNNING).err().map(|r| r.id);
    assert_eq!(refused, Some("kernel-init"));
}

#[test]
fn under_lockdown_a_nix_profile_must_be_of_the_running_release() {
    let nix = volume(&[RUNNING], &image(VERSION, 0x3c0));
    executable_file(&nix.path().join("nix/store/aaa-system/init"));
    let fits = volume_fits(root_of(nix.path()).as_fd(), RUNNING);
    assert_eq!(fits.ok().as_deref(), Some(PROFILE_INIT));
    let other = volume(&["6.12.58"], &image(VERSION, 0x3c0));
    executable_file(&other.path().join("nix/store/aaa-system/init"));
    let refused = volume_fits(root_of(other.path()).as_fd(), RUNNING).err().map(|r| r.id);
    assert_eq!(refused, Some("kernel-modules"));
    let dangling = volume(&[RUNNING], &image(VERSION, 0x3c0));
    std::fs::remove_file(dangling.path().join(PROFILE)).expect("unlink");
    symlink("system-9-link", dangling.path().join(PROFILE)).expect("symlink");
    let refused = volume_fits(root_of(dangling.path()).as_fd(), RUNNING).err().map(|r| r.id);
    assert_eq!(refused, Some("kernel-unreadable"));
    let no_init = volume(&[RUNNING], &image(VERSION, 0x3c0));
    let refused = volume_fits(root_of(no_init.path()).as_fd(), RUNNING).err().map(|r| r.id);
    assert_eq!(refused, Some("kernel-init"));
}
#[test]
fn the_volume_keeps_its_own_init_under_any_kernel() {
    let nix = volume(&["6.12.58"], &image(VERSION, 0x3c0));
    assert_eq!(volume_init(root_of(nix.path()).as_fd()).ok().as_deref(), Some(PROFILE_INIT));
    let debian = fhs(&[]);
    assert_eq!(volume_init(root_of(debian.path()).as_fd()).ok().as_deref(), Some(FHS_INIT));
    std::fs::remove_file(debian.path().join("usr/lib/systemd/systemd")).expect("unlink");
    let refused = volume_init(root_of(debian.path()).as_fd()).err().map(|r| r.id);
    assert_eq!(refused, Some("kernel-init"));
}

#[test]
fn nothing_outside_boot_is_read_through_it() {
    let dir = fhs(&[(RUNNING, true, None)]);
    std::fs::write(dir.path().join("etc-secret"), "x").expect("write");
    let root = root_of(dir.path());
    let out = open_boot(root.as_fd(), "../etc-secret", OFlags::RDONLY);
    assert_eq!(out.err().and_then(|e| e.raw_os_error()), Some(libc::EXDEV));
}

#[test]
fn a_fifo_as_the_running_image_is_refused_at_once() {
    let dir = fhs(&[(RUNNING, true, None)]);
    let fifo = dir.path().join(format!("boot/vmlinuz-{RUNNING}"));
    let mode = Mode::from_raw_mode(0o600);
    rustix::fs::mknodat(rustix::fs::CWD, &fifo, rustix::fs::FileType::Fifo, mode, 0)
        .expect("mkfifo");
    let root = root_of(dir.path());
    let (done, refused) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        done.send(decoy_kernel(root.as_fd(), RUNNING, UTS_VERSION, PROC).err().map(|r| r.id))
    });
    let refused = refused.recv_timeout(std::time::Duration::from_secs(10));
    assert_eq!(refused, Ok(Some("kernel-unreadable")));
}

#[test]
fn an_unreadable_image_in_the_tree_is_not_a_missing_one() {
    let dir = fhs(&[(RUNNING, true, None)]);
    let at = dir.path().join("usr/lib/modules").join(RUNNING).join("vmlinuz");
    symlink("vmlinuz", &at).expect("a link to itself");
    let refused = decoy_of(dir.path(), PROC).err().expect("refused");
    assert_eq!(refused.id, "kernel-unreadable", "{}", refused.text);
    assert!(refused.text.contains("running kernel"), "{}", refused.text);
}

const ARCH: &str = "7.3.8-arch1-1";
const ARCH_UTS: &str = "#1 SMP PREEMPT_DYNAMIC Fri, 04 Dec 2026 10:00:00 +0000";
const ARCH_HEADER: &str =
    "7.3.8-arch1-1 (linux@archlinux) #1 SMP PREEMPT_DYNAMIC Fri, 04 Dec 2026 10:00:00 +0000";
const ARCH_PROC: &str = "Linux version 7.3.8-arch1-1 (linux@archlinux) (gcc (GCC) 15.2.1, GNU ld (GNU Binutils) 2.45.1) #1 SMP PREEMPT_DYNAMIC Fri, 04 Dec 2026 10:00:00 +0000\n";

/// A volume laid out as Arch lays out its kernels: `boot/vmlinuz-linux`
/// and `boot/vmlinuz-linux-lts` named by package, never by release, the
/// package's own copy in `usr/lib/modules/<release>/vmlinuz`, and no
/// mkinitcpio or dracut configuration (nails-init is the RAM disk).
fn arch(boot: &[(&str, &str)], trees: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = fhs(&[]);
    for (name, header) in boot {
        std::fs::write(dir.path().join("boot").join(name), image(header, 0x3c0)).expect("write");
    }
    for (release, header) in trees {
        let tree = dir.path().join("usr/lib/modules").join(release);
        std::fs::create_dir_all(&tree).expect("mkdir");
        std::fs::write(tree.join("modules.dep"), "").expect("write");
        std::fs::write(tree.join("vmlinuz"), image(header, 0x3c0)).expect("write");
    }
    dir
}

/// Arch names its images by package: the volume's kernel is found by the
/// release its tree and its header name, not by a file name in `boot`, and
/// without an initrd generator's configuration.
#[test]
fn an_arch_volume_boots_the_image_its_release_names() {
    let lts = "6.12.60-1-lts";
    let lts_header = "6.12.60-1-lts (linux-lts@archlinux) #1 SMP PREEMPT_DYNAMIC";
    let dir = arch(
        &[("vmlinuz-linux", ARCH_HEADER), ("vmlinuz-linux-lts", lts_header)],
        &[(ARCH, ARCH_HEADER), (lts, lts_header)],
    );
    for etc in ["etc/mkinitcpio.conf", "etc/mkinitcpio.d", "etc/dracut.conf"] {
        assert!(!nails_sys::nomount::exists(&dir.path().join(etc)));
    }
    let (kernel, init) = started_by(dir.path(), None).expect("the kernel");
    assert_eq!((kernel.release.as_str(), init.as_str()), (ARCH, FHS_INIT));
    assert_eq!(kernel.modules, format!("usr/lib/modules/{ARCH}"));
    assert_eq!(volume_kernel_of(dir.path(), Some("6.12.60-1-lts")).expect("lts").release, lts);
    // The package copy must name its own release; a name in boot never
    // stands in for it.
    let wrong = arch(&[("vmlinuz-linux", ARCH_HEADER)], &[(ARCH, lts_header)]);
    assert_eq!(volume_kernel_of(wrong.path(), None).err().map(|r| r.id), Some("kernel-header"));
    let none = arch(&[("vmlinuz-linux", ARCH_HEADER)], &[]);
    assert_eq!(volume_kernel_of(none.path(), None).err().map(|r| r.id), Some("kernel-none"));
}

/// The decoy's running Arch kernel under lockdown is read from its tree,
/// the build matched by its header. After an upgrade without a reboot,
/// `boot/vmlinuz-linux` holds the new kernel and the running one's tree is
/// gone: that refuses, and the image in `boot` is never taken for it.
#[test]
fn the_running_arch_kernel_is_matched_by_its_header_not_by_name() {
    let decoy = |dir: &Path| {
        let root = root_of(dir);
        within(move || decoy_kernel(root.as_fd(), ARCH, ARCH_UTS, ARCH_PROC))
    };
    let dir = arch(&[("vmlinuz-linux", ARCH_HEADER)], &[(ARCH, ARCH_HEADER)]);
    let kernel = decoy(dir.path()).expect("the running kernel");
    assert_eq!(kernel.release, ARCH);
    let newer = "7.3.9-arch1-1 (linux@archlinux) #1 SMP PREEMPT_DYNAMIC";
    let upgraded = arch(&[("vmlinuz-linux", newer)], &[("7.3.9-arch1-1", newer)]);
    assert_eq!(decoy(upgraded.path()).err().map(|r| r.id), Some("kernel-none"));
    // The same release name, rebuilt: the header's build tells them apart.
    let rebuilt = ARCH_HEADER.replace("Fri, 04 Dec", "Sat, 05 Dec");
    let other = arch(&[("vmlinuz-linux", ARCH_HEADER)], &[(ARCH, rebuilt.as_str())]);
    assert_eq!(decoy(other.path()).err().map(|r| r.id), Some("kernel-header"));
}
