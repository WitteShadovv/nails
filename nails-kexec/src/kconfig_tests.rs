// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use nails_enter::kernel::open_root;
use std::os::fd::AsFd;
use std::path::Path;

const R: &str = "7.3.8-arch1-1";
const ON: &str =
    "CONFIG_SECURITY=y\nCONFIG_SECURITY_LOCKDOWN_LSM=y\nCONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y\n";
const OFF: &str = "CONFIG_SECURITY=y\n# CONFIG_SECURITY_LOCKDOWN_LSM is not set\n";

fn kernel() -> Kernel {
    let image = tempfile::tempfile().expect("a file");
    Kernel { image, release: R.into(), modules: format!("usr/lib/modules/{R}") }
}

fn put(dir: &Path, path: &str, text: &str) {
    let at = dir.join(path);
    std::fs::create_dir_all(at.parent().expect("a parent")).expect("mkdir");
    std::fs::write(at, text).expect("write");
}

fn checked(dir: &Path) -> Result<(), &'static str> {
    let root = open_root(dir).expect("the root");
    // Under a deadline: a FIFO must refuse at once, not hold the check.
    let (done, result) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(check(root.as_fd(), &kernel()).map_err(|r| r.id)));
    result.recv_timeout(std::time::Duration::from_secs(10)).expect("it ended in time")
}

/// Built in, and started: early, or listed in `CONFIG_LSM` (the hidden
/// command line carries no `lsm=` word).
#[test]
fn only_a_built_in_and_started_module_counts() {
    assert!(has_lockdown_lsm(ON));
    let listed = "CONFIG_SECURITY_LOCKDOWN_LSM=y\nCONFIG_LSM=\"landlock,lockdown,yama\"\n";
    assert!(has_lockdown_lsm(listed));
    assert!(has_lockdown_lsm(&listed.replace('\n', "\r\n")));
    for text in [
        OFF,
        "",
        "CONFIG_SECURITY_LOCKDOWN_LSM=y\n",
        "CONFIG_SECURITY_LOCKDOWN_LSM=y\nCONFIG_LSM=\"landlock,yama,bpf\"\n",
        "CONFIG_SECURITY_LOCKDOWN_LSM=y\nCONFIG_LSM=\"nolockdown\"\n",
        "CONFIG_SECURITY_LOCKDOWN_LSM=m\nCONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y\n",
        "CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y\n",
        "# CONFIG_SECURITY_LOCKDOWN_LSM=y\nCONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y\n",
    ] {
        assert!(!has_lockdown_lsm(text), "{text}");
    }
}

/// The first configuration found decides, for and against; a volume with
/// none passes (nails-init checks the mode in the session).
#[test]
fn the_first_configuration_decides_and_none_passes() {
    for path in config_paths(R) {
        let dir = tempfile::tempdir().expect("a directory");
        put(dir.path(), &path, ON);
        assert_eq!(checked(dir.path()), Ok(()), "{path}");
        let dir = tempfile::tempdir().expect("a directory");
        put(dir.path(), &path, OFF);
        assert_eq!(checked(dir.path()), Err("kernel-lockdown-lsm"), "{path}");
    }
    let dir = tempfile::tempdir().expect("a directory");
    put(dir.path(), &format!("usr/lib/modules/{R}/config"), OFF);
    put(dir.path(), &format!("boot/config-{R}"), ON);
    assert_eq!(checked(dir.path()), Err("kernel-lockdown-lsm"));
    let none = tempfile::tempdir().expect("a directory");
    assert_eq!(checked(none.path()), Ok(()));
}

/// A configuration that cannot be read is not an absent one; a FIFO
/// refuses at once instead of holding the entry.
#[test]
fn an_unreadable_configuration_refuses() {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(dir.path().join(format!("usr/lib/modules/{R}/config"))).expect("mkdir");
    put(dir.path(), &format!("boot/config-{R}"), ON);
    assert_eq!(checked(dir.path()), Err("kernel-lockdown-lsm"));
    let dir = tempfile::tempdir().expect("a directory");
    let at = dir.path().join(format!("boot/config-{R}"));
    std::fs::create_dir_all(at.parent().expect("a parent")).expect("mkdir");
    std::os::unix::fs::symlink(format!("config-{R}"), &at).expect("a link to itself");
    assert_eq!(checked(dir.path()), Err("kernel-lockdown-lsm"));
    let dir = tempfile::tempdir().expect("a directory");
    let at = dir.path().join(format!("boot/config-{R}"));
    std::fs::create_dir_all(at.parent().expect("a parent")).expect("mkdir");
    let mode = rustix::fs::Mode::from_raw_mode(0o600);
    rustix::fs::mknodat(rustix::fs::CWD, &at, rustix::fs::FileType::Fifo, mode, 0).expect("fifo");
    assert_eq!(checked(dir.path()), Err("kernel-lockdown-lsm"));
}

/// A system of `kernels`: each release, and its configuration's text.
fn system_of(kernels: &[(&str, Option<&str>)]) -> (tempfile::TempDir, std::fs::File) {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir(dir.path().join("boot")).expect("mkdir");
    for (release, config) in kernels {
        let tree = dir.path().join("usr/lib/modules").join(release);
        std::fs::create_dir_all(&tree).expect("mkdir");
        std::fs::write(tree.join("modules.dep"), "").expect("write");
        if let Some(config) = config {
            let path = dir.path().join(format!("boot/config-{release}"));
            std::fs::write(path, config).expect("write");
        }
    }
    let view = std::fs::File::open(dir.path()).expect("open");
    (dir, view)
}

#[test]
fn a_system_none_of_whose_kernels_can_lock_down_is_refused_before_the_copy() {
    use rustix::fd::AsFd;
    let good = "CONFIG_SECURITY_LOCKDOWN_LSM=y\nCONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y\n";
    let judged = |kernels: &[(&str, Option<&str>)]| {
        let (_dir, view) = system_of(kernels);
        before_copy(view.as_fd()).map_err(|refusal| refusal.id)
    };
    assert_eq!(judged(&[("6.1", Some("CONFIG_X=y\n"))]), Err("kernel-lockdown-lsm"));
    let both = [("6.1", Some("")), ("6.2", Some(""))];
    assert_eq!(judged(&both), Err("kernel-lockdown-lsm"));
    // One that can, one with no configuration, or no kernel at all: the check
    // of the finished copy decides.
    assert_eq!(judged(&[("6.1", Some("")), ("6.2", Some(good))]), Ok(()));
    assert_eq!(judged(&[("6.1", Some("")), ("6.2", None)]), Ok(()));
    assert_eq!(judged(&[]), Ok(()));
}

/// A FIFO in the place of a kernel's configuration on `/boot` holds nothing
/// up: the check of the finished copy decides.
#[test]
fn a_fifo_for_a_configuration_does_not_hold_the_check_before_the_copy() {
    let (dir, view) = system_of(&[("6.1", None)]);
    let paths = config_paths("6.1");
    let path = paths.iter().find(|path| path.starts_with("boot/")).expect("one on /boot");
    let fifo = dir.path().join(path);
    std::fs::create_dir_all(fifo.parent().expect("a parent")).expect("mkdir");
    let (kind, mode) = (rustix::fs::FileType::Fifo, rustix::fs::Mode::from_raw_mode(0o600));
    rustix::fs::mknodat(rustix::fs::CWD, &fifo, kind, mode, 0).expect("a FIFO");
    let (done, result) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(before_copy(view.as_fd()).map_err(|r| r.id)));
    let result = result.recv_timeout(std::time::Duration::from_secs(10));
    assert_eq!(result.expect("it ended in time"), Ok(()));
}
