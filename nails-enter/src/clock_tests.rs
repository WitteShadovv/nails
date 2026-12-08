// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::fs::symlink;

/// A sysfs tree with the clock's device at `devices/PNP0B00:00`, bound to
/// the platform driver `rtc_cmos`, whose `module` link exists when
/// `module`: the device's directory.
fn tree(dir: &Path, module: bool) -> std::path::PathBuf {
    let driver = dir.join("bus/platform/drivers/rtc_cmos");
    std::fs::create_dir_all(&driver).unwrap();
    std::fs::create_dir_all(dir.join("module/rtc_cmos")).unwrap();
    if module {
        symlink("../../../../module/rtc_cmos", driver.join("module")).unwrap();
    }
    let device = dir.join("devices/PNP0B00:00");
    std::fs::create_dir_all(&device).unwrap();
    symlink("../../bus/platform/drivers/rtc_cmos", device.join("driver")).unwrap();
    device
}

#[test]
fn a_driver_that_is_a_module_is_named_by_its_module_link() {
    let dir = tempfile::tempdir().unwrap();
    let device = tree(dir.path(), true);
    // A module whose name differs from its driver's shows which one counts.
    std::fs::rename(dir.path().join("module/rtc_cmos"), dir.path().join("module/rtc_other"))
        .unwrap();
    let link = dir.path().join("bus/platform/drivers/rtc_cmos/module");
    std::fs::remove_file(&link).unwrap();
    symlink("../../../../module/rtc_other", &link).unwrap();
    assert_eq!(driver(&device).unwrap(), "rtc_other");
}

#[test]
fn a_built_in_driver_is_named_by_its_driver_link() {
    let dir = tempfile::tempdir().unwrap();
    let device = tree(dir.path(), false);
    assert_eq!(driver(&device).unwrap(), "rtc_cmos");
}

#[test]
fn a_module_entry_that_does_not_read_as_a_link_is_an_error_and_no_guess() {
    // The driver's module is unknown, so the driver's own name is not taken
    // in its place: only a missing link means a built-in driver.
    let dir = tempfile::tempdir().unwrap();
    let device = tree(dir.path(), false);
    std::fs::write(dir.path().join("bus/platform/drivers/rtc_cmos/module"), "").unwrap();
    let error = driver(&device).expect_err("no module name");
    assert_eq!(error.raw_os_error(), Some(libc::EINVAL), "{error}");
}

#[test]
fn a_device_with_no_driver_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let device = dir.path().join("devices/PNP0B00:00");
    std::fs::create_dir_all(&device).unwrap();
    let error = driver(&device).expect_err("no driver");
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    // A module link that cannot be read for another reason is an error too.
    std::fs::write(device.join("driver"), "not a directory").unwrap();
    assert!(driver(&device).is_err());
}

#[test]
fn a_node_that_is_no_clock_does_not_read() {
    let dir = tempfile::tempdir().unwrap();
    let error = read(&dir.path().join("rtc0")).expect_err("no node");
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    // A file has no clock's ioctl: the kernel's own error, not a time.
    let file = dir.path().join("file");
    std::fs::write(&file, "").unwrap();
    let error = read(&file).expect_err("no clock");
    assert_eq!(error.raw_os_error(), Some(libc::ENOTTY), "{error}");
}
