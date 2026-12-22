// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What [`Real`] does that needs no privilege and changes nothing: each call
//! names a path that does not exist, so the kernel refuses it and the refusal
//! must reach the caller. What succeeds runs in the VM tests.

use super::*;

#[test]
fn a_call_the_kernel_refuses_is_an_error() {
    let missing = Path::new("/nonexistent/nails");
    let mounted = REAL.mount("tmpfs", missing, "tmpfs", MountFlags::empty(), "");
    assert!(mounted.is_err());
    assert!(REAL.move_mount(missing, missing).is_err());
    assert!(REAL.load_module(missing, "").is_err());
    let dev = DevNum::from_raw(0);
    assert!(REAL.node(missing, "node", true, dev).is_err());
    assert!(REAL.read_at(missing, 0, &mut [0]).is_err());
    assert!(REAL.rescan(missing).is_err());
    assert!(REAL.set_ro(missing).is_err());
    assert!(REAL.open(missing).is_err());
}

#[test]
fn sleep_waits() {
    let start = std::time::Instant::now();
    REAL.sleep(Duration::from_millis(20));
    assert!(start.elapsed() >= Duration::from_millis(20));
}

#[test]
fn the_device_descriptors_are_told_by_their_kind() {
    let null = File::open("/dev/null").expect("open");
    let stat = rustix::fs::fstat(&null).expect("stat");
    let held = REAL.device_fds().expect("listed");
    assert!(held.contains(&(false, DevNum::from_raw(stat.st_rdev))));
    // A block device's node opened by path alone, which needs no right to it.
    // A build sandbox has none.
    let block = std::fs::read_dir("/dev").expect("list").flatten().find_map(|entry| {
        let stat = rustix::fs::stat(entry.path()).ok()?;
        let is_block = FileType::from_raw_mode(stat.st_mode) == FileType::BlockDevice;
        is_block.then_some((entry.path(), stat.st_rdev))
    });
    if let Some((path, rdev)) = block {
        let flags = OFlags::PATH | OFlags::CLOEXEC;
        let _held = rustix::fs::open(&path, flags, Perm::empty()).expect("open");
        let held = REAL.device_fds().expect("listed");
        assert!(held.contains(&(true, DevNum::from_raw(rdev))));
    }
}
