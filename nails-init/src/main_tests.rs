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

/// [`Real::device_fds`] in a process whose other tests open and close
/// descriptors meanwhile. PID 1 has one thread, but here a descriptor can be
/// closed between the listing and its `stat`, so that listing is taken again.
fn device_fds() -> Vec<(bool, DevNum)> {
    for _ in 0..1000 {
        match REAL.device_fds() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => std::thread::yield_now(),
            listed => return listed.expect("listed"),
        }
    }
    panic!("a descriptor vanished under each of 1000 listings");
}

#[test]
fn the_device_descriptors_are_told_by_their_kind() {
    let null = File::open("/dev/null").expect("open");
    let stat = rustix::fs::fstat(&null).expect("stat");
    let held = device_fds();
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
        let held = device_fds();
        assert!(held.contains(&(true, DevNum::from_raw(rdev))));
    }
}

/// Each of these calls the kernel refuses whoever asks: a device-mapper
/// command there is none of, a device program for a cgroup that is not
/// there, and a kexec load of no file, which loads nothing.
#[test]
fn a_dm_bpf_or_kexec_call_the_kernel_refuses_is_an_error() {
    assert!(REAL.dm(0xff, &mut DmBuf::new()).is_err());
    let deny = program::Verdict::Deny;
    let policy =
        Policy { block: Vec::new(), block_default: deny, char: Vec::new(), char_default: deny };
    assert!(REAL.attach(&policy, Path::new("/nonexistent/nails")).is_err());
    assert!(REAL.kexec().is_err());
}

/// The clock is read or the read fails: no machine answers the zero time,
/// which has no day of a month.
#[test]
fn the_hardware_clock_is_never_read_as_nothing() {
    assert_ne!(REAL.rtc().ok(), Some(RtcTime::default()));
}

/// `switch_root` enters the new root first, then moves it onto `/`; a
/// directory that is no mount cannot be moved, so it returns there with
/// nothing run. The working directory is the whole process's, so a child of
/// this test program does it.
#[test]
fn a_switch_whose_move_fails_returns_from_inside_the_new_root() {
    let program = std::env::current_exe().expect("this program");
    let output = Command::new(program)
        .args(["--exact", "tests::child_switches_root", "--ignored", "--nocapture"])
        .env(CHILD, "1")
        .output()
        .expect("the child ran");
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(said.contains("test result: ok. 1 passed"), "{output:?}");
}

const CHILD: &str = "NAILS_INIT_TEST_CHILD";

#[test]
#[ignore = "a_switch_whose_move_fails_returns_from_inside_the_new_root runs it in a child"]
fn child_switches_root() {
    if std::env::var_os(CHILD).is_some() {
        let new = tempfile::tempdir().expect("a directory");
        REAL.switch_root(new.path(), "/nonexistent/init");
        let now = std::env::current_dir().expect("the working directory");
        assert_eq!(now, new.path().canonicalize().expect("its path"));
    }
}
