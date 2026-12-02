// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The binary started outside a RAM disk, as an ordinary process: the guard
//! refuses before anything else, whatever the arguments (invariant 2).
//!
//! The test runs the binary only as an ordinary user. A guard that let it
//! through would then fail at its first act for want of privilege, and
//! never reach a mount or a power-off as root. The word `poweroff` is the
//! one verb on which the hook does nothing, so a guard that took it for the
//! hook would exit 0 and fail the test without acting either.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn started_outside_a_ram_disk_it_refuses_and_exits_2() {
    assert!(!rustix::process::geteuid().is_root(), "run this test as an ordinary user");
    for args in [&[][..], &["poweroff"], &["init"]] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_nails-init"))
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > deadline {
                child.kill().unwrap();
                panic!("nails-init {args:?} did not exit");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
        assert_eq!(out.stderr, b"nails-init: not the PID 1 of a RAM disk; nothing done\n");
        assert!(out.stdout.is_empty(), "{args:?}: {out:?}");
    }
}
