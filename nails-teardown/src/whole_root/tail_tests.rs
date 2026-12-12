// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The tail steps against fake `/proc`, `/sys` and `/run` trees. Nothing here
//! signals a process or calls the real `systemctl`.

use super::*;
use crate::test_support::write_executable;
use std::fs;

/// A `/proc/<pid>` with a `stat` in `state` with `flags`, a `status` with
/// `uid` and a `cmdline` of `argv`.
fn process(proc: &Path, pid: u32, state: char, flags: u64, uid: u32, argv: &[u8]) {
    let dir = proc.join(pid.to_string());
    fs::create_dir_all(&dir).unwrap();
    // Fields after comm: state ppid pgrp session tty tpgid flags ... starttime.
    let mut fields = vec![state.to_string(), "1".into(), "1".into(), "1".into()];
    fields.extend(["0".into(), "-1".into(), flags.to_string()]);
    fields.extend(std::iter::repeat_n("0".to_string(), 12));
    fields.push("4242".into());
    fs::write(
        dir.join("stat"),
        format!("{pid} (p) {}\n", fields.join(" ")),
    )
    .unwrap();
    fs::write(
        dir.join("status"),
        format!("Name:\tp\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
    )
    .unwrap();
    fs::write(dir.join("cmdline"), argv).unwrap();
    fs::write(dir.join("cgroup"), "0::/system.slice/p.service\n").unwrap();
}

#[test]
fn the_leftovers_are_every_process_pid_1_would_still_kill() {
    let world = tempfile::tempdir().unwrap();
    let proc = world.path().join("proc");
    process(&proc, 1, 'S', 0, 0, b"/sbin/init\0");
    process(&proc, 2, 'S', 0x0020_0000, 0, b"");
    process(&proc, 40, 'S', 0, 0, b"systemd-userdbd\0");
    process(&proc, 41, 'Z', 0, 0, b"");
    process(&proc, 42, 'S', 0, 0, b"@storage-daemon\0");
    process(&proc, 43, 'S', 0, 1000, b"@not-root\0");
    process(&proc, 44, 'D', 0, 0, b"sleep\0");
    process(&proc, 77, 'S', 0, 0, b"the-step\0");
    // Gone between the listing and the read.
    fs::create_dir_all(proc.join("45")).unwrap();
    fs::write(proc.join("self"), "").unwrap();

    // PID 1, the step itself, a kernel thread, a zombie and a root storage
    // daemon are left; a non-root process is killed whatever its argv.
    assert_eq!(leftovers(&proc, 77), [40, 43, 44]);
    assert!(leftovers(&world.path().join("no-proc"), 77).is_empty());
}

#[test]
fn each_leftover_s_outermost_service_is_named_once() {
    let world = tempfile::tempdir().unwrap();
    let proc = world.path().join("proc");
    for (pid, cgroup) in [
        (40, "0::/system.slice/systemd-udevd.service/udev\n"),
        (41, "0::/system.slice/systemd-udevd.service\n"),
        (
            42,
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service\n",
        ),
        (43, "0::/user.slice/user-1000.slice/session-2.scope\n"),
        (44, "0::/\n"),
    ] {
        process(&proc, pid, 'S', 0, 0, b"p\0");
        fs::write(proc.join(pid.to_string()).join("cgroup"), cgroup).unwrap();
    }
    assert_eq!(
        services_of(&proc, &[40, 41, 42, 43, 44, 99]),
        ["systemd-udevd.service", "user@1000.service"]
    );
}

#[test]
fn udevd_s_processes_are_left_to_pid_1_and_every_other_leftover_ended() {
    let world = tempfile::tempdir().unwrap();
    let proc = world.path().join("proc");
    for (pid, cgroup) in [
        (40, "0::/system.slice/systemd-udevd.service\n"),
        (41, "0::/system.slice/systemd-udevd.service/udev\n"),
        (42, "0::/system.slice/lngr.service\n"),
        (43, "0::/system.slice/systemd-userdbd.service\n"),
        (44, "0::/user.slice/user-1000.slice/session-2.scope\n"),
        (45, "0::/system.slice/not-systemd-udevd.service\n"),
    ] {
        process(&proc, pid, 'S', 0, 0, b"p\0");
        fs::write(proc.join(pid.to_string()).join("cgroup"), cgroup).unwrap();
    }
    // A process whose cgroup cannot be read is ended, as PID 1 would end it.
    process(&proc, 46, 'S', 0, 0, b"p\0");
    fs::remove_file(proc.join("46").join("cgroup")).unwrap();

    assert_eq!(leftovers(&proc, 77), [40, 41, 42, 43, 44, 45, 46]);
    // udevd and its workers stay for the events the network restore causes.
    assert_eq!(to_end(&proc, 77), [42, 43, 44, 45, 46]);
}

/// A fake `systemctl` that appends its arguments to `calls` and fails for
/// `failing` as its second argument.
fn fake_systemctl(dir: &Path, calls: &Path, failing: &str) -> PathBuf {
    let systemctl = dir.join("systemctl");
    write_executable(
        &systemctl,
        format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\n[ \"$2\" = '{failing}' ] && exit 5\nexit 0\n",
            calls.display()
        ),
        0o755,
    );
    systemctl
}

#[test]
fn no_unit_waiting_to_restart_settles_at_once() {
    let world = tempfile::tempdir().unwrap();
    let calls = world.path().join("calls");
    let systemctl = fake_systemctl(world.path(), &calls, "none");
    assert!(settle_units(&systemctl));
    assert_eq!(
        fs::read_to_string(&calls).unwrap(),
        "list-units --all --plain --no-legend --state=auto-restart\n"
    );
    // Without systemctl the wait gives up at once.
    assert!(!settle_units(&world.path().join("no-systemctl")));
}
