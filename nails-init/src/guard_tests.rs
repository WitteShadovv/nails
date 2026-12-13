// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::ffi::OsStringExt;

/// The PID 1 of a RAM disk, with nothing at `/sysroot`.
const PID1: Facts =
    Facts { pid: 1, ppid: 0, unit: false, shutdown: false, root: Some(RAMFS), no_sysroot: true };
/// A process on a mounted root while PID 1 is systemd-shutdown, as its hooks
/// run.
const HOOK: Facts =
    Facts { pid: 4242, ppid: 7, unit: false, shutdown: true, root: Some(0xef53), no_sysroot: true };

fn args(words: &[&str]) -> Vec<OsString> {
    words.iter().map(OsString::from).collect()
}

#[test]
fn only_the_pid_1_of_a_ram_disk_with_no_sysroot_runs_the_steps() {
    let cases = [
        (PID1, Mode::Init(Booted::new())),
        (Facts { root: Some(TMPFS), ..PID1 }, Mode::Init(Booted::new())),
        (Facts { root: Some(0xef53), ..PID1 }, Mode::Refuse),
        (Facts { root: Some(0x9123_683e), ..PID1 }, Mode::Refuse),
        (Facts { root: None, ..PID1 }, Mode::Refuse),
        (Facts { no_sysroot: false, ..PID1 }, Mode::Refuse),
        (Facts { pid: 2, ..PID1 }, Mode::Refuse),
        (Facts { pid: 2, shutdown: true, ..PID1 }, Mode::Hook(Verb::Other)),
    ];
    for (facts, want) in cases {
        assert_eq!(mode(&facts, &args(&["/init"])), want, "{facts:?}");
    }
}

#[test]
fn pid_1_ignores_the_words_the_kernel_passes_it() {
    assert_eq!(mode(&PID1, &args(&["/init", "reboot"])), Mode::Init(Booted::new()));
    assert_eq!(mode(&PID1, &[]), Mode::Init(Booted::new()));
    assert_eq!(
        mode(&Facts { no_sysroot: false, ..PID1 }, &args(&["/init", "poweroff"])),
        Mode::Refuse
    );
}

#[test]
fn the_hook_starts_only_while_pid_1_is_systemd_shutdown() {
    let session = Facts { shutdown: false, ..HOOK };
    for words in [&["hook", "poweroff"][..], &["hook", "reboot"], &["hook", ""], &["hook"], &[]] {
        assert_eq!(mode(&session, &args(words)), Mode::Refuse, "{words:?}");
    }
}

#[test]
fn only_exactly_poweroff_leaves_the_power_off_to_systemd() {
    assert_eq!(mode(&HOOK, &args(&["hook", "poweroff"])), Mode::Hook(Verb::PowerOff));
}

/// systemd 262.0 hands its hooks an empty verb: a reboot, a halt, a kexec
/// and every verb the hook does not know power off, never restart.
#[test]
fn every_other_verb_shape_powers_off() {
    let shapes: [&[&str]; 13] = [
        &["hook", "reboot"],
        &["hook", "halt"],
        &["hook", "kexec"],
        &["hook", ""],
        &["hook"],
        &[],
        &["hook", "Poweroff"],
        &["hook", "poweroff "],
        &["hook", "suspend"],
        &["hook", "poweroff", "now"],
        &["hook", "", "poweroff"],
        &["hook", "reboot", "poweroff"],
        &["hook", "exit"],
    ];
    for words in shapes {
        assert_eq!(mode(&HOOK, &args(words)), Mode::Hook(Verb::Other), "{words:?}");
    }
    let invalid = vec![OsString::from("hook"), OsString::from_vec(b"poweroff\xff".to_vec())];
    assert_eq!(mode(&HOOK, &invalid), Mode::Hook(Verb::Other));
}

#[test]
fn pid_1_is_systemd_shutdown_by_its_name_only() {
    assert!(is_shutdown("systemd-shutdow\n"));
    assert!(is_shutdown("systemd-shutdow"));
    for comm in ["systemd\n", "systemd-shutdown\n", "systemd-shutdo\n", "init\n", "", "\n"] {
        assert!(!is_shutdown(comm), "{comm:?}");
    }
}

/// A service the service manager started.
const SERVICE: Facts =
    Facts { pid: 812, ppid: 1, unit: true, shutdown: false, root: Some(0xef53), no_sysroot: true };

#[test]
fn the_tripwire_starts_only_on_its_word_as_a_child_of_pid_1() {
    assert_eq!(mode(&SERVICE, &args(&["nails-init", "tripwire"])), Mode::Tripwire);
    // While PID 1 is systemd-shutdown it is the hook, never the tripwire.
    let down = Facts { shutdown: true, ..SERVICE };
    assert_eq!(mode(&down, &args(&["nails-init", "tripwire"])), Mode::Hook(Verb::Other));
    let cases = [
        (Facts { ppid: 2, ..SERVICE }, vec!["nails-init", "tripwire"]),
        (Facts { pid: 1, ..SERVICE }, vec!["nails-init", "tripwire"]),
        (Facts { unit: false, ..SERVICE }, vec!["nails-init", "tripwire"]),
        (SERVICE, vec!["nails-init"]),
        (SERVICE, vec!["nails-init", "tripwire", "x"]),
        (SERVICE, vec!["nails-init", "Tripwire"]),
        (SERVICE, vec!["nails-init", "poweroff"]),
    ];
    for (facts, words) in cases {
        assert_eq!(mode(&facts, &args(&words)), Mode::Refuse, "{facts:?} {words:?}");
    }
}

#[test]
fn the_look_at_sysroot_mounts_nothing_and_follows_no_link() {
    use rustix::fs::AtFlags;
    assert_eq!(
        SYSROOT_LOOK.bits(),
        AtFlags::NO_AUTOMOUNT.bits() | AtFlags::SYMLINK_NOFOLLOW.bits()
    );
}
