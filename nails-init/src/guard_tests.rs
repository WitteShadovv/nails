// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::ffi::OsStringExt;

/// The PID 1 of a RAM disk, with nothing at `/sysroot`.
const PID1: Facts = Facts { pid: 1, shutdown: false, root: Some(RAMFS), no_sysroot: true };
/// A process on a mounted root while PID 1 is systemd-shutdown, as its hooks
/// run.
const HOOK: Facts = Facts { pid: 4242, shutdown: true, root: Some(0xef53), no_sysroot: true };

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
        (Facts { pid: 2, shutdown: true, ..PID1 }, Mode::Refuse),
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
fn the_hook_starts_on_a_verb_while_pid_1_is_systemd_shutdown_only() {
    let verbs = [
        ("poweroff", Verb::PowerOff),
        ("reboot", Verb::Reboot),
        ("halt", Verb::Halt),
        ("kexec", Verb::Kexec),
    ];
    for (word, verb) in verbs {
        assert_eq!(mode(&HOOK, &args(&["hook", word])), Mode::Hook(verb));
        let session = Facts { shutdown: false, ..HOOK };
        assert_eq!(mode(&session, &args(&["hook", word])), Mode::Refuse);
        assert_eq!(mode(&HOOK, &args(&["hook", word, "now"])), Mode::Refuse);
    }
    for words in [&["hook"][..], &[], &["hook", "Poweroff"], &["hook", "suspend"], &["hook", ""]] {
        assert_eq!(mode(&HOOK, &args(words)), Mode::Refuse, "{words:?}");
    }
    let invalid = vec![OsString::from("hook"), OsString::from_vec(b"poweroff\xff".to_vec())];
    assert_eq!(mode(&HOOK, &invalid), Mode::Refuse);
}

#[test]
fn pid_1_is_systemd_shutdown_by_its_name_only() {
    assert!(is_shutdown("systemd-shutdow\n"));
    assert!(is_shutdown("systemd-shutdow"));
    for comm in ["systemd\n", "systemd-shutdown\n", "systemd-shutdo\n", "init\n", "", "\n"] {
        assert!(!is_shutdown(comm), "{comm:?}");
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
