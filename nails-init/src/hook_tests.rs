// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::tests_fake::Fake;
use std::os::unix::fs::symlink;

const HOOK: &str = "/etc/systemd/system-shutdown/nails-poweroff";

/// A RAM disk whose `/init` holds `init`, and a hidden root at `/sysroot`
/// whose nails-init holds `copy` and whose hook links to it.
fn world(init: &[u8], copy: &[u8]) -> Fake {
    let fake = Fake::new();
    fake.put("/init", init);
    fake.put(&format!("/sysroot{NAILS_INIT}"), copy);
    let hook = at(&fake, &format!("/sysroot{HOOK}"));
    std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
    symlink(NAILS_INIT, &hook).unwrap();
    fake
}

#[test]
fn the_hidden_root_s_nails_init_and_hook_are_this_binary() {
    let fake = world(b"\x7fELF nails-init", b"\x7fELF nails-init");
    same_binary(&fake, &at(&fake, "/sysroot"), HOOK).unwrap();
    assert!(fake.log().is_empty(), "the compare acts on nothing");
}

#[test]
fn another_binary_a_missing_one_or_a_missing_init_stops() {
    let sysroot = |fake: &Fake| at(fake, "/sysroot");
    for copy in [&b"\x7fELF nails-init "[..], b"\x7fELF nails-ini", b""] {
        let fake = world(b"\x7fELF nails-init", copy);
        assert_eq!(same_binary(&fake, &sysroot(&fake), HOOK), Err(Why::Binary), "{copy:?}");
    }
    let fake = world(b"\x7fELF nails-init", b"\x7fELF nails-init");
    assert_eq!(same_binary(&fake, &sysroot(&fake), "/etc/other"), Err(Why::Binary));
    std::fs::remove_file(at(&fake, "/init")).unwrap();
    assert_eq!(same_binary(&fake, &sysroot(&fake), HOOK), Err(Why::Binary));
    assert_eq!(same_binary(&fake, &at(&fake, "/missing"), HOOK), Err(Why::Binary));
}

#[test]
fn a_hook_that_is_a_copy_of_another_build_stops() {
    let fake = world(b"\x7fELF nails-init", b"\x7fELF nails-init");
    let hook = at(&fake, &format!("/sysroot{HOOK}"));
    std::fs::remove_file(&hook).unwrap();
    std::fs::write(&hook, b"\x7fELF nails-init 0.2").unwrap();
    assert_eq!(same_binary(&fake, &at(&fake, "/sysroot"), HOOK), Err(Why::Binary));
}

#[test]
fn a_link_in_the_hidden_root_resolves_inside_it() {
    // The hook links to /init: inside the hidden root there is none, even
    // though the RAM disk's /init is this binary.
    let fake = world(b"\x7fELF nails-init", b"\x7fELF nails-init");
    let hook = at(&fake, &format!("/sysroot{HOOK}"));
    std::fs::remove_file(&hook).unwrap();
    symlink("/init", &hook).unwrap();
    assert_eq!(same_binary(&fake, &at(&fake, "/sysroot"), HOOK), Err(Why::Binary));
}

#[test]
fn only_a_wake_alarm_the_session_set_is_cleared() {
    // No RTC: nothing kept, nothing cleared.
    let fake = Fake::new();
    keep_alarm(&fake).unwrap();
    assert!(!at(&fake, KEPT_ALARM).exists());
    clear_alarm(&fake);
    assert!(!at(&fake, WAKEALARM).exists());
    // The alarm as the entry found it is left.
    let fake = Fake::new();
    fake.put(WAKEALARM, "1800000000\n");
    std::fs::create_dir_all(at(&fake, "/run")).unwrap();
    keep_alarm(&fake).unwrap();
    clear_alarm(&fake);
    assert_eq!(std::fs::read_to_string(at(&fake, WAKEALARM)).unwrap(), "1800000000\n");
    assert!(!at(&fake, "/dev/kmsg").exists());
    // One the session set is cleared.
    let fake = Fake::new();
    fake.put(WAKEALARM, "\n");
    std::fs::create_dir_all(at(&fake, "/run")).unwrap();
    fake.put("/dev/kmsg", "");
    keep_alarm(&fake).unwrap();
    fake.put(WAKEALARM, "1900000000\n");
    clear_alarm(&fake);
    assert_eq!(std::fs::read_to_string(at(&fake, WAKEALARM)).unwrap(), "0");
    // The kernel's log gets it, as a notice.
    let kmsg = std::fs::read_to_string(at(&fake, "/dev/kmsg")).unwrap();
    assert_eq!(kmsg, format!("<5>{ALARM_CLEARED}\n"));
}

#[test]
fn an_alarm_that_cannot_be_read_at_entry_stops() {
    let fake = Fake::new();
    fake.put("/sys/class/rtc/rtc0/wakealarm/x", "");
    assert_eq!(keep_alarm(&fake), Err(Why::Posture));
}
