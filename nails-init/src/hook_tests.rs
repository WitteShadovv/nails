// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::exit::SYNC_WAIT;
use crate::tests_fake::{Fake, halts};
use std::os::unix::fs::symlink;
use std::time::{Duration, Instant};

#[test]
fn every_verb_but_poweroff_powers_off() {
    for verb in [Verb::Reboot, Verb::Halt, Verb::Kexec] {
        let fake = Fake::new();
        assert_eq!(halts(&fake, || run(&fake, verb)), ["sync", "halt"], "{verb:?}");
    }
    let fake = Fake::new();
    run(&fake, Verb::PowerOff);
    assert!(fake.log().is_empty());
}

#[test]
fn a_sync_that_never_returns_does_not_hold_the_hook() {
    for verb in [Verb::Reboot, Verb::Halt, Verb::Kexec] {
        let fake = Fake::stuck();
        let started = Instant::now();
        assert_eq!(halts(&fake, || run(&fake, verb)), ["sync", "halt"], "{verb:?}");
        let took = started.elapsed();
        assert!(took >= SYNC_WAIT && took < SYNC_WAIT + Duration::from_secs(2), "{took:?}");
    }
}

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
