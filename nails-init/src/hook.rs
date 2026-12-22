// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The power-off hook (invariants 7 and 8). systemd-shutdown runs every executable of
//! its hook directory with its verb, after it has unmounted and detached
//! what it could and before it powers off, reboots, halts or kexecs. The
//! hidden root's hook is nails-init itself, so for every verb but exactly
//! `poweroff`, an empty or missing one included, it syncs and powers off at
//! once: a forced reboot, a halt and a kexec all end as a power-off does,
//! and never hand the session's RAM to the decoy's boot. The sync is the
//! one way out's, which waits at most [`crate::exit::SYNC_WAIT`]: a sync
//! stuck on a dead mount would hold the hook until systemd-shutdown killed
//! it and went on with its verb.
//!
//! Before the switch nails-init compares the hidden root's `nails-init`,
//! which the tripwire runs, and the hook the configuration names with
//! itself, byte for byte (invariant 7), so the code that ends the session is the
//! code that started it.

use crate::at;
use crate::exit::{self, Kernel, Why, stop_if};
use crate::guard::Verb;
use rustix::fs::{Mode, OFlags, ResolveFlags};
use std::{fs::File, io::Read, path::Path};

/// The hidden root's `nails-init`.
pub const NAILS_INIT: &str = "/usr/local/sbin/nails-init";

/// The hook for `verb`: power off, unless systemd-shutdown powers off
/// already.
pub fn run(k: &impl Kernel, verb: Verb) {
    clear_alarm(k);
    if verb != Verb::PowerOff {
        exit::halt(k)
    }
}

/// The RTC's wake alarm.
pub const WAKEALARM: &str = "/sys/class/rtc/rtc0/wakealarm";

/// Where nails-init keeps the alarm the entry found, in the tmpfs `/run`.
pub const KEPT_ALARM: &str = "/run/nails-wakealarm";

/// Keep the RTC's wake alarm as the entry found it; a machine with no RTC
/// keeps nothing.
pub fn keep_alarm(k: &impl Kernel) -> Result<(), Why> {
    match std::fs::read(at(k, WAKEALARM)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        alarm => alarm.and_then(|a| std::fs::write(at(k, KEPT_ALARM), a)).map_err(|_| Why::Posture),
    }
}

/// The line the kernel's log gets when a session's wake alarm was
/// cleared, which the distribution cells read on the serial console.
pub const ALARM_CLEARED: &str = "nails-init: wake alarm cleared";

/// Clear a wake alarm the session set: one that differs from the kept one.
/// The power-off goes on whatever this finds.
pub fn clear_alarm(k: &impl Kernel) {
    if let (Ok(now), Ok(kept)) = (std::fs::read(at(k, WAKEALARM)), std::fs::read(at(k, KEPT_ALARM)))
        && now != kept
    {
        // The kernel's log takes the line: under systemd-shutdown it alone
        // reaches a console. Nothing else could clear the alarm or carry the
        // line; the power-off goes on either way.
        if std::fs::write(at(k, WAKEALARM), "0").is_ok() {
            match std::fs::write(at(k, "/dev/kmsg"), format!("<5>{ALARM_CLEARED}\n")) {
                Ok(()) | Err(_) => {}
            }
        }
    }
}

/// Invariant 7: the hidden root's `nails-init` and the hook at `hook` are `/init`,
/// byte for byte. Both are looked up inside the hidden root at `sysroot`,
/// so a link there resolves inside it.
pub fn same_binary(k: &impl Kernel, sysroot: &Path, hook: &str) -> Result<(), Why> {
    let init = std::fs::read(at(k, "/init")).map_err(|_| Why::Binary)?;
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let root = rustix::fs::open(sysroot, flags, Mode::empty()).map_err(|_| Why::Binary)?;
    for path in [NAILS_INIT, hook] {
        let (path, flags) = (path.trim_start_matches('/'), OFlags::RDONLY | OFlags::CLOEXEC);
        let file = rustix::fs::openat2(&root, path, flags, Mode::empty(), ResolveFlags::IN_ROOT);
        let mut bytes = Vec::new();
        let file = file.map_err(|_| Why::Binary)?;
        File::from(file).read_to_end(&mut bytes).map_err(|_| Why::Binary)?;
        stop_if(bytes != init, Why::Binary)?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "hook_tests.rs"]
mod tests;
