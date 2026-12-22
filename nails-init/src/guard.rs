// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The guard, the first statement of `main` (invariant 2). nails-init acts only as
//! the PID 1 of a RAM disk: the kernel started it from the initrd, `/` is
//! the initramfs (a ramfs or a tmpfs) and nothing is at `/sysroot` yet. Its
//! power-off hook mode starts only while PID 1 is systemd-shutdown, which
//! runs its hooks from a helper process of its own; during the session PID 1
//! is systemd. There every verb but exactly `poweroff` powers off, a
//! missing, empty or unknown one included: systemd 262.0 hands its hooks an
//! empty verb. Started any other way it prints one line and exits 2. The
//! guard only reads, so a refusal has changed nothing.
//!
//! The guard trusts what the kernel shows the process, and a process can
//! fake that inside user, PID and mount namespaces of its own: be their
//! PID 1 on a tmpfs root, or have their PID 1 named systemd-shutdown. Either
//! mode then starts there, with no privilege over the machine: the mounts
//! stay in those namespaces, module loads and device-mapper, block and bpf
//! ioctls and calls fail, and the power-off, after a sync of at most a
//! second, ends only that PID namespace or fails with EPERM, and the
//! process waits.

use crate::steps::Booted;
use std::ffi::OsString;

/// What the guard reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts {
    /// This process's ID.
    pub pid: i32,
    /// Whether PID 1 is systemd-shutdown, by its name ([`is_shutdown`]).
    pub shutdown: bool,
    /// The `f_type` of `/` by `statfs`, when it could be read.
    pub root: Option<i64>,
    /// Whether nothing at all is at `/sysroot`.
    pub no_sysroot: bool,
}

/// `RAMFS_MAGIC` and `TMPFS_MAGIC`: the kernel unpacks the initrd into a
/// ramfs or a tmpfs.
pub const RAMFS: i64 = 0x8584_58f6;
pub const TMPFS: i64 = 0x0102_1994;

/// The name the kernel keeps for systemd-shutdown, cut to 15 bytes.
pub const SHUTDOWN: &str = "systemd-shutdow";

/// Whether `comm`, PID 1's name as `/proc/1/comm` holds it, is
/// systemd-shutdown's.
pub fn is_shutdown(comm: &str) -> bool {
    comm.trim_end_matches('\n') == SHUTDOWN
}

/// The verb systemd-shutdown passes its hooks, as the hook reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    /// Exactly `poweroff`.
    PowerOff,
    /// Anything else: `reboot`, `halt`, `kexec`, an empty, unknown or
    /// missing verb.
    Other,
}

/// What nails-init does.
#[derive(Debug, PartialEq, Eq)]
pub enum Mode {
    /// Run the steps, as the PID 1 of a RAM disk.
    Init(Booted),
    /// The power-off hook, run by systemd-shutdown with its verb.
    Hook(Verb),
    /// Print [`REFUSAL`] and exit 2.
    Refuse,
}

/// The one line a refusal prints.
pub const REFUSAL: &str = "nails-init: not the PID 1 of a RAM disk; nothing done";

/// The mode `facts` and the arguments `args` (the program's name first)
/// allow.
pub fn mode(facts: &Facts, args: &[OsString]) -> Mode {
    if facts.pid == 1 {
        let ram = matches!(facts.root, Some(RAMFS | TMPFS));
        return if ram && facts.no_sysroot { Mode::Init(Booted::new()) } else { Mode::Refuse };
    }
    if !facts.shutdown {
        return Mode::Refuse;
    }
    match args {
        [_, word] if word == "poweroff" => Mode::Hook(Verb::PowerOff),
        _ => Mode::Hook(Verb::Other),
    }
}

#[cfg(test)]
#[path = "guard_tests.rs"]
mod tests;
