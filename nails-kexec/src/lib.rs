// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! # nails-kexec
//!
//! The development binary of the kexec entry, an unreleased preview: no
//! release contains it, and nothing here is a claim about what a session
//! keeps off the decoy's disks.
//!
//! - `activate` runs on the decoy, as root, from the volume it enters: the
//!   operator unlocks and mounts the volume and runs this program from it.
//!   The volume is the mount that holds the program, and `nails-init` is the
//!   file beside it. In this order ([`activate`]):
//!   1. it runs again from a sealed copy of itself in RAM, with its memory
//!      locked, no core dump, SIGHUP ignored and SIGINT or SIGTERM read as a
//!      cancel between the steps;
//!   2. the kept checks of the decoy and the kexec facts ([`checks`]);
//!   3. the decoy kernel's crash stores muted;
//!   4. the volume's crypt stack and its range on the disk, and the drive's
//!      event log (refused unless accepted for that drive);
//!   5. the kernel of the volume's system, and the modules it needs;
//!   6. the RAM disk with `nails-init` and the modules, in a memory file;
//!   7. a trial load of the kernel, and every other refusal it can know, while
//!      the volume is still open; the start settings it will not carry are
//!      listed, and the operator confirms;
//!   8. the close: flush, unmount, the crypt layers removed, the range's first
//!      bytes read past the cache; then the configuration, with the keys,
//!      appended to the RAM disk, and the kernel's ring buffer emptied;
//!   9. the end ([`finish`]): the unload guard started and its report
//!      awaited, the operator's shells killed, the guard looked at, the final
//!      load, every network function let go, the shells killed again, the
//!      guard looked at again, and logind asked for the reboot that kexecs.
//! - `activate --cancel` unloads a kernel left loaded.
//! - `deactivate` asks systemd to power off; `emergency` powers off at once
//!   after a sync bounded to about a second ([`power`]).
//!
//! The refusal identifiers of `activate` are pinned by
//! `nails-core/tests/core_crate_rules.rs`, which also checks that no text
//! this program or nails-enter prints names what the entry is for.

#![cfg_attr(test, allow(unsafe_code))]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::todo
    )
)]

pub mod activate;
pub mod checks;
pub mod cli;
pub mod finish;
pub mod guard;
pub mod power;
pub mod volume;
pub mod words;

#[cfg(test)]
mod tests_child;

pub use nails_enter::Refusal;

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Ignore `signal` in this process from now on. Unlike a handler, which a
/// child's `exec` sets back to the default (and `posix_spawn` already before
/// it), an ignored signal stays ignored in every child started after this,
/// from the child's first instruction on.
#[allow(unsafe_code)]
pub fn ignore(signal: i32) -> io::Result<()> {
    // SAFETY: `signal(2)` with SIG_IGN installs no handler and touches no
    // memory of this process; it only sets the disposition of `signal`,
    // which no signal-hook handler of this program is registered for.
    let previous = unsafe { libc::signal(signal, libc::SIG_IGN) };
    if previous == libc::SIG_ERR {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A flag that SIGINT and SIGTERM set, with SIGHUP ignored: the cancel the
/// steps of `activate` read between them.
#[derive(Debug, Clone, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    /// Ignore SIGHUP and read SIGINT and SIGTERM into a new flag. Refused
    /// when a signal cannot be set: it would otherwise end the process
    /// between two steps.
    ///
    /// SIGHUP is ignored ([`ignore`]), not handled: nothing reads it, and
    /// the unload guard, which `activate` starts while the terminal's
    /// hangup may still reach its process group, inherits the ignore. A
    /// handled SIGHUP is back to its default in a spawned child until that
    /// child's own handling is in place, and the hangup would end it there
    /// (the guard's report, [`guard::start`], is what proves it lives).
    pub fn install() -> Result<Self, Refusal> {
        use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
        let cancel = Self::default();
        let set = ignore(SIGHUP).and_then(|()| {
            [SIGINT, SIGTERM].into_iter().try_for_each(|signal| {
                signal_hook::flag::register(signal, Arc::clone(&cancel.0)).map(drop)
            })
        });
        match set {
            Ok(()) => Ok(cancel),
            Err(e) => Err(Refusal::new("signals", format!("cannot handle signals: {e}"))),
        }
    }

    /// Whether a SIGINT or SIGTERM arrived.
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// Set the flag, as a signal would.
    pub fn set(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    /// Refuse once a signal arrived.
    pub fn checkpoint(&self) -> Result<(), Refusal> {
        if self.is_set() {
            return Err(Refusal::new(
                "cancelled",
                "stopped by a signal while the volume was still open",
            ));
        }
        Ok(())
    }
}
