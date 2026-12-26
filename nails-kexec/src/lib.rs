// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! # nails-kexec
//!
//! The kexec entry: the verbs the `nails` program runs ([`entry`]).
//!
//! - `activate` runs on the decoy, as root, from the volume it enters: the
//!   operator unlocks and mounts the volume and runs this program from it.
//!   The volume is the mount that holds the program, and `nails-init` is the
//!   file beside it. In this order ([`activate`]):
//!   1. it runs again from a sealed copy of itself in RAM, with its memory
//!      locked, no core dump, SIGHUP, SIGQUIT and the terminal's stop
//!      signals ignored and SIGINT or SIGTERM read as a cancel between the
//!      steps;
//!   2. the kept checks of the decoy, the kexec facts and where it runs
//!      ([`checks`]): in the computer's first process namespace, and in a
//!      systemd scope that does not stop when the operator's shell ends;
//!      and the window before the entry judged by what runs now
//!      ([`pre_entry`]): no journal, syslog or audit daemon that keeps a
//!      log on a disk, no inotify or fanotify mark on the volume's file
//!      system, no fapolicyd, no smartd attribute log or saved state, no saved passphrase
//!      in a user's keyring; then a first reading of the hardware clock, which must read;
//!   3. the decoy kernel's crash stores muted;
//!   4. the volume's crypt stack and its range on the disk, the drive's
//!      event log (refused unless accepted for that drive) and a LUKS or
//!      BitLocker header at the range's start (refused unless accepted);
//!   5. the kernel of the volume's system (under lockdown the decoy's own
//!      running kernel, read through a detached `noatime` view), its init
//!      (the Nix profile's, or systemd), for a clone a kernel whose own
//!      configuration, if the volume has one, starts the lockdown module, the
//!      volume's nails-init and power-off hook (executable copies of the
//!      nails-init it boots), and the modules it needs, the hardware clock's
//!      driver first, which that kernel must have; a system built without
//!      the network mode the volume's settings ask for refuses ([`network`]);
//!      and what the local network knows this computer by is read, to be
//!      handed to that system, or a system that sets its own host name
//!      refuses ([`identity`]);
//!   6. the RAM disk with `nails-init` and the modules, in a memory file;
//!   7. a trial load of the kernel, and every other refusal it can know, while
//!      the volume is still open; the start settings it will not carry are
//!      listed, the operator confirms, and logind is asked once more whether
//!      anything stands in the way of the power-off, the attached disks and
//!      the marks on the volume's file system are judged again; then the
//!      host name, the machine-id and the network settings are put on the
//!      volume;
//!   8. the close: flush, unmount, the crypt layers removed, the range's first
//!      bytes read past the cache; logind asked a last time; then the
//!      configuration, with the keys and the hardware clock's second
//!      reading, which must have moved with the time since the first,
//!      appended to the RAM disk, and the kernel's ring buffer emptied;
//!   9. the end ([`finish`]): systemd starts the two units that turn a
//!      power-off into the kexec ([`handover`]), the guard started and its
//!      report awaited, the operator's shells killed, both looked at, the
//!      final load, the shells killed again, both looked at again, and logind
//!      asked for the power-off, in which the network functions are let go.
//!      Up to the final load a way out refuses and the decoy keeps running;
//!      from the final load on every way out is the kexec or a power-off,
//!      since the running kernel may hold the keys by then and an unload
//!      wipes nothing.
//! - `activate --cancel` powers the machine off when a kernel is loaded,
//!   after unloading it: one left by an entry that stopped holds the keys.
//! - `check` runs `activate`'s checks before the close and enters nothing:
//!   each result is printed with its identifier, its text and, for a
//!   refusal, what to do ([`readiness`]). It exits 0 only when every check
//!   passed.
//! - `deactivate` asks systemd to power off; `emergency` powers off at once
//!   after a sync bounded to about a second ([`power`]).
//! - `listen` runs in the session, started by a unit of the session's
//!   system, and powers off the same way on the chord (Ctrl+Alt+Backspace
//!   twice within two seconds) or a lid's close, and on any error
//!   ([`endings`]).
//! - `init` installs the system of a NixOS configuration onto the volume,
//!   once, before the first `activate` ([`init_nixos`]).
//! - `status` shows the last entry and whether a kernel is loaded; inside a
//!   session whose system runs a network mode, first that mode, whether its
//!   packet filter loaded and whether tor runs ([`network`]).
//! - The volume's settings file is read by [`settings`].
//! - [`selinux`] says how a copied system with SELinux is labelled before
//!   its first start; `init` uses it once it copies such a system.
//!
//! The refusal identifiers of `activate` are pinned by
//! `nails-core/tests/core_crate_rules.rs`, which also checks that no text
//! this program or nails-enter prints names what the entry is for.

#![cfg_attr(test, allow(unsafe_code))]
// Tests look at their own temporary directories, never at the decoy.
#![cfg_attr(test, allow(clippy::disallowed_methods))]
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

pub mod accepts;
pub mod activate;
pub mod activity;
mod again;
pub mod battery;
pub mod checks;
pub mod cli;
pub mod clone;
pub mod drives;
pub mod endings;
pub mod entry;
pub mod finish;
pub mod firmware;
pub mod guard;
pub mod handover;
pub mod header;
pub mod holders;
pub mod identity;
pub mod init_nixos;
pub mod installed;
pub mod iommu;
pub mod journal;
pub mod kconfig;
pub mod kernel_age;
pub mod log_sockets;
pub mod manager;
pub mod marker;
pub mod media;
pub mod network;
pub mod nix_run;
pub mod offer;
pub mod old_records;
pub mod password;
pub mod platform;
pub mod power;
pub mod pre_entry;
pub mod readiness;
pub mod recorded;
pub mod removable;
pub mod report;
pub mod selinux;
pub mod settings;
pub mod stub;
pub mod terminal;
pub mod volume;
pub mod volume_files;
mod waiting;
mod wiped;
pub mod words;

#[cfg(test)]
mod tests_child;

pub use nails_enter::Refusal;
/// The copies in RAM, which the window's launcher starts the helper from too.
pub use nails_enter::memfd;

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

/// A flag that SIGINT and SIGTERM set, with SIGHUP, SIGQUIT and the
/// terminal's stop signals ignored: the cancel the steps of `activate` read
/// between them.
#[derive(Debug, Clone, Default)]
pub struct Cancel(Arc<AtomicBool>);

/// The signals `activate` ignores ([`Cancel::install`]): the terminal's
/// hangup, its quit key, and the three signals by which the terminal stops a
/// process (the stop key, and a read or a write from the background).
pub const IGNORED: [i32; 5] = {
    use signal_hook::consts::{SIGHUP, SIGQUIT, SIGTSTP, SIGTTIN, SIGTTOU};
    [SIGHUP, SIGQUIT, SIGTSTP, SIGTTIN, SIGTTOU]
};

impl Cancel {
    /// Ignore [`IGNORED`] and read SIGINT and SIGTERM into a new flag.
    /// Refused when a signal cannot be set: it would otherwise end or stop
    /// the process between two steps.
    ///
    /// SIGHUP is ignored ([`ignore`]), not handled: nothing reads it, and
    /// the guard, which `activate` starts while the terminal's
    /// hangup may still reach its process group, inherits the ignore. A
    /// handled SIGHUP is back to its default in a spawned child until that
    /// child's own handling is in place, and the hangup would end it there
    /// (the guard's report, [`guard::start`], is what proves it lives).
    ///
    /// SIGTSTP, SIGTTIN and SIGTTOU are ignored the same way, so that the
    /// terminal cannot stop `activate` between two steps: stopped after the
    /// guard's start (the operator's Ctrl-Z before the shells are killed,
    /// then `fg` later), it could go on past the guard's 30 seconds, when
    /// an unarmed guard has stopped watching. Nothing in `activate` stops
    /// itself or waits to be stopped. Its question to the operator then
    /// reads no answer from the background, where it would have stopped,
    /// and the entry refuses; the programs it starts (the guard, its tools)
    /// inherit the ignore and use no job control.
    ///
    /// SIGQUIT is ignored too, not read as a cancel. The terminal's quit key
    /// would end `activate` at once, as a SIGKILL does: between the close and
    /// the end of the final load that leaves the keys in memory the kernel
    /// frees as it is (the RAM disk's memory file, and the kernel's own copy
    /// of a load the signal breaks off), with no kernel loaded for the guard
    /// to see. Ignored, it stays ignored in the guard and in every tool
    /// `activate` starts, from their first instruction. The key to stop with
    /// is the interrupt key, read between the steps.
    pub fn install() -> Result<Self, Refusal> {
        use signal_hook::consts::{SIGINT, SIGTERM};
        let cancel = Self::default();
        let set = IGNORED.into_iter().try_for_each(ignore).and_then(|()| {
            [SIGINT, SIGTERM].into_iter().try_for_each(|signal| {
                signal_hook::flag::register(signal, Arc::clone(&cancel.0)).map(drop)
            })
        });
        match set {
            Ok(()) => Ok(cancel),
            Err(e) => Err(Refusal::new("signals", format!("cannot handle signals: {e}"))),
        }
    }

    /// Note every signal a terminal or an operator ends a program with, for a
    /// run that holds a password: it ends by itself then, and wipes it.
    pub fn install_for_a_secret() -> io::Result<Self> {
        use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
        let cancel = Self::default();
        [SIGHUP, SIGINT, SIGQUIT, SIGTERM].into_iter().try_for_each(|signal| {
            signal_hook::flag::register(signal, Arc::clone(&cancel.0)).map(drop)
        })?;
        Ok(cancel)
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
