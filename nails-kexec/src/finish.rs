// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The end of `activate`, once the volume is closed and the configuration
//! with the keys is in the RAM disk, in this order:
//!
//! 1. systemd starts the two units that turn an ordinary power-off into the
//!    kexec ([`crate::handover`]); a systemd that does not take them, or a
//!    unit that does not come up, refuses with nothing loaded;
//! 2. the guard starts, a process of its own that powers the machine
//!    off when a kernel is loaded and the shutdown that boots it is not
//!    under way within 30 seconds, and reports in: `activate` goes on only
//!    once it holds the guard's proof of life (running, in a process group
//!    of its own, with its signal handling in place; see [`crate::guard`]),
//!    and refuses with nothing loaded when the guard died first, did not
//!    report in time, or did not start;
//! 3. the operator's interactive shells are killed with SIGKILL, the newest
//!    first, so that none writes its history at the shutdown's SIGHUP (the
//!    kept history check holds only because of this);
//! 4. a look at the guard and at the units: a guard that has ended or that a
//!    signal stopped, or a unit that is gone, refuses the entry with nothing
//!    loaded;
//! 5. the final load, after which the RAM disk's memory file, keys and all,
//!    is overwritten with zeros, loaded or not: the line between two kinds
//!    of way out (below);
//! 6. the shells are killed again;
//! 7. a look at the guard and the units again, right before
//! 8. the first unit is told that the next power-off is the entry's
//!    ([`crate::handover::arm`]), since it ends any other in a power-off;
//! 9. logind's power-off.
//!
//! The network functions go in that power-off, by the first unit's stop,
//! after everything that needs the network and every program that would read
//! a file when a card goes: a card still receiving would write into the
//! session's memory once the next kernel's driver turns bus mastering back
//! on. One that does not go leaves the power-off a power-off.
//!
//! The guard comes before the first kill. Killing the shell that leads the
//! terminal's session makes the kernel hang up the terminal, and the hangup
//! goes to `activate`'s process group, which a guard being spawned belongs
//! to until its `setpgid`; started first, the guard is in its own group and
//! has reported in before any such hangup. The kills cannot hit the guard:
//! they take only processes named as a shell, and the guard runs as `exe`.
//! A guard that does not report in now also leaves the operator's shells
//! alive to read the refusal. Nothing the kills protect happens between the
//! guard's start and the first kill: the shells only wait for `activate`,
//! and write their history when they end.
//!
//! The call of the final load is the line between two kinds of way out. A
//! cancel by SIGINT or SIGTERM is read between the steps on both sides.
//!
//! Before that call the keys are in the RAM disk's memory file and in this
//! process only. A way out overwrites the file with zeros, checks that no
//! kernel is loaded, and refuses: the decoy keeps running ([`Ended::Refused`]).
//! An unload that fails, or leaves a kernel loaded, powers off instead.
//!
//! From that call on the running kernel may hold the keys: it reads the RAM
//! disk into memory of its own early in the load, before nearly every way
//! the load can fail, and it frees that memory, as it frees a loaded
//! image's at an unload, as it is. No unload wipes it, so a decoy that kept
//! running would keep the keys in its free memory. Every way out from the
//! call on is therefore the kexec or a power-off ([`Ended::PowerOff`]), a
//! failed load among them, with no look at why it failed. On such a way out
//! the image stays loaded while the guard lives; with no guard left it is
//! unloaded first, so that nothing boots it later. The power-off itself is
//! the caller's ([`crate::power::off_first`]): the power-off first, words
//! only when it returned. Once logind took the power-off, or the call's outcome
//! is unknown, the guard decides.
//!
//! The order is a function of the [`Machine`] seam, so the tests check it
//! without a kexec, a kill or a reboot.

use crate::Refusal;
use nails_sys::tools::Outcome;
use std::io;

/// What the end does to the machine.
pub trait Machine {
    /// Whether a SIGINT or SIGTERM arrived.
    fn cancelled(&self) -> bool;
    /// SIGKILL the interactive shells, the newest first.
    fn kill_shells(&mut self);
    /// Start the guard and wait for it to report in.
    fn start_guard(&mut self) -> io::Result<()>;
    /// Have systemd start the units that turn the power-off into the kexec.
    fn hold_restart(&mut self) -> io::Result<()>;
    /// Whether systemd still holds them ([`crate::handover::alive`]).
    fn restart_held(&mut self) -> bool;
    /// Tell the first unit that the next power-off is the entry's; whether it
    /// got that ([`crate::handover::arm`]).
    fn arm_restart(&mut self) -> bool;
    /// Whether the guard started still runs: it has not ended, and no signal
    /// stopped it ([`crate::guard::alive`]).
    fn guard_alive(&mut self) -> bool;
    /// Load the kernel with the RAM disk and the command line.
    fn load(&mut self) -> io::Result<()>;
    /// Overwrite the RAM disk's memory file with zeros.
    fn zero_ram_disk(&mut self);
    /// Ask logind for the power-off.
    fn ask_power_off(&mut self) -> Outcome;
    /// Unload the kernel, then read whether one is still loaded.
    fn unload(&mut self) -> io::Result<bool>;
}

/// How the end ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Ended {
    /// logind took the power-off, or may have: the guard watches it.
    Handed,
    /// The entry stopped before the final load, and no kernel is loaded: the
    /// decoy keeps running.
    Refused(Refusal),
    /// The entry stopped from the final load on, or with a kernel loaded
    /// that did not unload: power off.
    PowerOff(Refusal),
}

/// What a refusal after the close ends with: a mount alone does not do, since
/// the close took the crypt layer away too.
pub(crate) const REOPEN: &str = "the volume is closed: open it with `cryptsetup open \
                                 --disable-keyring` and mount it to try again";

/// Leave before the final load, because of `why`: the RAM disk overwritten
/// with zeros, since its configuration holds the keys, then whatever is
/// loaded unloaded. Nothing of this entry is loaded yet, so the decoy keeps
/// running; an unload that fails or leaves a kernel loaded powers off.
fn refuse(m: &mut impl Machine, why: &str) -> Ended {
    m.zero_ram_disk();
    match m.unload() {
        Ok(false) => {
            let text = format!("{why}; {REOPEN}");
            Ended::Refused(Refusal::new("end", text))
        }
        Ok(true) | Err(_) => {
            let text = format!("{why}, and a kernel is loaded that did not unload");
            Ended::PowerOff(Refusal::new("end", text))
        }
    }
}

/// Leave from the final load on, because of `why`: always a power-off,
/// since the running kernel may hold the keys and frees them as they are.
/// The image stays loaded while the guard lives; with no guard left it is
/// unloaded, best effort, so that no later restart boots it.
fn power_off(m: &mut impl Machine, why: &str) -> Ended {
    if !m.guard_alive() {
        match m.unload() {
            Ok(_) | Err(_) => {}
        }
    }
    let text = format!("{why}; the running kernel may hold the volume's keys by now");
    Ended::PowerOff(Refusal::new("end", text))
}

/// The end, in the order of this module's docs.
pub fn finish(m: &mut impl Machine) -> Ended {
    if let Err(e) = m.hold_restart() {
        return refuse(m, &format!("systemd does not hold the restart: {e}"));
    }
    if let Err(e) = m.start_guard() {
        return refuse(m, &format!("the guard did not report in: {e}"));
    }
    m.kill_shells();
    if m.cancelled() {
        return refuse(m, "stopped by a signal");
    }
    if !m.guard_alive() {
        return refuse(m, "the guard ended or was stopped before the load");
    }
    if !m.restart_held() {
        return refuse(m, "systemd let the restart go before the load");
    }
    // The line: from this call on the running kernel may hold the keys, and
    // no way out goes back to a decoy that keeps running.
    let loaded = m.load();
    m.zero_ram_disk();
    if let Err(e) = loaded {
        return power_off(m, &nails_enter::load::refusal(&e).text);
    }
    if m.cancelled() {
        return power_off(m, "stopped by a signal");
    }
    m.kill_shells();
    if !m.guard_alive() {
        return power_off(m, "the guard ended or was stopped before the restart");
    }
    if !m.restart_held() {
        return power_off(m, "systemd let the restart go before it");
    }
    if !m.arm_restart() {
        return power_off(m, "the restart's unit was gone before it");
    }
    match m.ask_power_off() {
        Outcome::Done | Outcome::Unknown => Ended::Handed,
        Outcome::Refused => power_off(m, "logind refused the power-off"),
    }
}

#[cfg(test)]
#[path = "finish_tests.rs"]
mod tests;
