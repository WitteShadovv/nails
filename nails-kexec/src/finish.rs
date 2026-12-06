// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The end of `activate`, once the volume is closed and the configuration
//! with the keys is in the RAM disk, in this order:
//!
//! 1. the unload guard starts, a process of its own that unloads the kernel
//!    unless logind begins the shutdown within ten seconds, and reports in:
//!    `activate` goes on only once it holds the guard's proof of life
//!    (running, in a process group of its own, with its signal handling in
//!    place; see [`crate::guard`]), and refuses with nothing loaded when the
//!    guard died first, did not report in time, or did not start;
//! 2. the operator's interactive shells are killed with SIGKILL, the newest
//!    first, so that none writes its history at the shutdown's SIGHUP (the
//!    kept history check holds only because of this);
//! 3. a look at the guard: one that has ended or that a signal stopped
//!    refuses the entry with nothing loaded;
//! 4. the final load, after which the RAM disk's memory file, keys and all,
//!    is overwritten with zeros, loaded or not;
//! 5. every network function is let go, after everything that needs the
//!    network: a card still receiving would write into the session's memory
//!    once the next kernel's driver turns bus mastering back on;
//! 6. the shells are killed again;
//! 7. a look at the guard again, which refuses the entry and unloads when
//!    the guard has ended or a signal stopped it, right before
//! 8. logind's reboot that kexecs.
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
//! A cancel by SIGINT or SIGTERM is read between the steps. Every way back
//! overwrites the RAM disk with zeros, before the load as after it, since
//! the configuration in it holds the keys. It then unloads the kernel and
//! reads `kexec_loaded`: an image left loaded would make any later reboot an
//! entry, and its RAM disk holds the keys, so when the unload fails the
//! machine powers off. Once logind took the reboot, or the call's outcome is
//! unknown, the guard decides.
//!
//! The order is a function of the [`Machine`] seam, so the tests check it
//! without a kexec, a kill or a reboot.

use crate::Refusal;
use nails_teardown::whole_root::tools::Outcome;
use std::io;

/// What the end does to the machine.
pub trait Machine {
    /// Whether a SIGINT or SIGTERM arrived.
    fn cancelled(&self) -> bool;
    /// SIGKILL the interactive shells, the newest first.
    fn kill_shells(&mut self);
    /// Start the unload guard and wait for it to report in.
    fn start_guard(&mut self) -> io::Result<()>;
    /// Whether the guard started still runs: it has not ended, and no signal
    /// stopped it ([`crate::guard::alive`]).
    fn guard_alive(&mut self) -> bool;
    /// Load the kernel with the RAM disk and the command line.
    fn load(&mut self) -> io::Result<()>;
    /// Overwrite the RAM disk's memory file with zeros.
    fn zero_ram_disk(&mut self);
    /// Unbind every network function.
    fn unbind_network(&mut self) -> io::Result<()>;
    /// Ask logind for the reboot that kexecs.
    fn reboot(&mut self) -> Outcome;
    /// Unload the kernel, then read whether one is still loaded.
    fn unload(&mut self) -> io::Result<bool>;
}

/// How the end ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Ended {
    /// logind took the reboot, or may have: the guard watches it.
    Handed,
    /// The entry stopped, and no kernel is loaded.
    Refused(Refusal),
    /// The entry stopped and a kernel may still be loaded: power off.
    PowerOff(Refusal),
}

/// Leave with `why`: the RAM disk overwritten with zeros, since its
/// configuration holds the keys (after the load it is empty already), then
/// whatever is loaded unloaded.
fn back(m: &mut impl Machine, why: Refusal) -> Ended {
    m.zero_ram_disk();
    match m.unload() {
        Ok(false) => Ended::Refused(why),
        Ok(true) | Err(_) => Ended::PowerOff(why),
    }
}

fn stopped(what: &str) -> Refusal {
    let text = format!("{what}; the volume is closed, so mount it again to try again");
    Refusal::new("end", text)
}

/// The end, in the order of this module's docs.
pub fn finish(m: &mut impl Machine) -> Ended {
    if let Err(e) = m.start_guard() {
        return back(m, stopped(&format!("the unload guard did not report in: {e}")));
    }
    m.kill_shells();
    if m.cancelled() {
        return back(m, stopped("stopped by a signal"));
    }
    if !m.guard_alive() {
        return back(m, stopped("the unload guard ended or was stopped before the load"));
    }
    let loaded = m.load();
    m.zero_ram_disk();
    if let Err(e) = loaded {
        return back(m, stopped(&nails_enter::load::refusal(&e).text));
    }
    if m.cancelled() {
        return back(m, stopped("stopped by a signal"));
    }
    if let Err(e) = m.unbind_network() {
        return back(m, stopped(&format!("a network function did not let go: {e}")));
    }
    if m.cancelled() {
        return back(m, stopped("stopped by a signal"));
    }
    m.kill_shells();
    if !m.guard_alive() {
        return back(m, stopped("the unload guard ended or was stopped before the restart"));
    }
    match m.reboot() {
        Outcome::Done | Outcome::Unknown => Ended::Handed,
        Outcome::Refused => back(m, stopped("logind refused the restart")),
    }
}

#[cfg(test)]
#[path = "finish_tests.rs"]
mod tests;
