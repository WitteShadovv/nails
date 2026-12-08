// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The two ends a session asks for. `deactivate` asks systemd for the
//! orderly power-off. `emergency` powers off at once ([`panic_off`]): it
//! starts `sync()` on a thread of its own, waits for it at most
//! [`SYNC_WAIT`], then calls `reboot(RB_POWER_OFF)`, with no prompt, no
//! record and no systemctl. A sync stuck on a dead mount never holds the
//! power-off back, since nobody joins its thread.
//!
//! The entry powers off the same way when it stops with the volume's keys
//! in this computer's memory ([`off_first`], [`off_then_unload`]): the
//! power-off comes first, an unload only when the power-off returned, and
//! any word only after both. A word written first could hold the power-off
//! back for as long as the terminal is stopped, and an unload first would
//! take away the loaded image, the one sign of the keys that outlives
//! `activate`: the unload guard powers off for it if `activate` dies before
//! the power is cut. The unload guard powers off the same way when it stops
//! with an image loaded ([`off_then_unload`]), and `activate --cancel` when
//! it finds a kernel loaded ([`cancel`]). A power-off is the only end
//! that takes the keys with it: the kernel frees a loaded image's memory as
//! it is, so an unload wipes nothing.

use nails_teardown::whole_root::tools::{self, Outcome, TOOL_BUDGET};
use std::io;
use std::sync::mpsc;
use std::time::Duration;

/// How long the power-off waits for the sync.
pub const SYNC_WAIT: Duration = Duration::from_secs(1);

/// The machine's two acts, a seam for the tests: they never sync or power
/// off for real.
pub trait Power {
    /// `sync()`, which may never return.
    fn sync(&self);
    /// `reboot(RB_POWER_OFF)`: only its error returns.
    fn power_off(&self) -> io::Error;
}

/// The running kernel.
#[derive(Debug, Clone, Copy)]
pub struct Real;

impl Power for Real {
    fn sync(&self) {
        rustix::fs::sync();
    }

    fn power_off(&self) -> io::Error {
        match rustix::system::reboot(rustix::system::RebootCommand::PowerOff) {
            Ok(()) => io::Error::other("the power-off returned"),
            Err(e) => e.into(),
        }
    }
}

/// Sync for at most [`SYNC_WAIT`], then power off: the power-off's error,
/// if it returns at all.
pub fn panic_off<P: Power + Clone + Send + 'static>(power: &P) -> io::Error {
    let (done, synced) = mpsc::channel();
    let job = power.clone();
    let started = std::thread::Builder::new().spawn(move || {
        job.sync();
        // The power-off may have stopped waiting already.
        match done.send(()) {
            Ok(()) | Err(_) => {}
        }
    });
    if started.is_ok() {
        // Synced, or the wait is over: power off either way.
        match synced.recv_timeout(SYNC_WAIT) {
            Ok(()) | Err(_) => {}
        }
    }
    power.power_off()
}

/// Power off, and only when the power-off returned call `unload`, best
/// effort: the power-off's error. Until the power is cut the image stays
/// loaded, for the unload guard to see; once the power-off has failed, the
/// unload keeps a later restart from booting it.
pub fn off_then_unload<P: Power + Clone + Send + 'static>(
    power: &P,
    unload: impl FnOnce() -> io::Result<()>,
) -> io::Error {
    let error = panic_off(power);
    match unload() {
        Ok(()) | Err(_) => {}
    }
    error
}

/// The end of an entry that stopped with the volume's keys in this
/// computer's memory, because of `why`: the power-off first
/// ([`off_then_unload`]), and the words, through `say`, only when it
/// returned.
pub fn off_first<P: Power + Clone + Send + 'static>(
    power: &P,
    unload: impl FnOnce() -> io::Result<()>,
    mut say: impl FnMut(&str),
    why: &crate::Refusal,
) {
    let error = off_then_unload(power, unload);
    say(&why.to_string());
    say(&not_off(&error));
}

/// What the operator reads when a power-off returned with `error`.
fn not_off(error: &io::Error) -> String {
    format!("the power-off did not happen: {error}; switch this computer off by hand")
}

/// `activate --cancel`: with no kernel loaded (`loaded` reads `false`) there
/// is nothing to do. One that is loaded may be the image of an entry that
/// stopped, whose RAM disk holds the volume's keys, and an unload frees
/// them as they are: so it is unloaded, best effort, and the machine powers
/// off. Nothing else watches such an image, so the unload comes first here,
/// and a power-off that did not happen leaves nothing a restart would boot.
/// When `kexec_loaded` does not read, nothing is done, and the refusal names
/// `emergency`.
pub fn cancel<P: Power + Clone + Send + 'static>(
    power: &P,
    loaded: impl FnOnce() -> io::Result<bool>,
    unload: impl FnOnce() -> io::Result<()>,
) -> Result<(), crate::Refusal> {
    match loaded() {
        Ok(false) => Ok(()),
        Ok(true) => {
            match unload() {
                Ok(()) | Err(_) => {}
            }
            Err(crate::Refusal::new("cancel", not_off(&panic_off(power))))
        }
        Err(e) => {
            let text = format!(
                "cannot read whether a kernel is loaded: {e}; if an entry stopped halfway, \
                 power off with `emergency`"
            );
            Err(crate::Refusal::new("cancel", text))
        }
    }
}

/// Ask systemd for the orderly power-off.
pub fn deactivate() -> Result<(), crate::Refusal> {
    let refused = |why: &str| crate::Refusal::new("deactivate", format!("{why}; use `emergency`"));
    let systemctl = tools::find(None, "systemctl").ok_or_else(|| refused("no systemctl"))?;
    match tools::run(&systemctl, &["poweroff"], TOOL_BUDGET) {
        Outcome::Done => Ok(()),
        Outcome::Refused | Outcome::Unknown => Err(refused("systemd did not take the power-off")),
    }
}

#[cfg(test)]
#[path = "power_tests.rs"]
mod tests;
