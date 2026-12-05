// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The two ends a session asks for. `deactivate` asks systemd for the
//! orderly power-off. `emergency` powers off at once ([`panic_off`]): it
//! starts `sync()` on a thread of its own, waits for it at most
//! [`SYNC_WAIT`], then calls `reboot(RB_POWER_OFF)`, with no prompt, no
//! record and no systemctl. A sync stuck on a dead mount never holds the
//! power-off back, since nobody joins its thread.
//!
//! The unload guard powers off the same way when an image it could not
//! unload holds the keys.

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
