// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The two ends a session asks for. `deactivate` asks systemd for the
//! orderly power-off. `emergency` powers off at once ([`panic_off`]): it
//! starts `sync()` and the wake alarm's clear ([`clear_alarm_in`]) on a
//! thread each, waits for both at most [`SYNC_WAIT`] in all, then calls
//! `reboot(RB_POWER_OFF)`, with no prompt, no record and no systemctl. A
//! sync stuck on a dead mount, or a clock that does not answer, never holds
//! the power-off back, since nobody joins their threads. The chord, the lid
//! and every error of the listener end the same way (`crate::endings`).
//!
//! A power-off that hangs in the kernel, in a driver for example, restarts
//! the computer after [`limit::LIMIT`] instead of leaving the session on.
//! While that limit runs the file [`POWER_OFF_BEGUN`] is there, so the
//! window does not ask systemd for a second power-off beside it.
//!
//! The clear is nails-init's power-off hook's: in a session, where
//! nails-init keeps the RTC wake alarm the entry found in
//! [`KEPT_ALARM`], an alarm that differs from it was set in the session and
//! is cleared, so the machine does not start by itself later. Outside a
//! session there is no kept alarm and nothing is cleared.
//!
//! The entry powers off the same way when it stops with the volume's keys
//! in this computer's memory ([`off_first`], [`off_then_unload`]): the
//! power-off comes first, an unload only when the power-off returned, and
//! any word only after both. A word written first could hold the power-off
//! back for as long as the terminal is stopped, and an unload first would
//! take away the loaded image, the one sign of the keys that outlives
//! `activate`: the guard powers off for it if `activate` dies before
//! the power is cut. The guard powers off the same way when it stops
//! with an image loaded ([`off_then_unload`]), and `activate --cancel` when
//! it finds a kernel loaded ([`cancel`]). A power-off is the only end
//! that takes the keys with it: the kernel frees a loaded image's memory as
//! it is, so an unload wipes nothing.

use nails_api::kexec_session::POWER_OFF_BEGUN;
use nails_fence::limit::{self, Job, Limited};
use nails_sys::tools::{self, Outcome, TOOL_BUDGET};
use std::io;
use std::path::Path;
use std::time::Duration;

/// How long the power-off waits for the sync and the alarm's clear.
pub const SYNC_WAIT: Duration = Duration::from_secs(1);

/// The RTC's wake alarm, below the root (nails-init's `hook::WAKEALARM`).
pub const WAKEALARM: &str = "sys/class/rtc/rtc0/wakealarm";

/// The alarm the entry found, which nails-init keeps in the session's
/// tmpfs `/run` (nails-init's `hook::KEPT_ALARM`).
pub const KEPT_ALARM: &str = "run/nails-wakealarm";

/// The kernel log's line when [`clear_alarm_in`] cleared an alarm, which
/// the distribution cells read on the serial console.
pub const ALARM_CLEARED: &str = "quick ending: wake alarm cleared";

/// The machine's acts, a seam for the tests: they never sync, power off or
/// restart for real.
pub trait Power {
    /// `sync()`, which may never return.
    fn sync(&self);
    /// `reboot(RB_POWER_OFF)`: only its error returns.
    fn power_off(&self) -> io::Error;
    /// Clear a wake alarm the session set ([`clear_alarm_in`]), which may
    /// never return; what it finds never stops the power-off.
    fn clear_alarm(&self);
    /// Start the limit of the power-off ([`limit::start`]), after which the
    /// computer restarts.
    fn limit(&self) -> Limited;
}

/// The running kernel.
#[derive(Debug, Clone, Copy)]
pub struct Real;

impl Power for Real {
    fn sync(&self) {
        rustix::fs::sync();
    }

    fn power_off(&self) -> io::Error {
        let returned = rustix::system::reboot(rustix::system::RebootCommand::PowerOff);
        // It returned, so it did not begin.
        drop(std::fs::remove_file(POWER_OFF_BEGUN));
        match returned {
            Ok(()) => io::Error::other("the power-off returned"),
            Err(e) => e.into(),
        }
    }

    fn clear_alarm(&self) {
        clear_alarm_in(Path::new("/"));
    }

    fn limit(&self) -> Limited {
        let limited = limit::start();
        // In the tmpfs `/run`. A window that does not see it asks systemd.
        drop(std::fs::File::create(POWER_OFF_BEGUN));
        limited
    }
}

/// Clear the wake alarm below `root` when it differs from the one kept in
/// [`KEPT_ALARM`], and say so in the kernel's log, which alone reaches a
/// console this late. No kept alarm (no session, or no RTC) clears nothing,
/// and every error is let go: the power-off goes on whatever this finds.
pub fn clear_alarm_in(root: &Path) {
    let (alarm, kept) = (root.join(WAKEALARM), root.join(KEPT_ALARM));
    if let (Ok(now), Ok(kept)) = (std::fs::read(&alarm), std::fs::read(kept))
        && now != kept
        && std::fs::write(&alarm, "0").is_ok()
    {
        match std::fs::write(root.join("dev/kmsg"), format!("<5>{ALARM_CLEARED}\n")) {
            Ok(()) | Err(_) => {}
        }
    }
}

/// Sync and clear a wake alarm the session set, each on a thread of its own,
/// for at most [`SYNC_WAIT`] in all, then power off: the power-off's error,
/// if it returns at all. When all of it takes longer than [`Power::limit`]
/// gives, the computer restarts.
pub fn panic_off<P: Power + Clone + Send + 'static>(power: &P) -> io::Error {
    let _limited = power.limit();
    let job = |act: fn(&P)| -> Job {
        let power = power.clone();
        Box::new(move || act(&power))
    };
    limit::at_most(SYNC_WAIT, vec![job(P::clear_alarm), job(P::sync)]);
    power.power_off()
}

/// Power off, and only when the power-off returned call `unload`, best
/// effort: the power-off's error. Until the power is cut the image stays
/// loaded, for the guard to see; once the power-off has failed, the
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

/// What [`cancel`] asks on a terminal before it unloads and powers off.
pub const CANCEL_QUESTION: &str = "A kernel is loaded. This unloads it and powers this computer off at once, with no shutdown: what is not saved is lost. Type yes to go on:";

/// Ask [`CANCEL_QUESTION`] where `terminal` says a person answers; a program
/// that runs the cancel, the window's helper too, has asked already.
pub fn confirm_cancel(
    terminal: bool,
    say: impl FnOnce(&str),
    answer: impl FnOnce() -> io::Result<String>,
) -> Result<(), crate::Refusal> {
    if !terminal {
        return Ok(());
    }
    say(CANCEL_QUESTION);
    let refused = |text: String| crate::Refusal::new("not-confirmed", text);
    let answer =
        answer().map_err(|e| refused(format!("no answer: {e}; the kernel is still loaded")))?;
    if answer.trim() == "yes" {
        Ok(())
    } else {
        Err(refused("not confirmed; the kernel is still loaded, and this computer stays on".into()))
    }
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
    confirm: impl FnOnce() -> Result<(), crate::Refusal>,
    unload: impl FnOnce() -> io::Result<()>,
) -> Result<(), crate::Refusal> {
    match loaded() {
        Ok(false) => Ok(()),
        Ok(true) => {
            confirm()?;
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
