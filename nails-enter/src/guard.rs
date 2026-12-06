// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The unload guard: a process of its own, started from the same memory
//! copy of the program before the final load and holding no key, that
//! unloads the kernel unless the shutdown that kexecs into it is under way.
//! An image left loaded would turn any later reboot into an entry. The
//! program loads nothing until the guard has reported in, running in a
//! process group of its own with its signal handling in place (nails-kexec's
//! `guard`): a guard that died unseen would leave the image unwatched.
//!
//! It is armed when it sees the shutdown under way ([`Seen::Preparing`]
//! `true`: logind reports `PreparingForShutdown`, or systemd reports the
//! system stopping) within [`ARM_WITHIN`] of its start; until then a
//! SIGTERM ([`Seen::Term`]), or no arming in time, unloads. Once armed, only
//! a live logind that reports `false` again (the shutdown failed or was
//! cancelled) unloads; a logind that stops answering, or a SIGTERM, means
//! the shutdown is under way, and the guard leaves without an unload, or
//! every entry would fall back to a plain reboot. A SIGTERM that comes while
//! systemd reports the system stopping ([`Seen::TermWhileStopping`]) is the
//! shutdown stopping the session the guard runs in: the guard arms and
//! leaves in that one look, armed before or not. A guard that went on
//! waiting would hold up the session's stop until its timeout, when systemd
//! kills it: a wait on the screen, and lines in the decoy's log that a stock
//! shutdown does not leave. Its decision ([`decide`]) is a function of what
//! it saw. When an unload fails, or leaves an image loaded, the guard powers
//! off: the image's RAM disk holds the keys by then.
//!
//! What the guard does not cover:
//!
//! - A guard armed by logind alone. While a delay inhibitor is held (any
//!   user may hold one; the entry refuses only blocking ones), logind
//!   reports `PreparingForShutdown` before systemd stops anything, for up to
//!   its `InhibitDelayMaxSec`. An armed guard that then gets no answer once,
//!   or a SIGTERM, leaves before the shutdown has begun, and the image stays
//!   loaded if that delayed shutdown then never starts (logind restarted or
//!   crashed in the delay): two faults, and none an unprivileged user can
//!   cause.
//! - A soft-reboot. It keeps the running kernel, and with it the loaded
//!   image; a guard armed by its stopping system leaves. Only root can start
//!   one past logind while logind holds the entry's reboot (on PID 1
//!   directly). One logind takes first makes logind refuse the entry's
//!   reboot, and the program unloads, when the program reads that answer.
//!   When the reboot call's outcome is unknown instead (`busctl` overran its
//!   budget or died by a signal), the program leaves the end to the guard
//!   (nails-kexec's `finish`), and the guard, armed by the soft-reboot's
//!   stopping system, leaves with the image loaded: a second fault, and
//!   root's soft-reboot first.
//! - A guard gone after the program's last look at it. The program looks at
//!   the guard right before the load and again right before the reboot call
//!   (nails-kexec's `guard`), and not after. A guard that root kills between
//!   that last look and the call, that is killed after the call (by root or
//!   the kernel's OOM killer), or that root stops once the program has
//!   ended, leaves the image unwatched: the shutdown still boots it, but a
//!   shutdown cancelled or failed after logind took the call, or a call
//!   whose outcome is unknown, then leaves it loaded for a later reboot. A
//!   guard root stops while the program still runs is held only until the
//!   program ends: the program's exit orphans the guard's process group, and
//!   the kernel sends a stopped orphaned group SIGHUP, which the guard
//!   ignores, and SIGCONT. Each needs root or the OOM killer, and one of
//!   those faults on top.
//! - A guard held without a signal. The program's look sees a guard that
//!   ended or that a signal stopped. One that root holds under a tracer (a
//!   debugger's stop, or a zombie its tracer has not reaped) or in a frozen
//!   cgroup (`systemctl freeze` of its unit) reads as running, at the looks
//!   and after them, and watches nothing for as long as root holds it: the
//!   same gap as a guard killed after the last look, and as rare.

use std::io;
use std::time::Duration;

/// How long logind has to report the shutdown.
pub const ARM_WITHIN: Duration = Duration::from_secs(10);

/// How often the guard looks.
pub const POLL: Duration = Duration::from_millis(100);

/// What the guard saw in one look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    /// logind answered `PreparingForShutdown`.
    Preparing(bool),
    /// logind did not answer.
    NoAnswer,
    /// A SIGTERM arrived.
    Term,
    /// A SIGTERM arrived, and systemd reports the system stopping.
    TermWhileStopping,
}

/// What the guard does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// Look again.
    Wait,
    /// Unload the image.
    Unload,
    /// Leave: the shutdown is under way.
    Leave,
}

/// The guard's next act, and whether it is armed, after it saw `seen`,
/// `elapsed` after its start, armed or not.
pub fn decide(armed: bool, elapsed: Duration, seen: Seen) -> (bool, Act) {
    let late = elapsed >= ARM_WITHIN;
    match (armed, seen) {
        (_, Seen::TermWhileStopping) => (true, Act::Leave),
        (true, Seen::Preparing(false)) => (true, Act::Unload),
        (true, Seen::NoAnswer | Seen::Term) => (true, Act::Leave),
        (_, Seen::Preparing(true)) => (true, Act::Wait),
        (false, Seen::Term) => (false, Act::Unload),
        (false, Seen::Preparing(false) | Seen::NoAnswer) if late => (false, Act::Unload),
        (false, _) => (false, Act::Wait),
    }
}

/// How the guard ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// It left the image for the shutdown.
    Left,
    /// It unloaded the image, and none is loaded.
    Unloaded,
    /// The unload failed or left an image: power off.
    PowerOff,
}

/// Watch until the guard leaves or unloads: `look` sees, `unload` unloads,
/// `loaded` reads whether an image is loaded, `clock` tells the time since
/// the start and `pause` waits between looks.
pub fn watch(
    mut look: impl FnMut() -> Seen,
    unload: impl FnOnce() -> io::Result<()>,
    loaded: impl FnOnce() -> io::Result<bool>,
    clock: impl Fn() -> Duration,
    pause: impl Fn(),
) -> End {
    let mut armed = false;
    loop {
        let (now_armed, act) = decide(armed, clock(), look());
        armed = now_armed;
        match act {
            Act::Wait => pause(),
            Act::Leave => return End::Left,
            Act::Unload => {
                return match unload().and_then(|()| loaded()) {
                    Ok(false) => End::Unloaded,
                    Ok(true) | Err(_) => End::PowerOff,
                };
            }
        }
    }
}

#[cfg(test)]
#[path = "guard_tests.rs"]
mod tests;
