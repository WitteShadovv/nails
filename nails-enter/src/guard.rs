// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The guard: a process of its own, started from the same memory
//! copy of the program before the final load and holding no key, that
//! powers the machine off when a kernel is loaded and the shutdown that
//! kexecs into it is not under way. An image left loaded can turn a
//! later shutdown into an entry, and its RAM disk holds the keys. The guard
//! does not unload it and go on: the kernel frees an image's memory as it
//! is, so an unload would leave the keys in the free memory of a system
//! that keeps running, and only a power-off ends that. The program loads
//! nothing until the guard has reported in, running in a
//! process group of its own with its signal handling in place (nails-kexec's
//! `guard`): a guard that died unseen would leave the image unwatched.
//!
//! It is armed when it sees the shutdown under way ([`Seen::Preparing`]
//! `true`: logind reports `PreparingForShutdown`, or systemd reports the
//! system stopping); a look that begins [`ARM_WITHIN`] or more after its
//! start and sees no shutdown stops it ([`Act::Stop`]), and so does a
//! SIGTERM ([`Seen::Term`]) before it is armed. Once armed, only a live
//! logind that reports `false` again (the shutdown failed or was cancelled)
//! stops it; a logind that stops answering, or a SIGTERM, means the
//! shutdown is under way, and the guard leaves the image alone, or every
//! entry would end in a power-off. A SIGTERM that comes while systemd
//! reports the system stopping ([`Seen::TermWhileStopping`]) is the
//! shutdown stopping the session the guard runs in: the guard arms and
//! leaves in that one look, armed before or not. A guard that went on
//! waiting would hold up the session's stop until its timeout, when systemd
//! kills it: a wait on the screen, and lines in the decoy's log that a stock
//! shutdown does not leave. Its decision ([`decide`]) is a function of what
//! it saw.
//!
//! A guard that stops reads whether a kernel is loaded ([`stop`]), once and
//! without the kernel's kexec lock: with none loaded it ends and the system
//! runs on, and with one loaded, or when it cannot read that, the machine
//! powers off. It sends the kernel no unload before the power-off. The
//! program may still be on its way to the power-off call, which must find
//! the image or the machine going off, never a shutdown with the keys in free
//! memory; and an unload could meet the program's own load, which holds the
//! lock.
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
//!   one past logind while logind holds the entry's power-off (on PID 1
//!   directly). One logind takes first makes logind refuse the entry's
//!   power-off, and the program powers off, when the program reads that answer.
//!   When the power-off call's outcome is unknown instead (`busctl` overran its
//!   budget or died by a signal), the program leaves the end to the guard
//!   (nails-kexec's `finish`), and the guard, armed by the soft-reboot's
//!   stopping system, leaves with the image loaded: a second fault, and
//!   root's soft-reboot first.
//! - A guard gone after the program's last look at it. The program looks at
//!   the guard right before the load and again right before the power-off call
//!   (nails-kexec's `guard`), and not after. A guard that root kills between
//!   that last look and the call, that is killed after the call (by root or
//!   the kernel's OOM killer), or that root stops once the program has
//!   ended, leaves the image unwatched: the shutdown still boots it, but a
//!   shutdown cancelled or failed after logind took the call, or a call
//!   whose outcome is unknown, then leaves it loaded. While the first unit
//!   of nails-kexec's `handover` runs, a later restart powers off. So does a
//!   later power-off, but one within [`ARM_WITHIN`] of the call boots it.
//!   Without that unit a later restart boots it.
//! - One kill that takes the program and the guard together after the load (a
//!   kill of their control group, as systemd-oomd or `systemctl kill` sends):
//!   one act, not two faults. The image stays loaded. That unit was not told of
//!   the program's power-off yet, so it powers off at a later restart and at a
//!   later power-off alike. Without it a later restart boots the image.
//! - A stopped guard. One that root stops while the program still runs is held
//!   only until the program ends: the program's exit orphans the guard's process group, and
//!   the kernel sends a stopped orphaned group SIGHUP, which the guard
//!   ignores, and SIGCONT. Each needs root or the OOM killer, and one of
//!   those faults on top.
//! - A guard held without a signal. The program's look sees a guard that
//!   ended or that a signal stopped. One that root holds under a tracer (a
//!   debugger's stop, or a zombie its tracer has not reaped) or in a frozen
//!   cgroup (`systemctl freeze` of its unit) reads as running, at the looks
//!   and after them, and watches nothing for as long as root holds it: the
//!   same gap as a guard killed after the last look, and as rare.
//! - The program killed before the kernel holds the image. From the
//!   configuration's forming to the end of the final load the keys are in
//!   the RAM disk's memory file and, during the load, in the kernel's own
//!   copy. A SIGKILL of the program in that time (by root or the OOM killer)
//!   frees both as they are, and the guard, which sees no image, ends: the
//!   keys stay in the free memory of a system that keeps running, unless
//!   its kernel clears freed memory (`init_on_free=1`), and a compressed
//!   copy in a zram swap even then.

use std::io;
use std::time::Duration;

/// How long logind has to report the shutdown. It covers everything from
/// the guard's start to the power-off call (nails-kexec's `finish`: the
/// kills and the final load of the kernel and its RAM disk) and then
/// logind's answer. Those steps take a fraction of a second in a VM and
/// seconds on real hardware; 30 s leaves room for a slow disk.
/// A longer time only delays the power-off of a guard whose shutdown never
/// came; which end it takes stays the same.
pub const ARM_WITHIN: Duration = Duration::from_secs(30);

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
    /// Stop watching: the shutdown that would boot the image is not under
    /// way ([`stop`]).
    Stop,
    /// Leave: the shutdown is under way.
    Leave,
}

/// The guard's next act, and whether it is armed, after it saw `seen`,
/// `elapsed` after its start, armed or not.
pub fn decide(armed: bool, elapsed: Duration, seen: Seen) -> (bool, Act) {
    let late = elapsed >= ARM_WITHIN;
    match (armed, seen) {
        (_, Seen::TermWhileStopping) => (true, Act::Leave),
        (true, Seen::Preparing(false)) => (true, Act::Stop),
        (true, Seen::NoAnswer | Seen::Term) => (true, Act::Leave),
        (_, Seen::Preparing(true)) => (true, Act::Wait),
        (false, Seen::Term) => (false, Act::Stop),
        (false, Seen::Preparing(false) | Seen::NoAnswer) if late => (false, Act::Stop),
        (false, _) => (false, Act::Wait),
    }
}

/// How the guard ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// It left the image for the shutdown.
    Left,
    /// It stopped with no image loaded: the system runs on.
    Clean,
    /// It stopped with an image loaded, or could not read whether one is:
    /// power off.
    PowerOff,
}

/// The guard's stop, when the shutdown that would boot the image is not
/// under way: with no image loaded (`loaded` reads `false`) it ends, and
/// with one loaded, or unreadable, the machine must power off, since the
/// image's RAM disk holds the keys and an unload would only free them as
/// they are.
pub fn stop(loaded: impl FnOnce() -> io::Result<bool>) -> End {
    match loaded() {
        Ok(false) => End::Clean,
        Ok(true) | Err(_) => End::PowerOff,
    }
}

/// Watch until the guard leaves or stops: `look` sees, `loaded` reads
/// whether an image is loaded, `clock` tells the time since the start and
/// `pause` waits between looks.
pub fn watch(
    mut look: impl FnMut() -> Seen,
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
            Act::Stop => return stop(loaded),
        }
    }
}

#[cfg(test)]
#[path = "guard_tests.rs"]
mod tests;
