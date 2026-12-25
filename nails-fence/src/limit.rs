// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The limits of a power-off: how long the last acts before it may take
//! ([`at_most`]), and how long it may take itself ([`start`]).
//!
//! `reboot(RB_POWER_OFF)` can hang for good. Before the power goes off, the
//! kernel calls every reboot notifier, waits for every driver probe that
//! still runs (`wait_for_device_probe`), then takes each device's lock and
//! calls its driver's shutdown method (`kernel/reboot.c`,
//! `drivers/base/core.c`). None of these waits has a limit, and a second
//! `reboot(2)` waits for the first. The keys then stay in memory with the
//! session still on the screen.
//!
//! The last resort is `b` in `/proc/sysrq-trigger`. It restarts the computer
//! at once (`emergency_restart`): no sync, no notifier, no driver, no lock
//! that a hung power-off holds. The file asks neither `kernel.sysrq` nor
//! lockdown (`drivers/tty/sysrq.c`). The firmware then starts the decoy.
//! RAM keeps its contents over a restart, so this is worse than a power-off.
//! It is better than one that hangs, which leaves the session running.
//!
//! It runs on a thread of the process that powers off, so that process has
//! to live until the limit. The kernel stops no process for a power-off, but
//! systemd may: the tripwire's watchdog, a unit's stop, or an orderly
//! shutdown that a lid's close or the window began beside it. So [`start`]
//! has the process ignore every signal but SIGKILL and SIGSTOP, which nobody
//! can. systemd sends SIGKILL when a stop takes too long. The units that run
//! such a program (the tripwire, `nails listen` and `nails refence`) wait
//! longer than [`LIMIT`] before that (nails-init's `posture_tests.rs`).
//! Two waits are shorter: systemd-shutdown's, whose SIGKILL to every process
//! comes ten seconds after its SIGTERM, and that of a login session's scope
//! or a user's manager when such a shutdown stops it. There the shutdown's
//! hook, which is nails-init, starts a limit of its own.
//!
//! From systemd 257 on, systemd-shutdown first gives Ctrl+Alt+Del back to the
//! kernel, and that `reboot(2)` waits for a power-off that hangs. So it does
//! not get as far as its SIGKILL, and the limit of a program it would end
//! holds. But it does not get as far as the hook either. When the SIGKILL of
//! the scope has ended the program before, nothing restarts the computer.
//!
//! The file is open before the power-off starts. The lock of the process's
//! memory is started before it too, but nobody waits for it. Once the lock is
//! done the restart needs no disk. When the kernel has stopped the
//! other processors, for the firmware's own power-off, no program runs any
//! more and nothing limits it. nails-init has no last resort before `/proc`
//! is mounted and for the moment in which `/proc` moves into the hidden root,
//! since the file is opened by its path when the power-off begins.

use rustix::mm::{MlockAllFlags, mlockall};
use std::{fs::OpenOptions, io::Write, sync::mpsc, thread, time::Duration};

/// How long a power-off may take from its first act on, the sync included,
/// before the computer restarts instead. It is a choice. The kernel gives
/// helper programs five seconds, and an NVMe drive the time the drive asks
/// for, from 5 to 60 seconds. Hard disks stop one after the other, with no
/// limit in all. A computer that needs longer than this restarts although
/// its power-off works. A longer limit would leave the keys of a hung one in
/// memory for longer. Whoever sits at the computer is told to hold the power
/// button after three seconds, so this serves someone who is gone.
pub const LIMIT: Duration = Duration::from_secs(30);

/// Work for a thread of its own: it may never return.
pub type Job = Box<dyn FnOnce() + Send>;

/// A limit that runs. Dropped, it ends without the restart.
pub type Limited = mpsc::Sender<()>;

/// Run each of `jobs` on a thread of its own and wait for them, for at most
/// `wait` in all. A job that takes longer is left to itself, and one whose
/// thread does not start is not waited for.
pub fn at_most(wait: Duration, jobs: Vec<Job>) {
    let (running, ended) = mpsc::channel::<()>();
    for job in jobs {
        let running = running.clone();
        drop(thread::Builder::new().spawn(move || {
            job();
            drop(running);
        }));
    }
    drop(running);
    // Nothing is ever sent: the wait ends with the last job or with `wait`.
    let _waited = ended.recv_timeout(wait);
}

/// Run `restart` on a thread of its own once `limit` has passed, unless the
/// value returned here was dropped before. `nails` drops it when the
/// power-off returned an error: that one did not begin, and restarts
/// nothing. nails-init never does, since it has nobody to return to: there
/// the restart also ends a power-off and a halt that both returned.
pub fn after(limit: Duration, restart: Job) -> Limited {
    let (running, ended) = mpsc::channel();
    drop(thread::Builder::new().spawn(move || {
        if ended.recv_timeout(limit) == Err(mpsc::RecvTimeoutError::Timeout) {
            restart();
        }
    }));
    running
}

/// Start the real limit, as the first act of a power-off: [`LIMIT`], then
/// the restart. No test calls it. A kernel without the file has no last
/// resort. Nobody waits for the lock of the memory, which reads what is not
/// in memory yet from a disk: without it the restart may still work.
#[must_use = "dropping it ends the limit"]
pub fn start() -> Limited {
    crate::sys::ignore_signals();
    let trigger = OpenOptions::new().write(true).open("/proc/sysrq-trigger");
    let restart = || drop(trigger.and_then(|mut file| file.write_all(b"b")));
    let limited = after(LIMIT, Box::new(restart));
    drop(thread::Builder::new().spawn(|| mlockall(MlockAllFlags::CURRENT)));
    limited
}

#[cfg(test)]
#[path = "limit_tests.rs"]
mod tests;
