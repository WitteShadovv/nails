// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Nix for `init`, stopped together with `init`.
//!
//! Nix runs as root and builds for minutes. It starts in a process group of
//! its own, so the terminal's interrupt reaches `init` alone. While Nix runs,
//! SIGINT, SIGTERM and SIGHUP make `init` send SIGTERM to that whole group,
//! SIGKILL [`GRACE`] later while Nix still runs, and SIGKILL once more when
//! Nix has ended, before it is reaped (so its pid still names the group): a
//! process of the group that ignores SIGTERM ends too. So a signal to
//! `init`'s pid alone (from systemd or `kill`) also stops Nix and every
//! process still in its group. While a password is typed they end the prompt
//! and `init`, once the terminal is set back. At any other time they end
//! `init` at once, as their default action. Should `init` end without
//! stopping Nix, as by SIGKILL, the kernel sends Nix SIGTERM
//! (PR_SET_PDEATHSIG), and Nix stops its builds. A process that left the
//! group, and a Nix that ignores SIGTERM after a SIGKILL of `init`, are not
//! signalled again; Nix's builders are Nix's to end.

use rustix::process::{WaitId, WaitIdOptions};
use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// How long Nix's group has after SIGTERM before SIGKILL.
pub const GRACE: Duration = Duration::from_secs(10);

/// How often the wait looks at Nix and at the flag.
const TICK: Duration = Duration::from_millis(50);

/// The flag that SIGINT, SIGTERM and SIGHUP set while Nix runs or a password
/// is typed.
#[derive(Debug, Clone, Default)]
pub struct Stop {
    set: Arc<AtomicBool>,
    /// Set outside [`Stop::noted`]: a signal then takes its default action.
    outside: Arc<AtomicBool>,
}

/// The signals that stop `init`.
const SIGNALS: [i32; 3] =
    [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM, signal_hook::consts::SIGHUP];

impl Stop {
    /// Read SIGINT, SIGTERM and SIGHUP into a new flag within [`Stop::noted`];
    /// at any other time they end `init` as their default action does.
    pub fn install() -> io::Result<Self> {
        let stop = Self::default();
        stop.outside.store(true, Ordering::SeqCst);
        for signal in SIGNALS {
            signal_hook::flag::register_conditional_default(signal, Arc::clone(&stop.outside))?;
            signal_hook::flag::register(signal, Arc::clone(&stop.set))?;
        }
        Ok(stop)
    }

    /// Whether a signal arrived.
    pub fn is_set(&self) -> bool {
        self.set.load(Ordering::SeqCst)
    }

    /// Set the flag, as a signal would.
    pub fn set(&self) {
        self.set.store(true, Ordering::SeqCst);
    }

    /// Do `work`, during which a signal only sets the flag.
    pub fn noted<T>(&self, work: impl FnOnce() -> T) -> T {
        self.outside.store(false, Ordering::SeqCst);
        let done = work();
        self.outside.store(true, Ordering::SeqCst);
        done
    }
}

/// Start `command` in a process group of its own, with SIGTERM when this
/// process ends.
#[allow(unsafe_code)]
fn own_group(command: &mut Command) {
    command.process_group(0);
    let parent = rustix::process::getpid();
    // SAFETY: the closure runs in the child between fork and exec. prctl(2),
    // getppid(2) and signal(2) with SIG_DFL and SIG_IGN are
    // async-signal-safe; it allocates nothing (the error is a constant kind)
    // and touches no shared state.
    unsafe {
        command.pre_exec(move || {
            // The child holds init's handlers until exec: a SIGTERM from the
            // death signal below would only set a flag in its copy.
            for signal in SIGNALS {
                if libc::signal(signal, libc::SIG_DFL) == libc::SIG_ERR {
                    return Err(io::Error::last_os_error());
                }
            }
            let term = Some(rustix::process::Signal::TERM);
            rustix::process::set_parent_process_death_signal(term)?;
            // The parent may have ended before the line above: then nothing
            // would ever send the signal.
            if rustix::process::getppid() != Some(parent) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            // In a background group, a write to a terminal with `tostop` set
            // would stop Nix.
            if libc::signal(libc::SIGTTOU, libc::SIG_IGN) == libc::SIG_ERR {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// How a run of Nix ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Ended {
    /// Nix printed this on its standard output and succeeded.
    Done(String),
    /// Nix failed, as this says.
    Failed(String),
    /// A signal stopped `init`, which ended Nix's process group.
    Stopped,
}

/// Run `command` (Nix) in a group of its own until it ends, or until `stop`
/// is set, when its group is ended.
pub fn run(command: Command, stop: &Stop) -> Ended {
    run_with(command, stop, GRACE)
}

/// [`run`], with SIGKILL `grace` after SIGTERM.
fn run_with(command: Command, stop: &Stop, grace: Duration) -> Ended {
    stop.noted(|| if stop.is_set() { Ended::Stopped } else { started(command, stop, grace) })
}

/// [`run_with`] once the signals are read into `stop`.
fn started(mut command: Command, stop: &Stop, grace: Duration) -> Ended {
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::inherit());
    own_group(&mut command);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => return Ended::Failed(format!("cannot start nix: {e}")),
    };
    let reader = child.stdout.take().map(|mut stdout| {
        std::thread::spawn(move || {
            let mut out = Vec::new();
            stdout.read_to_end(&mut out).map(|_| out)
        })
    });
    let group = rustix::process::Pid::from_child(&child);
    let mut termed: Option<Instant> = None;
    let mut ended = false;
    #[cfg(test)]
    let begun = Instant::now();
    // Nix is reaped only after this loop: until then its pid names its group,
    // even once it has ended, and no other process can take that pid.
    let looked = loop {
        // Under test alone: a change that never ends this wait fails its
        // test in a bounded time instead of hanging it.
        #[cfg(test)]
        tests::within_bound(begun);
        if !ended {
            let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
            match rustix::process::waitid(WaitId::Pid(group), options) {
                Ok(status) => ended = status.is_some(),
                Err(e) => break Err(e),
            }
        }
        // A process left in the group may hold the output open.
        let read = reader.as_ref().is_none_or(std::thread::JoinHandle::is_finished);
        if (ended && read) || (ended && stop.is_set()) {
            break Ok(());
        }
        if stop.is_set() {
            match termed {
                None => {
                    termed = Some(Instant::now());
                    let _sent = rustix::process::kill_process_group(group, signal(false));
                }
                Some(at) if !ended && at.elapsed() >= grace => {
                    let _sent = rustix::process::kill_process_group(group, signal(true));
                }
                Some(_) => {}
            }
        }
        std::thread::sleep(TICK);
    };
    if stop.is_set() || looked.is_err() {
        // Whatever of the group ignored SIGTERM, before Nix is reaped.
        let _sent = rustix::process::kill_process_group(group, signal(true));
    }
    let status = child.wait();
    if stop.is_set() {
        return Ended::Stopped;
    }
    if let Err(e) = looked {
        return Ended::Failed(format!("cannot wait for nix: {e}"));
    }
    let status = match status {
        Ok(status) => status,
        Err(e) => return Ended::Failed(format!("cannot wait for nix: {e}")),
    };
    let out = match reader.map(std::thread::JoinHandle::join) {
        Some(Ok(Ok(out))) => out,
        Some(Ok(Err(e))) => return Ended::Failed(format!("cannot read nix's output: {e}")),
        Some(Err(_)) | None => return Ended::Failed("cannot read nix's output".to_string()),
    };
    if !status.success() {
        return Ended::Failed(format!("nix ended with {status}"));
    }
    match String::from_utf8(out) {
        Ok(text) => Ended::Done(text),
        Err(_) => Ended::Failed("nix printed no text".to_string()),
    }
}

/// SIGTERM, or SIGKILL once the grace is over.
fn signal(kill: bool) -> rustix::process::Signal {
    if kill { rustix::process::Signal::KILL } else { rustix::process::Signal::TERM }
}

#[cfg(test)]
#[path = "nix_run_tests.rs"]
mod tests;
