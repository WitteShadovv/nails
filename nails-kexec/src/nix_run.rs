// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Nix for `init`, stopped together with `init`.
//!
//! Nix runs as root and builds for minutes. It starts in a process group of
//! its own, so the terminal's interrupt reaches `init` alone. On SIGINT,
//! SIGTERM or SIGHUP, `init` sends SIGTERM to that whole group, and SIGKILL
//! when the group is still there [`GRACE`] later. So a signal to `init`'s pid
//! alone (from systemd or `kill`) also stops Nix and every process Nix
//! started in its group. Should `init` end without that, as by SIGKILL, the
//! kernel sends Nix SIGTERM (PR_SET_PDEATHSIG), and Nix stops its builds.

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

/// The flag that SIGINT, SIGTERM and SIGHUP set.
#[derive(Debug, Clone, Default)]
pub struct Stop(Arc<AtomicBool>);

impl Stop {
    /// Read SIGINT, SIGTERM and SIGHUP into a new flag. They are handled, not
    /// ignored, so Nix starts with their default actions.
    pub fn install() -> io::Result<Self> {
        use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
        let stop = Self::default();
        for signal in [SIGINT, SIGTERM, SIGHUP] {
            signal_hook::flag::register(signal, Arc::clone(&stop.0))?;
        }
        Ok(stop)
    }

    /// Whether a signal arrived.
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// Set the flag, as a signal would.
    pub fn set(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Start `command` in a process group of its own, with SIGTERM when this
/// process ends.
#[allow(unsafe_code)]
fn own_group(command: &mut Command) {
    command.process_group(0);
    let parent = rustix::process::getpid();
    // SAFETY: the closure runs in the child between fork and exec. prctl(2),
    // getppid(2) and signal(2) with SIG_IGN are async-signal-safe; it
    // allocates nothing (the error is a constant kind) and touches no shared
    // state.
    unsafe {
        command.pre_exec(move || {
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
    /// A signal stopped `init`, and Nix with it.
    Stopped,
}

/// Run `command` (Nix) in a group of its own until it ends, or until `stop`
/// is set, when its group is ended.
pub fn run(command: Command, stop: &Stop) -> Ended {
    run_with(command, stop, GRACE)
}

/// [`run`], with SIGKILL `grace` after SIGTERM.
fn run_with(mut command: Command, stop: &Stop, grace: Duration) -> Ended {
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::inherit());
    own_group(&mut command);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => return Ended::Failed(format!("cannot start nix: {e}")),
    };
    let Some(mut stdout) = child.stdout.take() else {
        return Ended::Failed("nix has no output".to_string());
    };
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        stdout.read_to_end(&mut out).map(|_| out)
    });
    let group = rustix::process::Pid::from_child(&child);
    let mut termed: Option<Instant> = None;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => {}
            Err(e) => break Err(e),
        }
        // Nix has not been waited for, so its pid still names its group.
        if stop.is_set() {
            match termed {
                None => {
                    termed = Some(Instant::now());
                    let _sent = rustix::process::kill_process_group(group, signal(false));
                }
                Some(at) if at.elapsed() >= grace => {
                    let _sent = rustix::process::kill_process_group(group, signal(true));
                }
                Some(_) => {}
            }
        }
        std::thread::sleep(TICK);
    };
    if stop.is_set() {
        // A process of the group may still hold the output open: it is not
        // waited for.
        return Ended::Stopped;
    }
    let status = match status {
        Ok(status) => status,
        Err(e) => return Ended::Failed(format!("cannot wait for nix: {e}")),
    };
    let out = match reader.join() {
        Ok(Ok(out)) => out,
        Ok(Err(e)) => return Ended::Failed(format!("cannot read nix's output: {e}")),
        Err(_) => return Ended::Failed("cannot read nix's output".to_string()),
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
