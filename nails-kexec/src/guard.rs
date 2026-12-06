// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The unload guard as a process: `activate` starts it from its own copy in
//! RAM ([`spawn`]), with the verb `guard`, in a process group of its own, so
//! that no hangup of the terminal reaches it, and with no descriptor of
//! `activate`'s, so it holds no key. It watches logind as
//! nails-enter's `guard` decides, with SIGTERM read and SIGHUP and SIGINT
//! ignored, and powers off when an unload fails or leaves an image loaded.
//!
//! What it sees ([`seen`]) starts from systemd's own state: a system that is
//! stopping is shutting down, whatever logind still answers. logind is
//! stopped early in the shutdown, often before the guard's next look after
//! the reboot call, and the operator's session, the guard's among it, gets
//! SIGTERM about then; read alone, either would unload the image the
//! shutdown is about to boot. So a stopping system arms the guard, and a
//! SIGTERM while systemd reports stopping is the shutdown stopping the
//! session: the guard leaves in that look, without an unload, armed before
//! or not, so the session's stop need not wait out its timeout. Only while
//! systemd does not report stopping does a SIGTERM count as one before the
//! shutdown (it unloads unless the guard is armed), and logind's
//! `PreparingForShutdown` decide.
//!
//! Each look ([`look`]) reads the SIGTERM flag before it asks systemd for
//! its state. systemd sends the session's SIGTERM only once it is stopping,
//! and a stopping system goes back to running only when its shutdown is
//! cancelled, so a flag read set means the state read after it says
//! `stopping`, and a SIGTERM that comes after the flag read is seen in the
//! next look, again with `stopping`. Read the other way round, a SIGTERM
//! that came while `systemctl` was still answering would meet the `running`
//! it answered before the shutdown began, and unload the image the shutdown
//! is about to boot.

use crate::power::{self, Real};
use nails_enter::guard::{self, End, Seen};
use nails_enter::{load, logind, memfd};
use nails_teardown::whole_root::tools;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// Start the guard from this process's own file, in a process group of its
/// own and without the standard streams.
pub fn spawn() -> io::Result<()> {
    let mut guard = Command::new(memfd::SELF_EXE);
    guard.arg0("copy").arg("guard").stdin(Stdio::null()).stdout(Stdio::null());
    guard.stderr(Stdio::null()).current_dir("/").process_group(0);
    guard.spawn().map(drop)
}

/// The guard's run, from its start: how it ended.
pub fn run() -> End {
    let term = Arc::new(AtomicBool::new(false));
    let sink = Arc::new(AtomicBool::new(false));
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
    let handled = [
        signal_hook::flag::register(SIGTERM, Arc::clone(&term)),
        signal_hook::flag::register(SIGHUP, Arc::clone(&sink)),
        signal_hook::flag::register(SIGINT, sink),
    ];
    // Without the handlers a signal would end it with the image loaded.
    if handled.iter().any(Result::is_err) {
        return unload_or_power_off();
    }
    let (busctl, systemctl) = (tools::find(None, "busctl"), tools::find(None, "systemctl"));
    let start = Instant::now();
    let each = || {
        look(
            || term.load(Ordering::SeqCst),
            || {
                let systemctl = systemctl.as_deref()?;
                tools::run_output_any_status(systemctl, &["is-system-running"], tools::TOOL_BUDGET)
            },
            || busctl.as_deref().and_then(logind::preparing_for_shutdown),
        )
    };
    let end = guard::watch(
        each,
        load::unload,
        || load::loaded(Path::new(load::KEXEC_LOADED)),
        || start.elapsed(),
        || std::thread::sleep(guard::POLL),
    );
    if end == End::PowerOff {
        power::panic_off(&Real);
    }
    end
}

/// One look: the SIGTERM flag (`term`) first, then systemd's state
/// (`state`), then what [`seen`] makes of them, asking `logind` only when it
/// needs to.
pub fn look(
    term: impl FnOnce() -> bool,
    state: impl FnOnce() -> Option<String>,
    logind: impl FnOnce() -> Option<bool>,
) -> Seen {
    let term = term();
    let state = state();
    seen(term, state.as_deref(), logind)
}

/// What the guard sees: the shutdown under way when systemd's state
/// (`systemctl is-system-running`) is `stopping`, and with a SIGTERM the
/// shutdown stopping the guard's session; else a SIGTERM; else what logind
/// answers for `PreparingForShutdown`, which it asks only then.
pub fn seen(term: bool, state: Option<&str>, logind: impl FnOnce() -> Option<bool>) -> Seen {
    if state.map(str::trim) == Some("stopping") {
        return if term { Seen::TermWhileStopping } else { Seen::Preparing(true) };
    }
    if term {
        return Seen::Term;
    }
    match logind() {
        Some(preparing) => Seen::Preparing(preparing),
        None => Seen::NoAnswer,
    }
}

/// Unload at once; power off when that fails.
fn unload_or_power_off() -> End {
    match load::unload().and_then(|()| load::loaded(Path::new(load::KEXEC_LOADED))) {
        Ok(false) => End::Unloaded,
        Ok(true) | Err(_) => {
            power::panic_off(&Real);
            End::PowerOff
        }
    }
}

#[cfg(test)]
#[path = "guard_tests.rs"]
mod tests;
