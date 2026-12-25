// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's pages in a hidden session that `nails` entered: its
//! status, its end, its emergency and its removable media, each a verb of
//! the helper's own program, run as the decoy's entry runs it
//! ([`super::kexec`]: judged by the trust rule, executed by its descriptor,
//! every line streamed, passed on exit code 0 alone).
//!
//! The helper runs none of them unless its own reading says it runs in such
//! a session ([`nails_api::kexec_session`]): `/` is ext4 on the
//! device-mapper device `nails-root`. The window reads the same before it
//! offers the pages; where the two disagree, nothing runs.
//!
//! The session fails closed: every way an end or an emergency can fail
//! powers off at once.
//!
//! - **End** runs `deactivate`, the power-off through systemd. Where it
//!   cannot be started, or ends with any code but 0, the helper runs
//!   `emergency`, then powers off itself. Where it ends with 0 the
//!   power-off has begun, and the helper watches it for [`END_WATCH`]: still
//!   running then, it runs `emergency` and powers off itself. The watch is a
//!   thread of the helper and ends with it, when the window closes for
//!   example. What holds without the helper is systemd's own limit on the
//!   shutdown, which `nails-init` sets to 30 seconds before a forced
//!   power-off.
//! - **Emergency** (the window's Emergency control, whatever finish it
//!   names) runs `emergency`, which powers off at once, and powers off
//!   itself if that returns at all.
//! - The helper's own power-off ([`Seam::power_off`]) gives `sync()` at
//!   most one second, then asks the kernel to power off. Only if that too
//!   returns does the answer say so; the window then powers off its own way
//!   and names the power button.
//!
//! A decoy-side operation (`activate`, its cancel, `init`) is refused in
//! such a session.

use std::sync::Arc;
use std::time::Duration;

use nails_api::protocol::{KexecRunData, UnfenceArgs};

use super::kexec;
use super::session::{Answer, EventOut};
use crate::cli::output::ExitStatus;
use crate::cli::output::envelope::{Envelope, ErrorBody, error_envelope};

/// The envelope names of the session's operations.
pub(crate) const SESSION_STATUS: &str = "session_status";
pub(crate) const SESSION_END: &str = "session_end";
pub(crate) const SESSION_MEDIA: &str = "session_media";
pub(crate) const SESSION_UNFENCE: &str = "session_unfence";
const EMERGENCY: &str = "emergency";

/// The refusal outside such a session.
pub(crate) const NOT_A_SESSION: &str =
    "this runs only in a hidden session that Enter by Restart started";

/// What the answer says when every power-off returned.
pub(crate) const NOT_POWERED_OFF: &str =
    "the power-off did not happen: hold the power button until the computer is off";

/// How long an end that began may take before the helper powers off itself.
#[cfg(not(test))]
pub(crate) const END_WATCH: Duration = Duration::from_secs(60);
/// The same, short in tests.
#[cfg(test)]
pub(crate) const END_WATCH: Duration = Duration::from_millis(300);

/// What the session's operations need of the system: a seam, so that a
/// test never reads the real mount table as a session's, never runs the
/// real program and never powers anything off.
pub(crate) trait Seam: Send + Sync {
    /// Whether the helper runs in such a session, by its own reading.
    fn in_session(&self) -> bool;
    /// Run `nails` with `args` to its end. `events` is `None` where
    /// nobody listens any more (the end's watch).
    fn run(&self, args: &[String], events: Option<&mut EventOut>) -> Result<KexecRunData, String>;
    /// Power off at once, after at most a second of `sync()`. Returns only
    /// where the kernel refused.
    fn power_off(&self);
}

/// The real system.
pub(crate) struct Real;

impl Seam for Real {
    fn in_session(&self) -> bool {
        let Ok(mountinfo) = std::fs::read("/proc/self/mountinfo") else {
            return false;
        };
        nails_api::kexec_session::is_session(&mountinfo, &|major, minor| {
            std::fs::read_to_string(nails_api::kexec_session::dm_name_path(major, minor)).ok()
        })
    }

    fn run(&self, args: &[String], events: Option<&mut EventOut>) -> Result<KexecRunData, String> {
        let program = kexec::own_program()?;
        let launch = kexec::command(program, args);
        let planned = match events {
            Some(events) => kexec::run_unasked(launch, events),
            None => kexec::run_unasked(launch, &mut Quiet),
        };
        match planned? {
            kexec::Planned::Ended(data) => Ok(data),
            kexec::Planned::Asked(_) => Err("the program asked a question it never asks".into()),
        }
    }

    #[cfg(not(test))]
    fn power_off(&self) {
        let (done, synced) = std::sync::mpsc::channel();
        let started = std::thread::Builder::new()
            .name("sync".to_string())
            .spawn(move || {
                nix::unistd::sync();
                match done.send(()) {
                    Ok(()) | Err(_) => {}
                }
            });
        if started.is_ok() {
            match synced.recv_timeout(Duration::from_secs(1)) {
                Ok(()) | Err(_) => {}
            }
        }
        let Err(error) = nix::sys::reboot::reboot(nix::sys::reboot::RebootMode::RB_POWER_OFF);
        tracing::error!(%error, "the kernel refused the power-off");
    }

    #[cfg(test)]
    fn power_off(&self) {
        panic!("a test reached the real power-off");
    }
}

/// An event sink that drops what it gets.
struct Quiet;

impl nails_core::reporter::EventSink for Quiet {
    fn emit(&mut self, _: nails_api::events::Event) {}
}

/// Refuse `command` outside such a session.
fn refused(command: &'static str) -> Answer {
    let body = ErrorBody::new(command, NOT_A_SESSION);
    Answer::result(ExitStatus::Unsupported, &error_envelope(command, body))
}

/// The answer of `command`, which ran to its end as `ran` says.
fn answer(command: &'static str, ran: Result<KexecRunData, String>) -> Answer {
    match ran {
        Ok(data) => {
            let ok = data.code == Some(0);
            let exit = if ok {
                ExitStatus::Ok
            } else {
                ExitStatus::Failed
            };
            Answer::result(exit, &Envelope::outcome(command, ok, data))
        }
        Err(text) => {
            let body = ErrorBody::new(command, text);
            Answer::result(ExitStatus::Failed, &error_envelope(command, body))
        }
    }
}

/// Run the verb `args` for `command`, in such a session only.
fn verb(seam: &dyn Seam, command: &'static str, args: &[&str], events: &mut EventOut) -> Answer {
    if !seam.in_session() {
        return refused(command);
    }
    let args: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
    answer(command, seam.run(&args, Some(events)))
}

/// `nails status`.
pub(crate) fn status(seam: &dyn Seam, events: &mut EventOut) -> Answer {
    verb(seam, SESSION_STATUS, &["status"], events)
}

/// `nails media`.
pub(crate) fn media(seam: &dyn Seam, events: &mut EventOut) -> Answer {
    verb(seam, SESSION_MEDIA, &["media"], events)
}

/// `nails unfence <identity>`; the decoder has checked its shape.
pub(crate) fn unfence(seam: &dyn Seam, args: &UnfenceArgs, events: &mut EventOut) -> Answer {
    verb(seam, SESSION_UNFENCE, &["unfence", &args.identity], events)
}

/// The last way out: `emergency`, then the helper's own power-off. Returns
/// only where every one of them returned.
fn power_off_now(seam: &dyn Seam, events: Option<&mut EventOut>) {
    let ran = seam.run(&[EMERGENCY.to_string()], events);
    tracing::error!(
        ?ran,
        "the emergency power-off returned: powering off directly"
    );
    seam.power_off();
}

/// The answer when nothing powered off.
fn not_powered_off(command: &'static str) -> Answer {
    let body = ErrorBody::new(command, NOT_POWERED_OFF);
    Answer::result(ExitStatus::Failed, &error_envelope(command, body))
}

/// End the session: `deactivate`, and on any failure, or when the
/// power-off it began has not ended the helper within [`END_WATCH`], the
/// emergency. Outside such a session it is refused and nothing runs.
pub(crate) fn end(seam: &Arc<dyn Seam>, events: &mut EventOut) -> Answer {
    if !seam.in_session() {
        return refused(SESSION_END);
    }
    match seam.run(&["deactivate".to_string()], Some(events)) {
        Ok(data) if data.code == Some(0) => {
            let watch = Arc::clone(seam);
            let started = std::thread::Builder::new()
                .name("end-watch".to_string())
                .spawn(move || {
                    std::thread::sleep(END_WATCH);
                    tracing::error!("the power-off did not end the session in time");
                    power_off_now(watch.as_ref(), None);
                });
            if started.is_err() {
                // No watch: fail closed now rather than trust the end.
                power_off_now(seam.as_ref(), Some(events));
                return not_powered_off(SESSION_END);
            }
            answer(SESSION_END, Ok(data))
        }
        ran => {
            tracing::error!(?ran, "the orderly power-off failed: powering off at once");
            power_off_now(seam.as_ref(), Some(events));
            not_powered_off(SESSION_END)
        }
    }
}

/// The window's Emergency in such a session: `emergency`, then the
/// helper's own power-off. Refused outside one, where no session exists to
/// end.
pub(crate) fn emergency(seam: &dyn Seam, events: &mut EventOut) -> Answer {
    if !seam.in_session() {
        return refused(EMERGENCY);
    }
    power_off_now(seam, Some(events));
    not_powered_off(EMERGENCY)
}

#[cfg(test)]
#[path = "kexec_session_tests.rs"]
pub(crate) mod tests;
