// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The guard as a process: `activate` starts it from its own copy in
//! RAM ([`spawn`]), with the verb `guard`, in a process group of its own, so
//! that no hangup of the terminal reaches it, and with no descriptor of
//! `activate`'s but the write end of a pipe made for its report alone, so it
//! holds no key. It watches logind as nails-enter's `guard` decides, with
//! SIGTERM read and SIGHUP and SIGINT ignored, and powers off when it stops
//! with a kernel loaded: the shutdown that would boot the image is not
//! under way, and an unload would leave the image's keys in free memory.
//! It unloads only when the power-off returned ([`ended`]).
//!
//! `activate` loads nothing until the guard has reported in ([`start`]):
//! once its signal handling is in place ([`signals`]) and it leads a process
//! group of its own, the guard writes [`READY`] into that pipe, its
//! standard output, and puts `/dev/null` in the pipe's place at once
//! ([`report_in`]). `activate` waits for that byte for [`REPORT_WITHIN`];
//! the pipe's end without it (the guard died first), the wait running out,
//! another byte or an error, each refuses the entry with nothing loaded. A
//! guard that failed silently would leave the three cases only it covers
//! uncovered: `activate` killed after the load, a power-off call whose outcome
//! is unknown, and a shutdown cancelled or failed after logind took it.
//! Such a failure is real: the guard is a `posix_spawn` child, in
//! `activate`'s process group until its `setpgid`, where every signal
//! `activate` handles is back to its default, so a hangup of the terminal
//! that reached the group in that instant ended it before its `exec`, and
//! the spawn still reported success. `activate` ignores SIGHUP for this
//! ([`crate::Cancel`]), which the child inherits; the report is the proof.
//!
//! The report proves that the guard ran then. `activate` keeps the started
//! guard and looks at it twice more ([`alive`]): right before the load,
//! where a guard that has ended or that a signal stopped refuses the entry
//! with nothing loaded, and right before the power-off call, after the load,
//! where it powers off, and unloads first, since no guard is left to see the
//! image. A guard killed (by root or the OOM killer) or stopped by a signal
//! after its report is caught at the next of those looks; after the last
//! one nothing looks at it again. A guard that root holds without a signal
//! (under a tracer, or in a frozen cgroup) reads as running. nails-enter's
//! `guard` names what each leaves.
//!
//! The guard's 30 seconds are a budget for `activate`. An unarmed guard
//! stops at its first look that begins
//! [`ARM_WITHIN`](nails_enter::guard::ARM_WITHIN) or more after its start
//! and sees no shutdown; a look that sees the shutdown arms it, early or
//! late. So everything from the guard's start to the power-off call (the
//! report, the shell kills, the load) must
//! fit well inside the 30 seconds, for the shutdown that call begins to be
//! under way when such a look comes. The flow cells fail when the time from
//! the guard's start to the power-off call passes five seconds
//! (`nix/kexec-tests`), and `activate` ignores the terminal's stop signals
//! so that the terminal cannot hold it up between two steps
//! ([`crate::Cancel`]). A step that overran the budget would meet a guard
//! that stops on its own, and the entry ends in one of two ways, neither of
//! them a session. A guard that stops with no kernel loaded ends, and
//! `activate` sees that at its next look: before the load it refuses with
//! nothing loaded, and after it it powers off. A guard that stops with the
//! kernel loaded powers off itself. There is no plain reboot with the keys
//! in free memory any more: the guard sends no unload under a live image.
//!
//! What it sees ([`seen`]) starts from systemd's own state: a system that is
//! stopping is shutting down, whatever logind still answers. logind is
//! stopped early in the shutdown, often before the guard's next look after
//! the power-off call, and the operator's session, the guard's among it, gets
//! SIGTERM about then; read alone, either would stop the guard and power
//! off the machine the shutdown is about to take into the image. So a
//! stopping system arms the guard, and a SIGTERM while systemd reports
//! stopping is the shutdown stopping the session: the guard leaves in that
//! look, armed before or not, so the session's stop need not wait out its
//! timeout. Only while systemd does not report stopping does a SIGTERM
//! count as one before the shutdown (it stops the guard unless the guard is
//! armed), and logind's `PreparingForShutdown` decide.
//!
//! Each look ([`look`]) reads the SIGTERM flag before it asks systemd for
//! its state. The shutdown's own stop of the session sends its SIGTERM only
//! once systemd reports stopping, and a stopping system goes back to running
//! only when its shutdown is cancelled, so for that SIGTERM a flag read set
//! means the state read after it says `stopping`, and one that comes after
//! the flag read is seen in the next look, again with `stopping`. Read the
//! other way round, a SIGTERM that came while `systemctl` was still
//! answering would meet the `running` it answered before the shutdown
//! began, and power off the machine the shutdown is about to take into the
//! image.
//!
//! That order rests on the shutdown's own SIGTERM. A SIGTERM can come from
//! elsewhere too: from logind stopping the session (with
//! `KillUserProcesses=yes` once the operator's shells are killed, or on
//! `loginctl terminate-session`), or from `systemctl stop` or `kill` of its
//! scope; and a state query that fails or overruns its budget reports no
//! state at all. For such a SIGTERM the state need not say `stopping`, and
//! when it does not, the SIGTERM reads as [`Seen::Term`]: an unarmed guard
//! stops, and an armed one, which saw the shutdown under way before, leaves
//! (nails-enter's `guard` names where that falls short). `activate`
//! refuses up front to run where such a SIGTERM is sure to come: in a unit
//! that stops once the shell it was started from ends, and in a login whose
//! programs logind ends ([`crate::checks`]).
//!
//! Before it reports in, the guard has the kernel send Ctrl+Alt+Del to
//! itself ([`take_keys`]: `kernel.cad_pid`, a value in memory), and it
//! ignores the interrupt. From then on the keys reach no systemd: one
//! press during the shutdown would add a plain reboot to the power-off,
//! whose end then races with the kexec, and seven within two seconds start
//! systemd's forced reboot. Either could restart this system with the image
//! and its keys still in memory. A guard that ended still holds the keys'
//! place, since the kernel then finds nobody to signal. A guard that cannot
//! take them reports [`NO_KEYS`], and `activate` refuses with nothing loaded.
//! One that stops with no kernel loaded gives them back to PID 1
//! ([`give_back`]). A refusal before the load leaves the guard running, so
//! there they come back once
//! [`ARM_WITHIN`](nails_enter::guard::ARM_WITHIN) is over. A killed guard
//! gives nothing back, and the keys then do nothing until this system
//! restarts. Not covered: systemd 257 and newer hand the keys back to the kernel in
//! systemd-shutdown, where one press restarts the computer at once, until
//! the kexec some seconds later.

use crate::power::{self, Power, Real};
use nails_enter::guard::{self, End, Seen};
use nails_enter::{load, logind, memfd};
use nails_sys::tools;
use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
use std::fs::File;
use std::io::{self, PipeReader, Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The byte the guard writes to report in.
pub const READY: u8 = b'+';

/// The byte it writes in [`READY`]'s place when it could not take
/// Ctrl+Alt+Del from systemd ([`take_keys`]).
pub const NO_KEYS: u8 = b'k';

/// The kernel's file that names the process Ctrl+Alt+Del is sent to.
pub const CAD_PID: &str = "/proc/sys/kernel/cad_pid";

/// Have the kernel send Ctrl+Alt+Del to the process `own` and no longer to
/// the one `file` ([`CAD_PID`]) names, PID 1. The file is never made: a
/// write to one that is not there is an error.
pub fn take_keys(file: &Path, own: u32) -> io::Result<()> {
    let mut named = File::options().write(true).open(file)?;
    named.write_all(own.to_string().as_bytes())
}

/// What the guard reports once it tried to take the keys.
pub fn report_of(keys: &io::Result<()>) -> u8 {
    if keys.is_ok() { READY } else { NO_KEYS }
}

/// Give Ctrl+Alt+Del back to PID 1 when the watch ended with no kernel
/// loaded ([`End::Clean`]), where this system runs on, and `file` still
/// names `own`: the guard of a later entry may hold the keys by now. After
/// every other end the keys stay where they are, and an error is let go.
pub fn give_back(end: End, file: &Path, own: u32) {
    let ours = || nails_sys::decoy::read_text(file).is_ok_and(|now| now.trim() == own.to_string());
    if end == End::Clean && ours() {
        match std::fs::write(file, "1") {
            Ok(()) | Err(_) => {}
        }
    }
}

/// How long `activate` waits for the guard to report in: its start takes
/// milliseconds, and the guard's own time to see the shutdown runs from its
/// report on.
pub const REPORT_WITHIN: Duration = Duration::from_secs(5);

/// The variables that name the guard's `busctl` and `systemctl`.
const TOOLS: [&str; 2] = ["BUSCTL", "SYSTEMCTL"];

/// Start the guard from this process's own file and wait for its report
/// ([`start`]). It gets the paths of `busctl` and `systemctl` that `activate`
/// found before the question, so it looks nothing up on the decoy. Returns
/// the started guard, which `activate` keeps to look at again ([`alive`]).
pub fn spawn(busctl: &Path, systemctl: Option<&Path>) -> io::Result<Child> {
    start(command(busctl, systemctl), REPORT_WITHIN)
}

/// The guard's command line and environment: the two tools and nothing else.
fn command(busctl: &Path, systemctl: Option<&Path>) -> Command {
    let mut guard = Command::new(memfd::SELF_EXE);
    guard.arg0("copy").arg("guard").env_clear();
    let paths = [Some(busctl), systemctl];
    guard.envs(TOOLS.into_iter().zip(paths).filter_map(|(name, path)| Some((name, path?))));
    guard
}

/// Whether the started `guard` still runs, as far as its parent sees: it
/// has not ended, and no signal has stopped it. A guard that ended is
/// reaped here if it was not before, and reads as ended from then on; one a
/// signal stopped (SIGSTOP, from root) cannot power off, so it counts as
/// gone too. An error reads as gone. The stop is looked at without taking it
/// (`WNOWAIT`), and only while the guard is unreaped, so its pid is still
/// the guard's. What a parent does not see reads as running: a stop under a
/// tracer, a zombie its tracer has not reaped, a guard in a frozen cgroup;
/// each needs root.
pub fn alive(guard: &mut Child) -> bool {
    match guard.try_wait() {
        Ok(None) => {}
        Ok(Some(_)) | Err(_) => return false,
    }
    unstopped(waitid(
        WaitId::Pid(Pid::from_child(guard)),
        WaitIdOptions::STOPPED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
    ))
}

/// Whether a look for a stop that does not wait found none. A stop found,
/// or an error, reads as gone.
fn unstopped<T, E>(answer: Result<Option<T>, E>) -> bool {
    matches!(answer, Ok(None))
}

/// Start `guard` in a process group of its own, with `/dev/null` for its
/// standard input and error and a new pipe for its standard output, and
/// wait up to `within` for it to report in: [`READY`] on that pipe. The
/// pipe's end without it, the wait running out, another byte or an error
/// is an error. Returns the started guard.
pub fn start(mut guard: Command, within: Duration) -> io::Result<Child> {
    let (report, writer) = io::pipe()?;
    guard.stdin(Stdio::null()).stdout(writer).stderr(Stdio::null());
    guard.current_dir("/").process_group(0);
    let started = guard.spawn();
    // The command holds this process's copy of the write end: kept, the pipe
    // would not end when the guard does, and a dead guard would read as a
    // slow one.
    drop(guard);
    let started = started?;
    reported(report, within)?;
    Ok(started)
}

/// Wait up to `within` for the report on `report`.
fn reported(mut report: PipeReader, within: Duration) -> io::Result<()> {
    let deadline = Instant::now() + within;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            let text = format!("it did not report in within {within:?}");
            return Err(io::Error::new(io::ErrorKind::TimedOut, text));
        }
        let timeout = Timespec::try_from(left).map_err(io::Error::other)?;
        match rustix::event::poll(&mut [PollFd::new(&report, PollFlags::IN)], Some(&timeout)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => {}
            Ok(_) => break,
            Err(e) => return Err(e.into()),
        }
    }
    let mut byte = [0u8; 1];
    match report.read_exact(&mut byte) {
        Ok(()) if byte == [READY] => Ok(()),
        Ok(()) if byte == [NO_KEYS] => Err(io::Error::other(
            "it could not take Ctrl+Alt+Del from systemd (/proc/sys/kernel/cad_pid)",
        )),
        Ok(()) => Err(io::Error::new(io::ErrorKind::InvalidData, "it wrote another byte")),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
            Err(io::Error::new(e.kind(), "it ended before it reported in"))
        }
        Err(e) => Err(e),
    }
}

/// The guard's signal handling: SIGHUP and SIGINT ignored, so that a
/// hangup or an interrupt cannot end it, and SIGTERM read into the flag it
/// returns.
pub fn signals() -> io::Result<Arc<AtomicBool>> {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
    crate::ignore(SIGHUP)?;
    crate::ignore(SIGINT)?;
    let term = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(SIGTERM, Arc::clone(&term))?;
    Ok(term)
}

/// Report in to `activate`: `byte` ([`READY`], or [`NO_KEYS`]) on the
/// standard output, the pipe `activate` made for this alone, when this
/// process leads its own process group; then `/dev/null` in the pipe's
/// place, reported or not, so that the guard keeps no descriptor of
/// `activate`'s and `activate` reads the pipe's end at once when there was
/// no report.
pub fn report_in(byte: u8) -> io::Result<()> {
    let reported = if rustix::process::getpgrp() == rustix::process::getpid() {
        rustix::io::write(rustix::stdio::stdout(), &[byte]).map(drop).map_err(io::Error::from)
    } else {
        Err(io::Error::other("not in a process group of its own"))
    };
    let replaced = File::options()
        .write(true)
        .open("/dev/null")
        .and_then(|null| rustix::stdio::dup2_stdout(&null).map_err(io::Error::from));
    reported.and(replaced)
}

/// Whether a kernel is loaded now.
fn image() -> io::Result<bool> {
    load::loaded(Path::new(load::KEXEC_LOADED))
}

/// The guard's run, from its start: how it ended.
pub fn run() -> End {
    // Without its signal handling a signal could end it with the image
    // loaded. It reports nothing then, so `activate` loads none.
    let Ok(term) = signals() else {
        return ended(guard::stop(image), &Real, load::unload);
    };
    let start = Instant::now();
    // The interrupt is ignored by now, and nothing is loaded before the
    // report: no press reaches systemd from the load on.
    let keys = take_keys(Path::new(CAD_PID), std::process::id());
    // Unreported, `activate` refuses with nothing loaded, and the watch
    // ends with nothing loaded unless a shutdown comes: watching is safe
    // either way.
    match report_in(report_of(&keys)) {
        Ok(()) | Err(_) => {}
    }
    // A guard started by hand has neither: it sees nothing and stops.
    let [busctl, systemctl] = TOOLS.map(|name| std::env::var_os(name).map(PathBuf::from));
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
    let end = guard::watch(each, image, || start.elapsed(), || std::thread::sleep(guard::POLL));
    give_back(end, Path::new(CAD_PID), std::process::id());
    ended(end, &Real, load::unload)
}

/// What the guard does once its watch ended with `end`: for
/// [`End::PowerOff`] it powers off, and unloads only when the power-off
/// returned ([`power::off_then_unload`]); for the other ends, nothing.
pub fn ended<P: Power + Clone + Send + 'static>(
    end: End,
    power: &P,
    unload: impl FnOnce() -> io::Result<()>,
) -> End {
    if end == End::PowerOff {
        power::off_then_unload(power, unload);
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

#[cfg(test)]
#[path = "guard_tests.rs"]
mod tests;
