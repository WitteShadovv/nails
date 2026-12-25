// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The restart as the decoy's systemd sees it: an ordinary power-off, whose
//! last step two units of ours, held only in memory, turn into the kexec.
//!
//! The first unit runs this program's copy in RAM ([`run`], the verb
//! `let-go`). It waits for the SIGTERM of its stop. The shutdown stops it
//! after every service with systemd's default dependencies, login prompt and
//! session ([`before`]), so none of these sees the network functions go. No
//! power-off stops systemd-udevd before systemd's own end, and it would run
//! the decoy's rules for a card that goes (Debian's ifupdown has one): the
//! program has systemd stop it first ([`quiet`]), then lets the functions go
//! and ends well. That end is what has systemd queue the second unit
//! (`OnSuccess=`), which has no command. That one waits for
//! `systemd-poweroff.service`, whose last step sets systemd's end to a
//! power-off, and right after it sets it to a kexec
//! (`SuccessAction=kexec-force`, from systemd 254).
//!
//! The power-off cannot win: `systemd-poweroff.service` has no command
//! ([`start`] refuses one that has), so its job ends while systemd works
//! through its queue of jobs, and that end puts the second unit's job on the
//! queue. systemd looks at the end it was set to only when the queue is empty.
//!
//! So whatever fails on the way leaves the ordinary power-off that logind
//! was asked for: a first unit that ends badly, is killed or overruns
//! [`STOP`] queues no second one, and neither does one whose stop finds no
//! kernel loaded. A stop with a kernel loaded that is not the entry's
//! power-off powers off at once: the loaded image holds the keys, and a
//! restart would leave them in memory ([`stopped`]). Such a stop is a restart
//! of the decoy, a stop by hand, or a power-off that somebody asks for after
//! `activate` and its guard were killed.
//!
//! `activate` tells the first unit's program of its power-off with a SIGUSR1
//! right before it asks logind ([`arm`]). The program forgets that once the
//! guard's own limit has passed with no shutdown under way ([`told`]). A small
//! window stays until then. When `activate` is killed between the signal and
//! the call, or logind drops the call, a power-off by somebody else ends in the
//! kexec. A guard that lives does not prevent it: it sees the system stopping
//! and leaves.
//!
//! The units start before the final load ([`start`]): a systemd that takes
//! them not refuses the entry with nothing loaded. The first unit's life
//! hangs on `activate`: when that has ended and no kernel is loaded, the
//! unit ends as failed, and nothing of it is left for a later shutdown.
//!
//! systemd reads no file of ours, since neither unit has one on the disk; it
//! reads `systemd-poweroff.service`, which every power-off has it read, and
//! never `kexec.target` or `systemd-kexec.service`.

use crate::checks::{LIST_UNITS, listed};
use crate::manager::{self, Manager};
use crate::power::{self, Real};
use nails_enter::guard::ARM_WITHIN;
use nails_enter::{load, logind, memfd, netdma};
use nails_sys::proc::ProcessHandle;
use nails_sys::tools::{self, Outcome, TOOL_BUDGET};
use std::io;
use std::os::fd::AsFd;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// How long systemd has to start the first unit, whose program then reports
/// in, before the entry refuses.
const START: Duration = Duration::from_secs(5);

/// How long the first unit's stop may take. systemd kills it after that, and
/// the shutdown stays a power-off.
/// Each step takes well under a second where systemd answers.
const STOP: Duration = Duration::from_secs(20);

/// How long systemd has to stop systemd-udevd, which ends its workers first.
const UDEVD: Duration = Duration::from_secs(5);

/// How often the program looks at what it waits for.
const POLL: Duration = Duration::from_millis(100);

/// What the names of the units begin with that manage a network card without
/// systemd's default dependencies, so that nothing else has them stop before
/// the first unit. One that still ran would see the card go, and its last word
/// to the network, such as a DHCP release, could be lost. NetworkManager,
/// dhcpcd, iwd and wpa_supplicant have the default dependencies.
const EARLY: [&str; 7] = [
    "systemd-networkd.service",
    "systemd-resolved.service",
    "connman.service",
    // Debian's ifupdown, ifupdown2 and ifupdown-ng, one unit for all cards and
    // one for each.
    "networking.service",
    "ifup@",
    "netscript.service",
    "netscript@",
];

/// What the names of the units begin with whose stop removes a device mapping
/// and waits until systemd-udevd has seen it go. They stop first: without
/// systemd-udevd, a removal under way would wait for its answer.
const MAPPINGS: [&str; 4] =
    ["systemd-cryptsetup@", "systemd-veritysetup@", "systemd-integritysetup@", "blk-availability."];

/// The two units, by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Units {
    /// The one that lets the network functions go.
    pub first: String,
    /// The one that turns the power-off into the kexec.
    pub last: String,
}

/// The two units as systemd holds them.
#[derive(Debug)]
pub struct Held {
    /// Their names.
    pub names: Units,
    /// The first one's program. [`start`] opens it by the number systemd names.
    /// The unit starts one program only, so a unit that is [`alive`] after that
    /// shows that this is it.
    program: ProcessHandle,
}

impl Units {
    /// The names for the random number `id`. They are no names of
    /// systemd's, and say nothing of what the units do.
    pub fn of(id: u32) -> Self {
        Self { first: format!("run-{id:08x}.service"), last: format!("run-{id:08x}-1.service") }
    }
}

/// What the first unit stops after: everything with systemd's default
/// dependencies stops before `sysinit.target`, so services, login prompts and
/// sessions, and of [`EARLY`] and [`MAPPINGS`] what `held`, the answer to
/// [`LIST_UNITS`], names. A unit systemd does not hold would be read from the
/// disk.
pub fn before(held: &str) -> Vec<&str> {
    let early = names(held).filter(|unit| {
        let named = EARLY.iter().chain(&MAPPINGS).any(|start| unit.starts_with(start));
        named && listed(held, unit, 1) == Some("loaded")
    });
    ["shutdown.target", "sysinit.target"].into_iter().chain(early).collect()
}

/// The units `held` names.
fn names(held: &str) -> impl Iterator<Item = &str> {
    held.lines().filter_map(|line| line.split_whitespace().next())
}

/// The units of systemd-udevd that run, its sockets first: one that still
/// listened would start it again.
fn udevd(held: &str) -> Vec<&str> {
    let runs = |unit: &&str| {
        unit.starts_with("systemd-udevd")
            && !matches!(listed(held, unit, 2), None | Some("inactive" | "failed"))
    };
    let mut found: Vec<&str> = names(held).filter(runs).collect();
    found.sort_by_key(|unit| !unit.ends_with(".socket"));
    found
}

/// Have systemd stop systemd-udevd, so that no rule of the decoy runs for a
/// card that goes. Its control socket goes with it, by which device-mapper's
/// tools tell that nobody will answer them. An error when it may still run.
/// The message bus may be gone by now: `systemctl` and [`Manager`] talk to
/// systemd itself, over `socket`.
fn quiet(systemctl: &Path, socket: &Path) -> io::Result<()> {
    let mut manager = None;
    let deadline = Instant::now() + UDEVD;
    loop {
        let held = tools::run_output(systemctl, &LIST_UNITS, TOOL_BUDGET)
            .filter(|list| !list.trim().is_empty())
            .ok_or_else(|| io::Error::other("systemd did not say which units it holds"))?;
        let running = udevd(&held);
        if running.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::other("systemd-udevd did not stop"));
        }
        let manager = match &mut manager {
            Some(manager) => manager,
            none => none.insert(Manager::connect(socket)?),
        };
        for unit in running {
            manager.stop(unit)?;
        }
        std::thread::sleep(POLL);
    }
}

/// systemd on the message bus, which only [`start`] uses: its name, its
/// manager's path and interface.
const SYSTEMD: &str = "org.freedesktop.systemd1";
const OBJECT: &str = "/org/freedesktop/systemd1";
const MANAGES: &str = "org.freedesktop.systemd1.Manager";

/// A property for `busctl`: its name, its type and the words of its value.
fn property(name: &str, kind: &str, value: &[&str]) -> Vec<String> {
    [name, kind].iter().chain(value).map(ToString::to_string).collect()
}

/// A property that is a list of units.
fn units(name: &str, list: &[&str]) -> Vec<String> {
    let mut words = property(name, "as", &[&list.len().to_string()]);
    words.extend(list.iter().map(ToString::to_string));
    words
}

/// The arguments of `busctl` that have systemd start the first of `names`,
/// which runs `program` with `words`, and hold the second.
pub fn start_args(names: &Units, program: &str, words: &[&str], before: &[&str]) -> Vec<String> {
    let micros = |time: Duration| time.as_micros().to_string();
    let mut command = vec!["1".to_string(), program.to_string(), words.len().to_string()];
    command.extend(words.iter().map(ToString::to_string));
    command.push("false".into());
    let command: Vec<&str> = command.iter().map(String::as_str).collect();
    let first = [
        property("Type", "s", &["notify"]),
        property("ExecStart", "a(sasb)", &command),
        property("TimeoutStartUSec", "t", &[&micros(START)]),
        property("TimeoutStopUSec", "t", &[&micros(STOP)]),
        property("CollectMode", "s", &["inactive-or-failed"]),
        // Without the default ones, which order it after `sysinit.target`.
        property("DefaultDependencies", "b", &["false"]),
        units("Conflicts", &["shutdown.target"]),
        units("Before", before),
        units("OnSuccess", &[&names.last]),
    ];
    let last = [
        property("Type", "s", &["oneshot"]),
        property("CollectMode", "s", &["inactive-or-failed"]),
        property("DefaultDependencies", "b", &["false"]),
        units("Requires", &["systemd-poweroff.service"]),
        units("After", &["systemd-poweroff.service"]),
        property("SuccessAction", "s", &["kexec-force"]),
    ];
    let call = ["call", SYSTEMD, OBJECT, MANAGES, "StartTransientUnit", "ssa(sv)a(sa(sv))"];
    let mut args: Vec<String> = call.iter().map(ToString::to_string).collect();
    args.extend([names.first.clone(), "fail".into(), first.len().to_string()]);
    args.extend(first.into_iter().flatten());
    args.extend(["1".into(), names.last.clone(), last.len().to_string()]);
    args.extend(last.into_iter().flatten());
    args
}

/// Have systemd start the two units and wait until the first one's program
/// has reported in. An error leaves at most a unit that ends by itself once
/// this process has.
pub fn start(busctl: &Path, systemctl: Option<&Path>) -> io::Result<Held> {
    let systemctl = systemctl.ok_or_else(|| io::Error::other("no systemctl"))?;
    let mut id = [0u8; 4];
    io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut id)?;
    let names = Units::of(u32::from_ne_bytes(id));
    let held = tools::run_output(systemctl, &LIST_UNITS, TOOL_BUDGET)
        .ok_or_else(|| io::Error::other("systemd did not say which units it holds"))?;
    let own = std::process::id().to_string();
    let path = |tool: &Path| tool.to_str().map(String::from);
    let (Some(ctl), Some(bus)) = (path(systemctl), path(busctl)) else {
        return Err(io::Error::other("a tool's path is no text"));
    };
    // Through this process's own link: the copy in RAM has no other path.
    let program = format!("/proc/{own}/exe");
    if memfd::running_from_memfd()? {
        let copy = std::fs::File::open(memfd::SELF_EXE)?;
        crate::selinux::label_as(copy.as_fd(), busctl)
            .map_err(|e| io::Error::other(format!("its program got no label: {e}")))?;
    }
    let args = start_args(&names, &program, &["copy", VERB, &own, &ctl, &bus], &before(&held));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if tools::run(busctl, &args, TOOL_BUDGET) != Outcome::Done {
        return Err(io::Error::other("systemd did not take it"));
    }
    let deadline = Instant::now() + START;
    while !alive(Some(systemctl), &names) {
        if Instant::now() >= deadline {
            return Err(io::Error::other("its program did not report in"));
        }
        std::thread::sleep(POLL);
    }
    let object = object(&names.first);
    let ask = ["get-property", SYSTEMD, &object, "org.freedesktop.systemd1.Service", "MainPID"];
    let said = tools::run_output(busctl, &ask, TOOL_BUDGET);
    let program = said.as_deref().and_then(main_pid).and_then(ProcessHandle::open);
    let program = program.ok_or_else(|| io::Error::other("systemd did not name its program"))?;
    // systemd holds the unit now, since the second one names it.
    let said = tools::run_output(busctl, &POWER_OFF_COMMANDS, TOOL_BUDGET);
    match said.filter(|said| !said.trim().is_empty()) {
        Some(said) if no_command(&said) => Ok(Held { names, program }),
        Some(_) => Err(io::Error::other("systemd-poweroff.service runs a command")),
        None => Err(io::Error::other("systemd did not say what systemd-poweroff.service runs")),
    }
}

/// The path on the message bus of `unit`, one of ours: its name has no byte to
/// escape but these two.
fn object(unit: &str) -> String {
    format!("{OBJECT}/unit/{}", unit.replace('-', "_2d").replace('.', "_2e"))
}

/// The number of a unit's main process in `busctl`'s answer, with its type
/// before it. systemd says 0 for a unit with no process.
fn main_pid(said: &str) -> Option<u32> {
    said.trim().strip_prefix("u ")?.parse().ok().filter(|pid| *pid != 0)
}

/// Tell the first unit's program that the next power-off is the entry's.
/// `false` when it is gone: the kexec would not come. One that has just ended
/// takes the signal until systemd has seen its end, so `true` is no proof that
/// it runs. The power-off then stays a power-off, as after any bad end of it.
pub fn arm(held: &Held) -> bool {
    held.program.signal(rustix::process::Signal::USR1)
}

/// The arguments of `busctl` for the commands of `systemd-poweroff.service`,
/// which has none: with one, from a drop-in, its job would end outside the
/// queue, and the power-off would win over the kexec. systemd answers for a
/// unit it holds from memory; `systemctl show` would have it read files.
const POWER_OFF_COMMANDS: [&str; 10] = [
    "get-property",
    SYSTEMD,
    "/org/freedesktop/systemd1/unit/systemd_2dpoweroff_2eservice",
    "org.freedesktop.systemd1.Service",
    "ExecCondition",
    "ExecStartPre",
    "ExecStart",
    "ExecStartPost",
    "ExecStop",
    "ExecStopPost",
];

/// Whether `said`, one line for each kind of command (its type, how many, and
/// each), has all six and no command in any.
fn no_command(said: &str) -> bool {
    said.lines().count() == 6 && said.lines().all(|line| line.split(' ').nth(1) == Some("0"))
}

/// Whether the first unit runs, with its program reported in. Both units are
/// ones systemd holds, so it reads nothing for the answer.
pub fn alive(systemctl: Option<&Path>, names: &Units) -> bool {
    let held = systemctl
        .and_then(|systemctl| tools::run_output(systemctl, &LIST_UNITS, TOOL_BUDGET))
        .unwrap_or_default();
    listed(&held, &names.first, 2) == Some("active")
        && listed(&held, &names.last, 1) == Some("loaded")
}

/// The verb of the first unit's program.
pub const VERB: &str = "let-go";

/// The arguments of `systemctl` for the jobs systemd has queued.
const LIST_JOBS: [&str; 5] = ["list-jobs", "--plain", "--no-legend", "--no-pager", "--full"];

/// Whether `jobs`, one line each (number, unit, type, state), hold the start
/// of a power-off.
pub fn powers_off(jobs: &str) -> bool {
    jobs.lines().any(|line| {
        let mut words = line.split_whitespace().skip(1);
        words.next() == Some("poweroff.target") && words.next() == Some("start")
    })
}

/// What the first unit's program does at its stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    /// Let the network functions go: the second unit then runs.
    LetGo,
    /// Power off at once: a kernel is loaded and the entry's power-off is not
    /// under way.
    PowerOff,
    /// End as failed: with nothing loaded, a kexec would be a plain restart.
    Fail,
}

/// What a stop of the first unit means, from whether `activate` announced its
/// power-off (`armed`, [`arm`]), systemd's `jobs` ([`LIST_JOBS`]; `None` when
/// it did not answer) and whether a kernel is `loaded`; one that does not read
/// counts as loaded, but is never entered.
pub fn stopped(armed: bool, jobs: Option<&str>, loaded: &io::Result<bool>) -> Stopped {
    match (armed && jobs.is_some_and(powers_off), loaded) {
        (true, Ok(true)) => Stopped::LetGo,
        (true, Err(_)) | (_, Ok(false)) => Stopped::Fail,
        (false, Ok(true) | Err(_)) => Stopped::PowerOff,
    }
}

/// What the program knows of the entry's power-off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Told {
    /// Nothing, or no longer: any power-off is somebody else's.
    Nothing,
    /// `activate` announced it ([`arm`]), this long after the program's start.
    At(Duration),
    /// It is under way: the system was stopping when the program asked.
    Stopping,
}

/// What the program knows `now`, after `was`, with a new signal read or not
/// (`signal`). An announcement as old as the guard's limit ([`ARM_WITHIN`])
/// counts on only while a shutdown is under way: once systemd's `state` says
/// that the system is stopping, for as long as that takes. A delay inhibitor
/// can hold the shutdown up before that, for longer than the limit where the
/// settings allow it. Then `logind` still says that it prepares one, and the
/// question comes again a limit later. With no shutdown under way, or no
/// answer, the announcement is forgotten.
pub fn told(
    was: Told,
    signal: bool,
    now: Duration,
    state: impl FnOnce() -> Option<String>,
    logind: impl FnOnce() -> Option<bool>,
) -> Told {
    match was {
        _ if signal => Told::At(now),
        Told::At(then) if now.saturating_sub(then) >= ARM_WITHIN => {
            if state().as_deref().map(str::trim) == Some("stopping") {
                Told::Stopping
            } else if logind() == Some(true) {
                Told::At(now)
            } else {
                Told::Nothing
            }
        }
        _ => was,
    }
}

/// What the program does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// It goes on waiting.
    Wait,
    /// Its unit is being stopped.
    Stop,
    /// `activate` has ended with nothing loaded: nothing is left to do.
    Leave,
}

/// The next step, with a SIGTERM read (`term`), `activate` still there or not
/// (`entry`), and whether a kernel is `loaded`. A state that does not read
/// waits: it only ends the wait, and the stop looks again.
pub fn next(term: bool, entry: bool, loaded: impl FnOnce() -> io::Result<bool>) -> Next {
    if term {
        Next::Stop
    } else if !entry && matches!(loaded(), Ok(false)) {
        Next::Leave
    } else {
        Next::Wait
    }
}

/// Tell systemd that the program is ready, over the socket it names.
fn report_in(socket: &std::ffi::OsStr) -> io::Result<()> {
    let sender = std::os::unix::net::UnixDatagram::unbound()?;
    sender.send_to(b"READY=1", socket).map(drop)
}

/// The first unit's program: wait for the unit's stop, then [`stop`]. Every
/// other end is an error, after which systemd leaves the second unit alone.
/// `entry` is `activate`'s process number, `systemctl` and `busctl` the tools
/// `activate` found. Only the question to logind goes over the message bus,
/// which may stop before the unit does: nobody asks it once systemd says that
/// the system is stopping ([`told`]).
pub fn run(entry: &str, systemctl: &Path, busctl: &Path) -> io::Result<()> {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGPIPE, SIGTERM, SIGUSR1};
    // systemd counts an end by one of these four as a good one.
    for signal in [SIGHUP, SIGINT, SIGPIPE] {
        crate::ignore(signal)?;
    }
    let term = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(SIGTERM, Arc::clone(&term))?;
    let signal = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(SIGUSR1, Arc::clone(&signal))?;
    let entry = entry.parse().ok().and_then(ProcessHandle::open);
    let entry = entry.ok_or_else(|| io::Error::other("the entry has ended"))?;
    let loaded = || load::loaded(Path::new(load::KEXEC_LOADED));
    report_in(&std::env::var_os("NOTIFY_SOCKET").ok_or_else(|| io::Error::other("no unit"))?)?;
    let state = || tools::run_output_any_status(systemctl, &["is-system-running"], TOOL_BUDGET);
    let start = Instant::now();
    let mut knows = Told::Nothing;
    loop {
        let step = next(term.load(Ordering::SeqCst), entry.is_alive(), loaded);
        // Read after the SIGTERM, which the entry's power-off brings only after
        // the signal.
        let new = signal.swap(false, Ordering::SeqCst);
        let preparing = || logind::preparing_for_shutdown(busctl);
        knows = told(knows, new, start.elapsed(), state, preparing);
        match step {
            Next::Wait => std::thread::sleep(POLL),
            Next::Leave => return Err(io::Error::other("the entry has ended")),
            Next::Stop => return stop(systemctl, knows != Told::Nothing, &loaded()),
        }
    }
}

/// The stop of the first unit's program: stop systemd-udevd, let every network
/// function go, and end well, or what [`stopped`] says instead. It gets no
/// `busctl`, since the message bus may be gone.
fn stop(systemctl: &Path, armed: bool, loaded: &io::Result<bool>) -> io::Result<()> {
    let jobs = tools::run_output(systemctl, &LIST_JOBS, TOOL_BUDGET);
    match stopped(armed, jobs.as_deref(), loaded) {
        Stopped::LetGo => {
            quiet(systemctl, Path::new(manager::SOCKET))?;
            netdma::unbind_all(Path::new(netdma::PCI_DEVICES)).map(drop)
        }
        Stopped::PowerOff => Err(power::off_then_unload(&Real, load::unload)),
        Stopped::Fail => Err(io::Error::other("no kernel is loaded")),
    }
}

#[cfg(test)]
#[path = "handover_tests.rs"]
mod tests;
