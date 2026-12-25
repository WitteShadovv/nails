// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The entry's verbs as the `nails` program runs them: the command line
//! [`crate::cli`] reads, and what each verb does.

use crate::activate::{self, say};
use crate::cli::{self, Update, Verb};
use crate::finish::Ended;
use crate::media::{self, Places};
use crate::power::{self, Real};
use crate::update::{self, Version};
use crate::volume_files::Top;
use crate::{Refusal, checks, endings, installed, volume};
use nails_api::kexec_session;
use nails_enter::{guard::End, load, memfd};
use nails_sys::tools;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Whether `rest`, the arguments after the program's name, is a line of
/// the entry: the `nails` program then hands it to [`run`] before it reads
/// anything else.
pub fn is_entry_line(rest: &[OsString]) -> bool {
    cli::parse(rest).is_some()
}

/// Run the line `rest` of the program started as `arg0`. A line that is no
/// verb of the entry gets the usage and exit status 2. `core_dumps` is why
/// core dumps could not be turned off, where they could not
/// ([`dump_refusal`]).
pub fn run(arg0: &OsString, rest: &[OsString], core_dumps: Option<std::io::Error>) -> ExitCode {
    let Some(verb) = cli::parse(rest) else {
        say(cli::USAGE);
        return ExitCode::from(2);
    };
    if let Some(refusal) = core_dumps.and_then(|error| dump_refusal(&verb, &error)) {
        let recorded = || unrecorded_here().map(drop);
        crate::readiness::say_refused(&first_refusal(&verb, refusal, recorded));
        return ExitCode::FAILURE;
    }
    let done = match verb {
        Verb::Activate { kernel } => return activate(arg0, rest, kernel.as_deref()),
        Verb::Cancel => unrecorded_here().and_then(|_quiet| {
            let loaded = || load::loaded(Path::new(load::KEXEC_LOADED));
            // `emergency` never asks. This does: it is no ending of a session.
            let confirm = || {
                let terminal = std::io::IsTerminal::is_terminal(&std::io::stdin());
                power::confirm_cancel(terminal, say, activate::answer)
            };
            power::cancel(&Real, loaded, confirm, load::unload)?;
            say("No kernel was loaded: nothing changed, and this computer stays on.");
            Ok(())
        }),
        Verb::Check { kernel } => return check(rest, kernel.as_deref()),
        Verb::Update(from) => update(&from).map(|lines| lines.iter().for_each(|line| say(line))),
        Verb::Deactivate => power::deactivate(),
        Verb::Emergency => Err(Refusal::new("emergency", power::panic_off(&Real).to_string())),
        Verb::Listen => root().and_then(|()| {
            let mut devices = endings::Devices::new(Path::new(endings::INPUT_DIR));
            let error = endings::listen(&mut devices, &Real);
            let text = format!("the power-off did not happen: {error}; hold the power button");
            Err(Refusal::new("ending", text))
        }),
        Verb::Guard => match crate::guard::run() {
            End::Left | End::Clean => Ok(()),
            End::PowerOff => Err(Refusal::new("guard", "the power-off did not happen")),
        },
        // It says nothing: its words would be in the decoy's journal.
        Verb::LetGo { entry, systemctl, busctl } => {
            return match crate::handover::run(&entry, Path::new(&systemctl), Path::new(&busctl)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            };
        }
        Verb::Status => unrecorded_here().and_then(|_quiet| {
            let systemctl = tools::find(None, "systemctl");
            let active = |unit: &str| unit_active(systemctl.as_deref(), unit);
            let rows = crate::network::running_status(Path::new("/"), active)?;
            rows.iter().for_each(|line| say(line));
            let session = in_session().then(|| Path::new("/"));
            status(session, status_on_decoy)?.iter().for_each(|line| say(line));
            Ok(())
        }),
        Verb::Media => unrecorded_here().and_then(|_quiet| {
            // The lines go to standard error: a person's where that is a
            // terminal, else the ones a program reads.
            let places = Places::running()?;
            let lines = if std::io::IsTerminal::is_terminal(&std::io::stderr()) {
                media::for_a_person(&media::listed(&places)?)
            } else {
                media::media(&places)?
            };
            lines.iter().for_each(|line| say(line));
            Ok(())
        }),
        Verb::Unfence { identity } => root().and_then(|()| {
            let places = Places::running()?;
            let words = crate::media::unfence(&places, &media::Real, &identity)?;
            words.iter().for_each(|line| say(line));
            Ok(())
        }),
        Verb::Refence => root()
            .and_then(|()| Places::running())
            .and_then(|places| media::refence_or_off(&places, &media::Real, &Real)),
        Verb::Init { source } => unrecorded_root().and_then(|_quiet| {
            let origin = std::fs::canonicalize(memfd::SELF_EXE).map_err(|e| {
                Refusal::new("copy", format!("cannot read this program's file: {e}"))
            })?;
            crate::init_nixos::init(&origin, &source)
        }),
        Verb::Clone { with } => unrecorded_root().and_then(|_quiet| {
            let origin = std::fs::canonicalize(memfd::SELF_EXE).map_err(|e| {
                Refusal::new("copy", format!("cannot read this program's file: {e}"))
            })?;
            crate::clone::init(&origin, &with)
        }),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(refusal) => {
            crate::readiness::say_refused(&refusal);
            ExitCode::FAILURE
        }
    }
}

/// The refusal of `verb` where core dumps stay on for `error`: a crash could
/// write this program's memory to a disk. The verbs that end a session or
/// guard it go on, since stopping them would be worse.
fn dump_refusal(verb: &Verb, error: &std::io::Error) -> Option<Refusal> {
    match verb {
        Verb::Cancel
        | Verb::Deactivate
        | Verb::Emergency
        | Verb::Listen
        | Verb::Guard
        | Verb::LetGo { .. }
        | Verb::Refence => None,
        Verb::Activate { .. }
        | Verb::Check { .. }
        | Verb::Status
        | Verb::Media
        | Verb::Unfence { .. }
        | Verb::Init { .. }
        | Verb::Clone { .. }
        | Verb::Update(_) => Some(Refusal::new(
            "core-dump",
            format!("cannot turn core dumps off for this program: {error}"),
        )),
    }
}

/// Which refusal `verb` says where core dumps stay on ([`dump_refusal`]
/// gave `dumps`): a verb that asks `recorded` first of all ([`unrecorded_root`],
/// [`unrecorded_here`]) asks it here too, so nothing is said on a terminal
/// that is recorded.
fn first_refusal(
    verb: &Verb,
    dumps: Refusal,
    recorded: impl FnOnce() -> Result<(), Refusal>,
) -> Refusal {
    let asks = matches!(
        verb,
        Verb::Activate { .. }
            | Verb::Check { .. }
            | Verb::Status
            | Verb::Media
            | Verb::Init { .. }
            | Verb::Clone { .. }
            | Verb::Update(_)
    );
    if asks { recorded().err().unwrap_or(dumps) } else { dumps }
}

/// Whether this system is a hidden session, by the reading the window and its
/// helper make too: `/` is the volume as nails-init mounts it.
fn in_session() -> bool {
    std::fs::read("/proc/self/mountinfo").is_ok_and(|mountinfo| {
        kexec_session::is_session(&mountinfo, &|major, minor| {
            std::fs::read_to_string(kexec_session::dm_name_path(major, minor)).ok()
        })
    })
}

/// What `status` says after the network rows: of the volume mounted at
/// `session` when this system is a session, else what `on_decoy` says.
fn status(
    session: Option<&Path>,
    on_decoy: impl FnOnce() -> Result<Vec<String>, Refusal>,
) -> Result<Vec<String>, Refusal> {
    let Some(top) = session else { return on_decoy() };
    let root = mount_alone(top)
        .map_err(|e| Refusal::new("unreadable", format!("cannot open the volume: {e}")))?;
    crate::report::session(rustix::fd::AsFd::as_fd(&root))
}

/// A detached copy of the mount at `top` without the mounts on it. In a
/// running session there are some: NixOS mounts /nix/store on itself, and no
/// lookup below the volume's root crosses into another mount.
fn mount_alone(top: &Path) -> std::io::Result<rustix::fd::OwnedFd> {
    use rustix::mount::{OpenTreeFlags, open_tree};
    let flags = OpenTreeFlags::OPEN_TREE_CLONE | OpenTreeFlags::OPEN_TREE_CLOEXEC;
    Ok(open_tree(rustix::fs::CWD, top, flags)?)
}

/// What `status` says on the decoy, of the volume that holds this program.
fn status_on_decoy() -> Result<Vec<String>, Refusal> {
    let origin = std::fs::canonicalize(memfd::SELF_EXE)
        .map_err(|e| Refusal::new("copy", format!("cannot read this program's file: {e}")))?;
    let root = open_volume(&volume::of_program(&origin)?.root)?;
    let loaded = load::loaded(Path::new(load::KEXEC_LOADED)).map_err(|e| {
        Refusal::new("unreadable", format!("cannot read {}: {e}", load::KEXEC_LOADED))
    })?;
    crate::report::status(rustix::fd::AsFd::as_fd(&root), loaded)
}

/// The volume mounted at `top`, open.
fn open_volume(top: &Path) -> Result<rustix::fd::OwnedFd, Refusal> {
    nails_enter::kernel::open_root(top)
        .map_err(|e| Refusal::new("unreadable", format!("cannot open the volume: {e}")))
}

/// Whether `systemctl` says `unit` is active; without it, not.
fn unit_active(systemctl: Option<&Path>, unit: &str) -> bool {
    systemctl.is_some_and(|systemctl| {
        let args = ["is-active", "--quiet", unit];
        tools::run(systemctl, &args, tools::TOOL_BUDGET) == tools::Outcome::Done
    })
}

/// Refuse unless the process runs as root.
fn root() -> Result<(), Refusal> {
    if !rustix::process::geteuid().is_root() {
        return Err(Refusal::new("root", "run this as root"));
    }
    Ok(())
}

/// [`root`], and refuse where something records this terminal
/// ([`crate::recorded`]): the first question of every verb that says what it
/// does on the decoy. sudo's settings are files of the decoy, so the guard
/// under which no read changes an access time ([`activate::quiet`]) is taken
/// before they are read, and handed on for the verb's own reads.
fn unrecorded_root() -> Result<nails_sys::decoy::Quiet, Refusal> {
    crate::recorded::by_a_program()?;
    root()?;
    let quiet = activate::quiet()?;
    crate::recorded::by_settings()?;
    Ok(quiet)
}

/// [`unrecorded_root`] for the verbs a session has too ([`on_the_decoy`]).
fn unrecorded_here() -> Result<Option<nails_sys::decoy::Quiet>, Refusal> {
    on_the_decoy(in_session(), unrecorded_root)
}

/// `recorded` on the decoy, and [`root`] alone in a `session`: what records a
/// terminal there writes to the volume.
fn on_the_decoy<T>(
    session: bool,
    recorded: impl FnOnce() -> Result<T, Refusal>,
) -> Result<Option<T>, Refusal> {
    if session { root().map(|()| None) } else { recorded().map(Some) }
}

/// `update` in a session, and `update --undo` on the decoy too. Anything
/// else on the decoy refuses: its disk and its network would keep a trace.
fn update(from: &Update) -> Result<Vec<String>, Refusal> {
    if in_session() {
        root()?;
        let top =
            mount_alone(Path::new("/")).and_then(|top| Top::of(rustix::fd::AsFd::as_fd(&top)));
        let top = top.map_err(cannot_open)?;
        // The copy kept of the version before must be the one that runs.
        installed::check_program(top.fd(), Path::new(memfd::SELF_EXE))?;
        return match from {
            Update::File(file) => update::from_file(&top, Path::new(file)),
            Update::Network => {
                let mode = crate::network::running_marker(Path::new("/"))?;
                update::from_network(&top, mode.as_deref(), confirm_download)
            }
            Update::Undo => update::undo_in_session(&top).map(|line| vec![line]),
        };
    }
    let _quiet = unrecorded_root()?;
    if *from != Update::Undo {
        let text = "this works only in the session the entry started: here the disk and the network could keep a trace of it";
        return Err(Refusal::new("not-session", text));
    }
    let origin = std::fs::canonicalize(memfd::SELF_EXE)
        .map_err(|e| Refusal::new("copy", format!("cannot read this program's file: {e}")))?;
    let top = Top::open(&volume::of_program(&origin)?.root).map_err(cannot_open)?;
    installed::check_program(top.fd(), Path::new(memfd::SELF_EXE))?;
    update::undo_in_place(&top, Version::own()?).map(|line| vec![line])
}

/// Say what a download shows to others, and go on only after a typed `yes`:
/// no script and no timer starts one.
fn confirm_download(lines: &[&str]) -> Result<(), Refusal> {
    let refused = |text: &str| Refusal::new("not-confirmed", text);
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        return Err(refused("this asks on a terminal only, and nothing was fetched"));
    }
    lines.iter().for_each(|line| say(line));
    match activate::answer() {
        Ok(answer) if answer.trim() == "yes" => Ok(()),
        _ => Err(refused("not confirmed, and nothing was fetched")),
    }
}

fn cannot_open(e: std::io::Error) -> Refusal {
    Refusal::new("unreadable", format!("cannot open the volume: {e}"))
}

/// Put a version that waits on the volume mounted at `top` in place, before
/// `check` or `activate` looks at anything, and run the line `rest` again
/// with it: the file `origin`, which held this program, holds the new one now.
/// A line that no person typed is not run again: the window knows only the
/// words of its own version.
fn put_update_in_place(top: &Path, origin: &Path, rest: &[OsString]) -> Result<(), Refusal> {
    let Some(new) = place_waiting(top, Path::new(memfd::SELF_EXE))? else { return Ok(()) };
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        let text = "this was started by the version before, so it stops here";
        return Err(Refusal::new("update-placed", text));
    }
    let error =
        std::os::unix::process::CommandExt::exec(std::process::Command::new(origin).args(rest));
    Err(Refusal::new("copy", format!("cannot run version {new}: {error}")))
}

/// The version that waited and is in place now. A program at `running` that
/// is not the volume's installed one changes nothing: its own check refuses.
fn place_waiting(top: &Path, running: &Path) -> Result<Option<Version>, Refusal> {
    let volume = Top::open(top).map_err(cannot_open)?;
    let installed = || installed::check_program(volume.fd(), running).is_ok();
    let Some(placed) = update::place(&volume, installed)? else { return Ok(None) };
    say(&placed.say());
    Ok(Some(placed.new))
}

/// `activate`: run again from a copy in RAM, then enter from there.
fn activate(arg0: &OsString, rest: &[OsString], kernel: Option<&str>) -> ExitCode {
    let ended = match memfd::running_from_memfd() {
        Ok(false) => before_copy(rest),
        Ok(true) => match memfd::origin(Path::new(arg0), Path::new(memfd::SELF_EXE)) {
            Ok(origin) => activate::activate(&origin, kernel),
            Err(e) => Ended::Refused(Refusal::new("copy", format!("not started as a copy: {e}"))),
        },
        Err(e) => {
            Ended::Refused(Refusal::new("copy", format!("cannot read this program's file: {e}")))
        }
    };
    match ended {
        Ended::Handed => ExitCode::SUCCESS,
        Ended::Refused(refusal) => {
            crate::readiness::say_refused(&refusal);
            ExitCode::FAILURE
        }
        Ended::PowerOff(refusal) => {
            // The power-off first, the words only when it returned.
            power::off_first(&Real, load::unload, say, &refusal);
            ExitCode::FAILURE
        }
    }
}

/// Before the copy: root and no record of the terminal, the volume, the location check, the copy.
fn before_copy(rest: &[OsString]) -> Ended {
    let checked = unrecorded_root().and_then(|_quiet| {
        let origin: PathBuf = std::fs::canonicalize(memfd::SELF_EXE)
            .map_err(|e| Refusal::new("copy", format!("cannot read this program's file: {e}")))?;
        let volume = volume::of_program(&origin)?;
        put_update_in_place(&volume.root, &origin, rest)?;
        let result = checks::before_copy(&volume.root);
        checks::report(&[(checks::BEFORE_COPY.to_string(), result)])
    });
    match checked {
        Err(refusal) => Ended::Refused(refusal),
        Ok(()) => {
            let error = memfd::reexec(rest.iter().cloned());
            Ended::Refused(Refusal::new("copy", format!("cannot run from a copy in RAM: {error}")))
        }
    }
}

/// `check`: the readiness report on standard output, and success only when
/// `activate` would go on, with the kernel release `kernel` where one is
/// named by the line `rest`.
fn check(rest: &[OsString], kernel: Option<&str>) -> ExitCode {
    let origin = unrecorded_root().and_then(|quiet| {
        let origin = std::fs::canonicalize(memfd::SELF_EXE)
            .map_err(|e| Refusal::new("copy", format!("cannot read this program's file: {e}")))?;
        // Without a volume there is no update: the report says what is wrong.
        if let Ok(volume) = volume::of_program(&origin) {
            put_update_in_place(&volume.root, &origin, rest)?;
        }
        Ok((origin, quiet))
    });
    let report = match origin {
        Ok((origin, _quiet)) => crate::readiness::run(&origin, kernel),
        Err(refusal) => {
            let mut report = crate::readiness::Report::default();
            report.refused(&refusal);
            report
        }
    };
    let shown = std::io::Write::write_all(&mut std::io::stdout(), report.render(kernel).as_bytes());
    if report.is_ready() && shown.is_ok() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
