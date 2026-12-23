// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The development binary of the kexec entry (see the crate's docs).

use nails_enter::{guard::End, load, memfd};
use nails_kexec::activate::{self, say};
use nails_kexec::cli::{self, Verb};
use nails_kexec::finish::Ended;
use nails_kexec::media::{self, Places};
use nails_kexec::power::{self, Real};
use nails_kexec::{Refusal, checks, endings, volume};
use nails_teardown::whole_root::tools;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args_os();
    let arg0 = args.next().unwrap_or_default();
    let rest: Vec<OsString> = args.collect();
    let Some(verb) = cli::parse(&rest) else {
        say(cli::USAGE);
        return ExitCode::from(2);
    };
    let done = match verb {
        Verb::Activate { kernel } => return activate(&arg0, &rest, kernel.as_deref()),
        Verb::Cancel => root().and_then(|()| {
            let loaded = || load::loaded(Path::new(load::KEXEC_LOADED));
            power::cancel(&Real, loaded, load::unload)
        }),
        Verb::Check => return check(&arg0),
        Verb::Deactivate => power::deactivate(),
        Verb::Emergency => Err(Refusal::new("emergency", power::panic_off(&Real).to_string())),
        Verb::Listen => root().and_then(|()| {
            let mut devices = endings::Devices::new(Path::new(endings::INPUT_DIR));
            let error = endings::listen(&mut devices, &Real);
            let text = format!("the power-off did not happen: {error}; hold the power button");
            Err(Refusal::new("ending", text))
        }),
        Verb::Guard => match nails_kexec::guard::run() {
            End::Left | End::Clean => Ok(()),
            End::PowerOff => Err(Refusal::new("guard", "the power-off did not happen")),
        },
        Verb::Status => root().and_then(|()| {
            // Inside a session first: the rest reads the volume from the decoy.
            let systemctl = tools::find(None, "systemctl");
            let active = |unit: &str| unit_active(systemctl.as_deref(), unit);
            let rows = nails_kexec::network::running_status(Path::new("/"), active)?;
            rows.iter().for_each(|line| say(line));
            let origin = std::fs::canonicalize(memfd::SELF_EXE).map_err(|e| {
                Refusal::new("copy", format!("cannot read this program's file: {e}"))
            })?;
            let volume = volume::of_program(&origin)?;
            let root = nails_enter::kernel::open_root(&volume.root)
                .map_err(|e| Refusal::new("unreadable", format!("cannot open the volume: {e}")))?;
            let loaded = load::loaded(Path::new(load::KEXEC_LOADED)).map_err(|e| {
                Refusal::new("unreadable", format!("cannot read {}: {e}", load::KEXEC_LOADED))
            })?;
            let lines = nails_kexec::report::status(rustix::fd::AsFd::as_fd(&root), loaded)?;
            lines.iter().for_each(|line| say(line));
            Ok(())
        }),
        Verb::Media => root().and_then(|()| {
            nails_kexec::media::media(&Places::running()?)?.iter().for_each(|line| say(line));
            Ok(())
        }),
        Verb::Unfence { identity } => root().and_then(|()| {
            let places = Places::running()?;
            let words = nails_kexec::media::unfence(&places, &media::Real, &identity)?;
            words.iter().for_each(|line| say(line));
            Ok(())
        }),
        Verb::Refence => root()
            .and_then(|()| Places::running())
            .and_then(|places| media::refence_or_off(&places, &media::Real, &Real)),
        Verb::Init { source } => root().and_then(|()| {
            let origin = std::fs::canonicalize(memfd::SELF_EXE).map_err(|e| {
                Refusal::new("copy", format!("cannot read this program's file: {e}"))
            })?;
            nails_kexec::init_nixos::init(&origin, &source)
        }),
        Verb::Clone { with } => root().and_then(|()| {
            let origin = std::fs::canonicalize(memfd::SELF_EXE).map_err(|e| {
                Refusal::new("copy", format!("cannot read this program's file: {e}"))
            })?;
            nails_kexec::clone::init(&origin, &with)
        }),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(refusal) => {
            say(&refusal.to_string());
            ExitCode::FAILURE
        }
    }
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

/// `activate`: run again from a copy in RAM, then enter from there.
fn activate(arg0: &OsString, rest: &[OsString], kernel: Option<&str>) -> ExitCode {
    let ended = match memfd::running_from_memfd() {
        Ok(false) => before_copy(arg0, rest),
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
            say(&refusal.to_string());
            ExitCode::FAILURE
        }
        Ended::PowerOff(refusal) => {
            // The power-off first, the words only when it returned.
            power::off_first(&Real, load::unload, say, &refusal);
            ExitCode::FAILURE
        }
    }
}

/// Before the copy: root, the volume, the location check, the copy.
fn before_copy(arg0: &OsString, rest: &[OsString]) -> Ended {
    let checked = root().and_then(|()| {
        let origin: PathBuf = std::fs::canonicalize(memfd::SELF_EXE)
            .map_err(|e| Refusal::new("copy", format!("cannot read this program's file: {e}")))?;
        let volume = volume::of_program(&origin)?;
        let result = checks::before_copy(&volume.root, Some(arg0.as_os_str()));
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
/// `activate` would go on.
fn check(arg0: &OsString) -> ExitCode {
    let origin = root().and_then(|()| {
        std::fs::canonicalize(memfd::SELF_EXE)
            .map_err(|e| Refusal::new("copy", format!("cannot read this program's file: {e}")))
    });
    let report = match origin {
        Ok(origin) => nails_kexec::readiness::run(&origin, arg0),
        Err(refusal) => {
            let mut report = nails_kexec::readiness::Report::default();
            report.refused(&refusal);
            report
        }
    };
    let shown = std::io::Write::write_all(&mut std::io::stdout(), report.render().as_bytes());
    if report.is_ready() && shown.is_ok() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
