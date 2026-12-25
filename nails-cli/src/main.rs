// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! # NAILS CLI Binary Entry Point
//!
//! The entry's verbs (`activate`, `check`, `deactivate`, `emergency`,
//! `status`, `init` and the session's own) go to the entry before anything
//! else runs but the core-dump guard: no clap, no configuration, no log, no environment snapshot, so
//! the program the entry runs is the one the kexec matrix tests. Every other
//! line is the CLI's (lib.rs).

use nails::cli::{Cli, execute_command};
use std::ffi::OsString;

fn main() -> std::process::ExitCode {
    // First, for every line, the entry's too: no crash from here on may dump
    // core onto the decoy.
    let core_dump_error = nails::cli::disable_core_dumps();

    let mut args = std::env::args_os();
    let arg0 = args.next().unwrap_or_default();
    let rest: Vec<OsString> = args.collect();
    // An emergency first, whatever else its line holds: clap's definition
    // reads the verb, and the entry powers off.
    if nails::cli::main_guard::is_emergency_line(&rest) {
        return nails_kexec::entry::run(&arg0, &[OsString::from("emergency")], core_dump_error);
    }
    if nails_kexec::entry::is_entry_line(&rest) {
        return nails_kexec::entry::run(&arg0, &rest, core_dump_error);
    }
    // A line of the soft-reboot engine gets one line naming the migration
    // guide, exit 2, before clap would answer it as an unknown command.
    if let Some(status) = nails::cli::main_guard::refuse_retired_line(&rest) {
        return status.to_exit_code();
    }

    // A panic exits 1, a code of the exit table, with the one error envelope
    // under --json, instead of the runtime's 101 with nothing on stdout.
    nails::cli::exit_code_catching_panics(|| {
        // The window's helper on the decoy runs from a copy in RAM.
        #[cfg(feature = "gui")]
        if let Err(why) = nails::cli::find_own_file(&arg0) {
            eprintln!("nails does not run: {why}");
            return std::process::ExitCode::FAILURE;
        }
        run(core_dump_error)
    })
}

/// Everything after the core-dump guard: parsing, the root gate, logging and
/// the command itself.
fn run(core_dump_error: Option<std::io::Error>) -> std::process::ExitCode {
    // Read the environment exactly once. Every handler receives this snapshot,
    // and it is installed for the leaf helpers (the process runner, the
    // runtime-safety switch) that sit below every handler; nothing else reads
    // the process environment.
    let runtime_env = nails_core::RuntimeEnv::from_process_env();

    // A helper line that pkexec started is held to `helper --stdio` before
    // clap, whose help and version answers would exit 0.
    if let Some(status) = nails::cli::main_guard::refuse_helper_line_under_pkexec(&runtime_env) {
        return status.to_exit_code();
    }

    let cli = Cli::parse_checked();
    nails_core::runtime_env::install(runtime_env.clone());

    // The window's helper started by pkexec takes no argument but `--stdio`,
    // refused before anything reads a configuration it could name.
    if let Some(status) =
        nails::cli::main_guard::refuse_helper_options_under_pkexec(&cli.command, &runtime_env)
    {
        return status.to_exit_code();
    }

    // Resolve verbosity, colour and ASCII once, before anything prints.
    let settings = nails::cli::OutputSettings::detect(&cli.global, &runtime_env);
    settings.install();

    // Refuse privileged commands run without root before logging is initialised
    // or any handler runs, so an unprivileged invocation writes no log or state
    // file and the operator gets one clear `sudo` instruction.
    if let Some(status) =
        nails::cli::main_guard::enforce_root(&cli.command, &settings, &runtime_env)
    {
        return status.to_exit_code();
    }

    // Diagnostics go to stderr for every command; stdout carries only the
    // command's own output (under --json, its documented JSON). No command
    // left here writes a log file.
    nails::cli::logging::init_subscriber(&settings);

    // Route panics through tracing and keep source paths and payloads off
    // stderr. Installed after the subscriber exists.
    nails::cli::install_panic_hook();

    if let Some(err) = core_dump_error {
        tracing::debug!(error = %err, "could not fully disable core dumps");
    }

    execute_command(cli, &settings, &runtime_env).to_exit_code()
}
