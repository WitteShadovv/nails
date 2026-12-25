// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Argument parsing tests for the commands clap runs, and which commands count
//! as mutating
//!
//! Only parsing is tested here; the CLI integration tests cover execution and
//! the exit statuses the handlers return.

use super::args::VerifyArgs;
use super::*;
use clap::CommandFactory;
use std::collections::BTreeSet;

fn parse(argv: &[&str]) -> Cli {
    Cli::try_parse_checked_from(std::iter::once("nails").chain(argv.iter().copied())).unwrap()
}

fn verify(argv: &[&str]) -> (GlobalArgs, VerifyArgs) {
    let cli = parse(&[&["verify"], argv].concat());
    match cli.command {
        Commands::Verify(args) => (cli.global, args),
        other => panic!("expected verify, got {other:?}"),
    }
}

#[test]
fn test_verify_flags() {
    assert_eq!(verify(&[]), (GlobalArgs::default(), VerifyArgs::default()));
    let (global, args) = verify(&["--deep", "--json"]);
    assert!(args.deep);
    assert!(global.json);
}

/// A line of an entry verb that clap reaches is one the entry did not take
/// (main.rs hands the entry its own lines first): it is a usage error.
#[test]
fn an_entry_verb_reached_through_clap_is_a_usage_error() {
    for argv in [
        &["activate", "--kernel", "6.1", "--json"][..],
        &["status", "-q"],
        &["check", "-v"],
        &["init", "--clone", "--ascii"],
    ] {
        let status = super::execute_command(
            parse(argv),
            &OutputSettings::default(),
            &nails_core::RuntimeEnv::from_process_env(),
        );
        assert_eq!(status, ExitStatus::Usage, "{argv:?}");
    }
}

#[test]
fn test_only_the_commands_that_change_the_system_count_as_mutating() {
    // An interrupt must not kill a mutating command between the new
    // configuration file and its rename, so it installs the cancellation
    // handlers and sheds OOM priority. Every other command keeps the default
    // signal behaviour, so an interrupt stops it at once.
    let mutating: &[&[&str]] = &[
        &["config", "set", "window.emergency", "poweroff"],
        &["config", "unset", "window.emergency"],
        #[cfg(feature = "gui")]
        &["helper", "--stdio"],
    ];
    let other: &[&[&str]] = &[
        &["activate"],
        &["check"],
        &["deactivate"],
        &["emergency"],
        &["status"],
        &["init", "--clone"],
        &["media"],
        &["unfence", "8:0:1"],
        &["update", "--undo"],
        &["listen"],
        &["guard"],
        &["refence"],
        &["verify"],
        &["config", "path"],
        &["config", "show"],
        &["config", "validate"],
        &["completions", "bash"],
        #[cfg(feature = "gui")]
        &["gui"],
    ];
    for argv in mutating {
        assert!(command_is_mutating(&parse(argv).command), "{argv:?}");
    }
    for argv in other {
        assert!(!command_is_mutating(&parse(argv).command), "{argv:?}");
    }

    // Every subcommand is sorted into one of the two lists, so a new one has
    // to be.
    let sorted: BTreeSet<String> = mutating
        .iter()
        .chain(other)
        .map(|argv| argv[0].to_string())
        .collect();
    let subcommands: BTreeSet<String> = Cli::command()
        .get_subcommands()
        .map(|sub| sub.get_name().to_string())
        .filter(|name| name != "help")
        .collect();
    assert_eq!(sorted, subcommands);
}

/// Every command that keeps the default signal action prints, under `--json`,
/// the cancel envelope of the command whose envelope it prints.
#[test]
fn only_the_commands_that_print_an_envelope_report_a_signal_as_their_cancel() {
    for (argv, name) in [
        (&["verify"][..], Some("verify")),
        (&["config", "path"], Some("config")),
        (&["completions", "bash"], None),
        (&["status"], None),
    ] {
        let command = parse(argv).command;
        assert!(!command_is_mutating(&command), "{argv:?}");
        assert_eq!(envelope_command(&command), name, "{argv:?}");
    }
}
