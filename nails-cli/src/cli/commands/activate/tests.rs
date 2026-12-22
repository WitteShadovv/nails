// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::execute;
use crate::cli::args::ActivateArgs;
use crate::cli::output::test_support::{envelope, stdout_lines};
use crate::cli::output::{ExitStatus, OutputMode, OutputSettings};
use nails_core::NailsError;
use std::path::PathBuf;

const SUBPROCESS_TEST_NAME: &str = "cli::commands::activate::tests::subprocess_activate_entrypoint";

fn run_subprocess(case: &str, config_path: Option<&std::path::Path>) -> std::process::Output {
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", SUBPROCESS_TEST_NAME, "--nocapture", "--quiet"])
        .env("NAILS_ACTIVATE_SUBPROCESS_CASE", case);

    if let Some(path) = config_path {
        command.env("NAILS_ACTIVATE_SUBPROCESS_CONFIG", path);
    }

    command
        .output()
        .expect("failed to run activate subprocess test")
}

#[test]
fn subprocess_activate_entrypoint() {
    let Ok(case) = std::env::var("NAILS_ACTIVATE_SUBPROCESS_CASE") else {
        return;
    };

    // The child stands in for the CLI entry point: it reads the environment the
    // parent prepared on the `Command` exactly once and installs it, as `main`
    // does.
    let env = nails_core::RuntimeEnv::from_process_env();
    nails_core::runtime_env::install(env.clone());

    let execute =
        |settings: &OutputSettings, args: &ActivateArgs, config: Option<&std::path::Path>| {
            execute(settings, &env, args, config)
        };

    let config_override = std::env::var_os("NAILS_ACTIVATE_SUBPROCESS_CONFIG").map(PathBuf::from);

    let config = config_override.as_deref();
    let ascii = OutputSettings {
        ascii: true,
        ..OutputSettings::default()
    };
    let keep_session = ActivateArgs::default();
    let dry_run = ActivateArgs {
        dry_run: true,
        overlay_only: true,
        ..ActivateArgs::default()
    };

    let status = match case.as_str() {
        "needs-confirmation-off-tty" => {
            execute(&OutputSettings::default(), &ActivateArgs::default(), config)
        }
        "needs-confirmation-plain" => execute(&ascii, &ActivateArgs::default(), config),
        "invalid-config" => execute(&OutputSettings::default(), &keep_session, config),
        "dry-run" => execute(
            &OutputSettings {
                verbosity: nails_core::Verbosity::Debug,
                ..ascii
            },
            &dry_run,
            config,
        ),
        "dry-run-no-color" => execute(&OutputSettings::default(), &dry_run, config),
        "dry-run-color" => execute(
            &OutputSettings {
                color_stdout: true,
                color_stderr: true,
                ..OutputSettings::default()
            },
            &dry_run,
            config,
        ),
        "commit-json-enqueued" => report_commit(&json(), &["hidden kernel differs"], Ok(())),
        "commit-json-refused" => report_commit(&json(), &[], Err(refused())),
        "commit-human-enqueued" => report_commit(&ascii, &[], Ok(())),
        "commit-human-refused" => report_commit(&ascii, &[], Err(refused())),
        other => panic!("unknown activate subprocess case: {other}"),
    };
    crate::cli::chokepoint::exit_process(status.code());
}

fn json() -> OutputSettings {
    OutputSettings {
        mode: OutputMode::Json,
        ..OutputSettings::default()
    }
}

/// What the stand-in for the commit prints on stdout when it runs: the moment
/// the soft-reboot would be enqueued.
const ENQUEUED: &str = "<the soft-reboot is enqueued here>";

/// The error the commit returns when systemd refuses the soft-reboot.
fn refused() -> NailsError {
    NailsError::InvalidState("systemctl could not enqueue soft-reboot.target".to_string())
}

/// Report the commit of a prepared entry with `warnings`, through a stand-in
/// for the commit that prints [`ENQUEUED`] and then gives `outcome`.
fn report_commit(
    settings: &OutputSettings,
    warnings: &[&str],
    outcome: Result<(), NailsError>,
) -> ExitStatus {
    use nails_teardown::whole_root::plan::{PLAN_VERSION, Plan};
    let plan = Plan::from_json(
        &serde_json::json!({
            "version": PLAN_VERSION,
            "hidden_root": "/mnt/data",
            "upper": "/mnt/data/root/upper",
            "work": "/mnt/data/root/work",
            "decoy_root": {"source": "/dev/vda2", "fstype": "ext4"},
            "decoy": {"init": "/sbin/init"},
            "hidden": {"init": "/sbin/init"},
        })
        .to_string(),
    )
    .expect("a minimal plan");
    let entry = nails_core::session::Entry {
        plan,
        decisions: Vec::new(),
        warnings: warnings.iter().map(|warning| warning.to_string()).collect(),
        setup_failure: None,
    };
    super::commit_and_report(settings, &entry, 1.0, || {
        crate::cli::output::println_tolerating_broken_pipe(ENQUEUED);
        outcome
    })
}

/// Under `--json` a soft-reboot that cannot be enqueued is the only envelope
/// on stdout: printed after the attempt, `ok` false with the error
/// `soft_reboot`, exit 1. The prepared result never comes first for a reader
/// of the first line to trust.
#[test]
fn a_soft_reboot_that_fails_is_the_only_envelope() {
    let output = run_subprocess("commit-json-refused", None);
    let lines = stdout_lines(&output);
    assert_eq!(
        lines.len(),
        2,
        "the stand-in's line, one envelope: {output:?}"
    );
    assert_eq!(lines[0], ENQUEUED, "{output:?}");
    let value = envelope("activate", &lines[1]);
    assert_eq!(value["ok"], false, "{value}");
    assert_eq!(value["error"]["code"], "soft_reboot", "{value}");
    assert!(
        value["error"]["message"]
            .as_str()
            .is_some_and(|message| message.ends_with("nothing changed")),
        "{value}"
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
}

/// An enqueued soft-reboot is one success envelope, printed once it is
/// enqueued; with a warning it is still `ok`, and exits 9.
#[test]
fn an_enqueued_soft_reboot_is_one_envelope_printed_after_it() {
    let output = run_subprocess("commit-json-enqueued", None);
    let lines = stdout_lines(&output);
    assert_eq!(
        lines.len(),
        2,
        "the stand-in's line, one envelope: {output:?}"
    );
    assert_eq!(lines[0], ENQUEUED, "{output:?}");
    let value = envelope("activate", &lines[1]);
    assert_eq!(value["ok"], true, "{value}");
    assert_eq!(value["data"]["status"], "entering_with_warnings", "{value}");
    assert_eq!(
        value["data"]["warnings"][0], "hidden kernel differs",
        "{value}"
    );
    assert_eq!(output.status.code(), Some(9), "{output:?}");
}

/// A person reads the result before the commit, which ends the terminal,
/// however the commit goes; a failure to enqueue the soft-reboot follows on
/// stderr.
#[test]
fn a_person_reads_the_result_before_the_commit() {
    for (case, code) in [("commit-human-enqueued", 0), ("commit-human-refused", 1)] {
        let output = run_subprocess(case, None);
        let lines = stdout_lines(&output);
        assert_eq!(
            lines.first().map(String::as_str),
            Some("[PASS] Hidden session prepared in 1.0s"),
            "{case}: {output:?}"
        );
        assert!(
            !lines.iter().any(|line| line.starts_with('{')),
            "{case}: {output:?}"
        );
        assert_eq!(
            lines.last().map(String::as_str),
            Some(ENQUEUED),
            "{case}: {output:?}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            stderr.contains(
                "error: Invalid state: systemctl could not enqueue soft-reboot.target\n  \
                 the next root was removed again; nothing changed"
            ),
            code == 1,
            "{case}: {stderr}"
        );
        assert_eq!(output.status.code(), Some(code), "{case}: {output:?}");
    }
}

#[test]
fn execute_refuses_off_tty_without_yes() {
    use std::io::Write;

    let temp_dir = tempfile::tempdir().unwrap();
    let hidden_root = temp_dir.path().join("hidden-volume");
    std::fs::create_dir_all(&hidden_root).unwrap();

    let mut config = tempfile::NamedTempFile::new().unwrap();
    writeln!(config, "hidden_volume_root = \"{}\"", hidden_root.display()).unwrap();

    let output = run_subprocess("needs-confirmation-off-tty", Some(config.path()));
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(2), "stderr={stderr}");
    assert!(
        stderr.contains("stdin is not a terminal"),
        "stderr={stderr}"
    );
}

#[test]
fn execute_exits_3_with_hint_for_unknown_key() {
    use std::io::Write;

    let mut config = tempfile::NamedTempFile::new().unwrap();
    writeln!(
        config,
        "hidden_volume_root = \"/mnt/hv\"\nnixos_flak = \"x\""
    )
    .unwrap();

    let output = run_subprocess("invalid-config", Some(config.path()));
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(3), "stderr={stderr}");
    assert!(stderr.contains("invalid config"), "{stderr}");
    assert!(
        stderr.contains("unknown key `nixos_flak` (did you mean `nixos_flake`?)"),
        "{stderr}"
    );
    assert_eq!(stderr.trim().lines().count(), 1, "one error line: {stderr}");
}

#[test]
fn execute_exits_3_for_unknown_nested_key() {
    use std::io::Write;

    let mut config = tempfile::NamedTempFile::new().unwrap();
    writeln!(config, "[sleep_policy]\nmod = \"warn\"").unwrap();

    let output = run_subprocess("invalid-config", Some(config.path()));
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(3), "stderr={stderr}");
    assert!(stderr.contains("did you mean `mode`?"), "{stderr}");
}

#[test]
fn execute_exits_3_with_one_line_for_missing_explicit_config() {
    let temp_dir = tempfile::tempdir().unwrap();
    let missing = temp_dir.path().join("missing.toml");

    let output = run_subprocess("invalid-config", Some(&missing));
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(3), "stderr={stderr}");
    // The child is this test binary, so it names this binary's path.
    assert_eq!(
        stderr.trim(),
        format!(
            "error: config file not found: {} (run `{}` or pass --config)",
            missing.display(),
            nails_core::next_step::sudo_line(nails_core::next_step::NextStep::Init)
        )
    );
}

#[test]
fn execute_routes_into_dry_run_mode() {
    use std::io::Write;

    let temp_dir = tempfile::tempdir().unwrap();
    let hidden_root = temp_dir.path().join("hidden-volume");
    std::fs::create_dir_all(&hidden_root).unwrap();

    let mut config = tempfile::NamedTempFile::new().unwrap();
    writeln!(config, "hidden_volume_root = \"{}\"", hidden_root.display()).unwrap();

    // --dry-run is a thin alias for `check`; the tempdir is not a mounted hidden
    // volume, so the readiness check refuses with exit 4 but still reports.
    let output = run_subprocess("dry-run", Some(config.path()));
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert_eq!(output.status.code(), Some(4), "stdout={stdout}");
    assert!(stdout.contains("NAILS Readiness Check"), "stdout={stdout}");
    assert!(stdout.contains("Pre-flight checks:"), "stdout={stdout}");
}

#[test]
fn execute_no_color_keeps_unicode_but_strips_ansi_from_failures() {
    use std::io::Write;

    let temp_dir = tempfile::tempdir().unwrap();
    let hidden_root = temp_dir.path().join("hidden-volume");
    std::fs::create_dir_all(&hidden_root).unwrap();

    let mut config = tempfile::NamedTempFile::new().unwrap();
    writeln!(config, "hidden_volume_root = \"{}\"", hidden_root.display()).unwrap();

    let output = run_subprocess("dry-run-no-color", Some(config.path()));
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert_eq!(output.status.code(), Some(4), "stdout={stdout}");
    // A failing check renders the Unicode fail mark without any ANSI colour.
    assert!(stdout.contains("✗"), "stdout={stdout}");
    assert!(!stdout.contains("\u{001b}"), "stdout={stdout}");
}

#[test]
fn execute_ascii_uses_ascii_for_failures() {
    use std::io::Write;

    let temp_dir = tempfile::tempdir().unwrap();
    let hidden_root = temp_dir.path().join("hidden-volume");
    std::fs::create_dir_all(&hidden_root).unwrap();

    let mut config = tempfile::NamedTempFile::new().unwrap();
    writeln!(config, "hidden_volume_root = \"{}\"", hidden_root.display()).unwrap();

    // Off a terminal without -y, activate refuses at the confirmation gate; in
    // ASCII mode that failure renders without any non-ASCII mark.
    let output = run_subprocess("needs-confirmation-plain", Some(config.path()));
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(2), "stderr={stderr}");
    assert!(stderr.is_ascii(), "stderr={stderr}");
    assert!(!stderr.contains("✗"), "stderr={stderr}");
}

#[test]
fn execute_colour_settings_paint_dry_run_marks() {
    let output = run_subprocess("dry-run-color", None);
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert_eq!(output.status.code(), Some(4), "stdout={stdout}");
    // A failing check paints its mark red when colour is on.
    assert!(
        stdout.contains("\u{001b}[1;31m✗\u{001b}[0m"),
        "stdout={stdout}"
    );
}

/// The progress line names the hidden NixOS build only when there is one (not
/// on Debian or Ubuntu, not with `--overlay-only`); the pre-flight checks
/// always run.
#[test]
fn the_progress_line_names_only_the_steps_the_entry_runs() {
    assert_eq!(
        super::preparing_line(true),
        "Preparing the hidden session (pre-flight, next root, hidden NixOS system)..."
    );
    assert_eq!(
        super::preparing_line(false),
        "Preparing the hidden session (pre-flight, next root)..."
    );
}

/// The notes every baseline carries are not findings: a clean decoy is "no
/// known residue" without a count, and the other states count only their
/// warnings and critical findings, in the right number.
#[test]
fn the_residue_baseline_counts_only_warnings_and_critical_findings() {
    use nails_core::{Finding, ScanDepth, Severity, VerifyResult, VerifyStatus};
    let note = |text: &str| Finding::new(Severity::Info, "memory", text);
    let warn = |text: &str| Finding::new(Severity::Warn, "file", text);
    let critical = |text: &str| Finding::new(Severity::Critical, "mount", text);
    let notes = vec![
        note("RAM keeps the session's data until power-off"),
        note("Decoy-scoped baseline"),
        note("noted: timesync-clock"),
    ];
    let result = |status, mut findings: Vec<Finding>| {
        findings.extend(notes.clone());
        VerifyResult::new(status, findings, ScanDepth::Standard)
    };

    let clean = result(VerifyStatus::Secure, Vec::new());
    assert_eq!(super::baseline_summary(&clean), "no known residue");

    let one = result(VerifyStatus::Warning, vec![warn("a")]);
    assert_eq!(super::baseline_summary(&one), "1 warning");
    let two = result(VerifyStatus::Warning, vec![warn("a"), warn("b")]);
    assert_eq!(super::baseline_summary(&two), "2 warnings");

    let only_critical = result(VerifyStatus::Critical, vec![critical("c")]);
    assert_eq!(
        super::baseline_summary(&only_critical),
        "1 critical finding"
    );
    let mixed = result(
        VerifyStatus::Critical,
        vec![critical("c"), critical("d"), warn("a")],
    );
    assert_eq!(
        super::baseline_summary(&mixed),
        "2 critical findings, 1 warning"
    );
}

/// Without a config file activation says so before it asks, because every
/// opt-in protection then keeps its default; with one it says nothing.
#[test]
fn a_missing_config_file_is_announced_and_a_present_one_is_not() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("nails.toml");
    let defaults = nails_core::LoadedConfig::defaults(&missing);
    assert_eq!(
        super::defaults_notice(&defaults),
        Some(format!(
            "No config file at {}: activation uses the built-in defaults.",
            missing.display()
        ))
    );

    std::fs::write(&missing, "show_opsec_reminders = false\n").unwrap();
    let found = nails_core::LoadedConfig::load(&missing).unwrap();
    assert_eq!(super::defaults_notice(&found), None);
}

/// `activate --dry-run` runs `check` with the options activation itself runs
/// the pre-flight checks with, for every combination of the shared flags.
#[test]
fn a_dry_run_checks_with_the_options_activation_uses() {
    for bits in 0..16u8 {
        let args = ActivateArgs {
            overlay_only: bits & 1 != 0,
            allow_persistent_decoy: bits & 2 != 0,
            allow_decoy_storage: bits & 4 != 0,
            allow_discards: bits & 8 != 0,
            dry_run: true,
            ..ActivateArgs::default()
        };
        assert_eq!(
            crate::cli::commands::check::preflight_options(&super::dry_run_check_args(&args)),
            super::activate_options(&args).enter_options().preflight(),
            "{args:?}"
        );
    }
}

/// `nails check` and `nails activate` given the same flags on the command line
/// derive the same pre-flight options, so `check --allow-discards` reports
/// what `activate --allow-discards` would do, for every combination of the
/// shared flags.
#[test]
fn check_and_activate_take_the_same_options_from_the_same_flags() {
    use crate::cli::args::{Cli, Commands};
    let parse = |command: &str, flags: &[&str]| {
        let argv = ["nails", command].into_iter().chain(flags.iter().copied());
        Cli::try_parse_checked_from(argv)
            .unwrap_or_else(|error| panic!("{command} {flags:?}: {error}"))
            .command
    };
    for bits in 0..16u8 {
        let flags: Vec<&str> = [
            (bits & 1 != 0, "--overlay-only"),
            (bits & 2 != 0, "--allow-persistent-decoy"),
            (bits & 4 != 0, "--allow-decoy-storage"),
            (bits & 8 != 0, "--allow-discards"),
        ]
        .into_iter()
        .filter_map(|(given, flag)| given.then_some(flag))
        .collect();
        let (Commands::Check(check), Commands::Activate(activate)) =
            (parse("check", &flags), parse("activate", &flags))
        else {
            panic!("{flags:?}: expected check and activate");
        };
        let options = crate::cli::commands::check::preflight_options(&check);
        let activation = super::activate_options(&activate).enter_options();
        assert_eq!(options, activation.preflight(), "{flags:?}");
        assert_eq!(options.allow_discards, bits & 8 != 0, "{flags:?}");
    }
}

/// The advisories come before what the switch does, each with its fix
/// indented below it, so the operator reads them before answering; the
/// overridden refusal stays with the switch's own lines.
#[test]
fn the_advisories_come_before_the_question() {
    use nails_core::hidden_root::{Refusal, RefusalKind};
    use nails_core::session::package_drift::Advisory;
    let style = OutputSettings {
        ascii: true,
        ..OutputSettings::default()
    }
    .stderr_style();
    let advisory = Advisory {
        name: "package-drift",
        message: "the decoy changed 1 package".to_string(),
        fix: Some("In a hidden session, update it.".to_string()),
    };
    let refusal = Refusal::new(
        RefusalKind::SameDeviceAsRoot,
        std::path::Path::new("/mnt/data"),
    );
    let lines = super::prompt_lines(style, Some(&refusal), &[advisory]);
    assert_eq!(
        lines,
        vec![
            "[WARN] the decoy changed 1 package".to_string(),
            "    In a hidden session, update it.".to_string(),
            "[WARN] Activation soft-reboots into the hidden session.".to_string(),
            "    Every program closes and you are logged out; unsaved work is lost.".to_string(),
            format!("    {}.", refusal.warning()),
        ]
    );
    // Without advisories the question is as it was.
    assert_eq!(super::prompt_lines(style, None, &[]).len(), 2);
}

/// `n` ends the activation with exit 130 (cancelled), the same as Ctrl+C at the
/// prompt or any other signal cancel; only `y` goes on. Each cancel at the
/// prompt has the prompt's notice: nothing built, and no line break, even on
/// a terminal, since the question has ended its own line.
#[test]
fn the_answer_decides_how_the_activation_ends() {
    use crate::cli::output::activate::{Cancel, CancelFacts, CancelNotice};
    use nails_core::app::activate::RootStorage;
    for storage in [RootStorage::OwnVolume, RootStorage::Allowed] {
        let facts = CancelFacts {
            storage,
            builds: true,
            on_terminal: true,
        };
        assert_eq!(super::stop_status(super::Answer::Yes, facts), None);
        let notice = match storage {
            RootStorage::OwnVolume => CancelNotice::Plain,
            _ => CancelNotice::AllowedStorage,
        };
        // A "no" cancels with 130, the same as a Ctrl+C, and so does the end
        // of the input (Ctrl+D): all read as a cancel.
        for answer in [
            super::Answer::No,
            super::Answer::Cancelled,
            super::Answer::EndOfInput,
        ] {
            let (status, cancel) = super::stop_status(answer, facts).expect("a cancel");
            assert_eq!(status.code(), 130, "{answer:?}");
            assert_eq!(
                cancel,
                Cancel {
                    notice,
                    below_echo: false
                },
                "{answer:?} {storage:?}"
            );
            assert_eq!(cancel, facts.at_prompt());
        }
    }
}

/// The question ends its own line whatever the answer: an answer typed with
/// Enter ends it as the terminal echoes the Enter, while Ctrl+C and the end of
/// the input (Ctrl+D), which echo no newline, leave it to the question, so
/// the result never starts on the question's row.
#[test]
fn the_question_ends_its_line_for_every_answer() {
    use super::Answer;
    for (answer, ending) in [
        (Answer::Yes, "Continue? [y/N]: "),
        (Answer::No, "Continue? [y/N]: "),
        (Answer::Cancelled, "Continue? [y/N]: \n"),
        (Answer::EndOfInput, "Continue? [y/N]: \n"),
    ] {
        let mut err = Vec::new();
        let got =
            super::confirm_logout_on(&OutputSettings::default(), None, &[], &mut err, || answer);
        assert_eq!(got, answer);
        let shown = String::from_utf8(err).unwrap();
        assert!(shown.ends_with(ending), "{answer:?}: {shown:?}");
        assert!(
            shown.contains("Activation soft-reboots into the hidden session.\n"),
            "{shown:?}"
        );
    }
}

/// The activations that need the attach gate to accept the hidden root: each
/// runs in an unprivileged user + mount namespace with a tmpfs as the root.
mod kernel_tests {
    use super::super::{begin, cancel_facts, finish};
    use crate::cli::args::ActivateArgs;
    use crate::cli::output::activate::CancelFacts;
    use crate::cli::output::{ExitStatus, OutputSettings};
    use nails_core::app::activate::RootStorage;
    use nails_core::test_path;
    use nails_core::test_support::{CHILD_ENV, Outcome, Rerun, ScratchTmpfs};
    use std::io::Read;

    /// An activation on a tmpfs volume of its own, cancelled once its
    /// question is answered (here skipped with `-y`), first with stderr a
    /// terminal as the settings found it, then without one. What the cancel
    /// may say is read from the activation and the settings, and the notice
    /// says nothing was written to this computer's disk. On the terminal it
    /// starts on a line of its own, below the `^C` the terminal echoed; off
    /// one it does not.
    #[test]
    fn a_cancel_after_the_question_starts_below_the_echo_on_a_terminal() {
        let (mut reader, writer) = std::io::pipe().unwrap();
        let rerun = Rerun::new(test_path!(
            a_cancel_after_the_question_starts_below_the_echo_on_a_terminal
        ))
        .in_user_mount_ns()
        .stderr(writer.into());
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rerun.run(|| {
                let volume = ScratchTmpfs::new("");
                let dir = tempfile::tempdir().unwrap();
                let config = dir.path().join("nails.toml");
                std::fs::write(
                    &config,
                    format!(
                        "hidden_volume_root = {:?}\nstate_file_path = {:?}\n\
                         show_opsec_reminders = false\n",
                        volume.path().display().to_string(),
                        volume.path().join("state.json").display().to_string()
                    ),
                )
                .unwrap();
                let env = nails_core::RuntimeEnv::default();
                let args = ActivateArgs {
                    yes: true,
                    overlay_only: true,
                    ..ActivateArgs::default()
                };
                // A Ctrl+C before the activation goes on past its question.
                nails_core::cancel::testing::request();
                for stderr_tty in [true, false] {
                    let settings = OutputSettings {
                        stderr_tty,
                        ..OutputSettings::default()
                    };
                    let Ok(begun) = begin(&settings, &env, &args, Some(&config)) else {
                        panic!("the activation ended before its question");
                    };
                    assert_eq!(
                        cancel_facts(&settings, &begun.locked),
                        CancelFacts {
                            storage: RootStorage::OwnVolume,
                            builds: false,
                            on_terminal: stderr_tty,
                        }
                    );
                    let status = finish(&settings, begun.locked, || {
                        panic!("a cancelled activation reached its point of no return")
                    });
                    assert_eq!(status, ExitStatus::Cancelled);
                }
            })
        }));
        if std::env::var_os(CHILD_ENV).is_some() {
            // The child ran the body, and fails as it did; its output is the
            // parent's to judge.
            if let Err(panic) = outcome {
                std::panic::resume_unwind(panic);
            }
            return;
        }
        let mut stderr = String::new();
        reader.read_to_string(&mut stderr).unwrap();
        match outcome {
            Ok(Outcome::Ran) => {}
            Ok(Outcome::Skipped(_)) => return,
            Err(_) => panic!("the activation in the namespace failed; its stderr:\n{stderr}"),
        }
        let notice = "\u{25cb} Activation cancelled. It wrote nothing to this computer's disk.";
        assert_eq!(stderr, format!("\n{notice}\n{notice}\n"));
    }
}
