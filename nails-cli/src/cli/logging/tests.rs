// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use std::io;
use std::sync::{Arc, Mutex};

use tracing_subscriber::layer::SubscriberExt;

use crate::cli::output::{OutputMode, OutputSettings};
use nails_core::Verbosity;

#[derive(Clone, Default)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

struct SharedWriter(Arc<Mutex<Vec<u8>>>);

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuffer {
    type Writer = SharedWriter;

    fn make_writer(&'a self) -> Self::Writer {
        SharedWriter(Arc::clone(&self.0))
    }
}

impl io::Write for SharedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What the console layer for `settings` writes while `emit` runs.
fn console_output(settings: &OutputSettings, emit: impl FnOnce()) -> String {
    let buffer = SharedBuffer::default();
    let captured = Arc::clone(&buffer.0);
    let subscriber = tracing_subscriber::registry().with(super::console::layer(settings, buffer));
    tracing::subscriber::with_default(subscriber, emit);
    let bytes = captured.lock().unwrap().clone();
    String::from_utf8(bytes).unwrap()
}

/// A field rendered the way the stock formatter writes it: `key=value`.
fn has_raw_field(text: &str) -> bool {
    text.split_whitespace()
        .any(|word| word.split_once('=').is_some_and(|(key, _)| !key.is_empty()))
}

#[test]
fn the_default_console_prints_an_info_event_as_its_message_alone() {
    let output = console_output(&OutputSettings::default(), || {
        tracing::info!(
            event = "progress",
            phase = "nixos_build",
            files = 3,
            "copying 3 files (2 MB) onto the hidden volume"
        );
        // The progress fallback, as the store copy reports it.
        nails_core::reporter::progress::detail("nixos_build", "checking the hidden store database");
    });

    assert_eq!(
        output,
        "copying 3 files (2 MB) onto the hidden volume\nchecking the hidden store database\n"
    );
    assert!(!output.contains("INFO"), "{output}");
    assert!(!has_raw_field(&output), "{output}");
}

#[test]
fn the_default_console_marks_a_warning_and_keeps_its_fields() {
    let output = console_output(&OutputSettings::default(), || {
        tracing::warn!(
            file = %"/etc/nixos/configuration.nix",
            reason = "the mapper name",
            "Base NixOS config contains a hidden-environment reference"
        );
    });

    assert_eq!(
        output,
        "\u{26a0} Base NixOS config contains a hidden-environment reference \
         (file: /etc/nixos/configuration.nix, reason: the mapper name)\n"
    );
    assert!(!output.contains("WARN"), "{output}");
    assert!(!has_raw_field(&output), "{output}");
}

#[test]
fn the_default_console_uses_ascii_marks_and_colour_when_asked() {
    let ascii = OutputSettings {
        ascii: true,
        ..OutputSettings::default()
    };
    let output = console_output(&ascii, || {
        tracing::warn!("inherited-autostart: 3 items");
        tracing::error!(error = %"boom", "could not write the report");
    });
    assert_eq!(
        output,
        "[WARN] inherited-autostart: 3 items\n[FAIL] could not write the report (error: boom)\n"
    );

    let colour = OutputSettings {
        color_stderr: true,
        ..OutputSettings::default()
    };
    let output = console_output(&colour, || tracing::warn!("careful"));
    assert_eq!(output, "\u{1b}[1;33m\u{26a0}\u{1b}[0m careful\n");
}

#[test]
fn the_default_console_hides_debug_events() {
    let output = console_output(&OutputSettings::default(), || {
        tracing::debug!(check = "state", result = "pass", "Preflight check passed");
        tracing::trace!("a trace line");
    });
    assert_eq!(output, "");
}

#[test]
fn the_quiet_console_shows_errors_only() {
    let quiet = OutputSettings {
        verbosity: Verbosity::Quiet,
        ..OutputSettings::default()
    };
    let output = console_output(&quiet, || {
        tracing::info!("an info line");
        tracing::warn!("a warning");
        tracing::error!("an error");
    });
    assert_eq!(output, "\u{2717} an error\n");
}

#[test]
fn the_verbose_console_shows_full_records() {
    let verbose = OutputSettings {
        verbosity: Verbosity::Verbose,
        ..OutputSettings::default()
    };
    let output = console_output(&verbose, || {
        tracing::debug!(check = "state", "Preflight check passed");
    });
    assert!(output.contains("DEBUG"), "{output}");
    assert!(output.contains("check=\"state\""), "{output}");
    assert!(output.contains("Preflight check passed"), "{output}");
}

#[test]
fn the_panic_event_never_reaches_the_console() {
    for verbosity in [Verbosity::Quiet, Verbosity::Normal, Verbosity::Debug] {
        let settings = OutputSettings {
            verbosity,
            ..OutputSettings::default()
        };
        let output = console_output(&settings, || {
            tracing::error!(
                target: super::console::PANIC_TARGET,
                detail = "panicked at nails-cli/src/main.rs:1:1",
                "aborted by an internal error"
            );
        });
        assert_eq!(output, "", "{verbosity:?}");
    }
}

const SUBPROCESS_TEST_NAME: &str = "cli::logging::tests::subprocess_logging_entrypoint";

fn run_subprocess(case: &str) -> std::process::Output {
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", SUBPROCESS_TEST_NAME, "--nocapture"])
        .env("NAILS_LOGGING_SUBPROCESS_CASE", case);
    command
        .output()
        .expect("failed to run logging subprocess test")
}

#[test]
fn subprocess_logging_entrypoint() {
    let Ok(case) = std::env::var("NAILS_LOGGING_SUBPROCESS_CASE") else {
        return;
    };

    // Stand in for the CLI entry point: read the environment the parent prepared
    // once and install it for the leaf helpers (the attach gate among them).
    nails_core::runtime_env::install(nails_core::RuntimeEnv::from_process_env());

    let normal = OutputSettings::default();
    let with = |verbosity| OutputSettings {
        verbosity,
        ..OutputSettings::default()
    };
    let json = OutputSettings {
        mode: OutputMode::Json,
        ..OutputSettings::default()
    };

    match case.as_str() {
        "stdout-human" => {
            super::init_subscriber(&with(Verbosity::Verbose));
            tracing::debug!(phase = "logging", "debug line from subprocess");
        }
        "stdout-human-color" => {
            let colored = OutputSettings {
                color_stderr: true,
                ..OutputSettings::default()
            };
            super::init_subscriber(&colored);
            tracing::warn!(phase = "logging", "coloured line from subprocess");
        }
        "stdout-json" => {
            super::init_subscriber(&json);
            tracing::info!(
                event = "progress",
                phase = "logging",
                "json line from subprocess"
            );
            tracing::warn!(file = "/x", "json warning from subprocess");
        }
        "stdout-quiet" => {
            super::init_subscriber(&with(Verbosity::Quiet));
            tracing::info!(phase = "logging", "quiet info line");
            tracing::warn!(phase = "logging", "quiet warn line");
            tracing::error!(phase = "logging", "quiet error line");
        }
        "stdout-trace" => {
            super::init_subscriber(&with(Verbosity::Debug));
            tracing::trace!(phase = "logging", "trace line from subprocess");
        }
        "stdout-normal" => {
            super::init_subscriber(&normal);
            tracing::debug!(phase = "logging", "hidden debug line");
            tracing::info!(phase = "logging", "visible info line");
        }
        other => panic!("unknown logging subprocess case: {other}"),
    }
}

#[test]
fn init_subscriber_wrapper_emits_debug_to_stderr_in_subprocess() {
    let output = run_subprocess("stdout-human");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(output.status.success(), "stderr={stderr}");
    assert!(stderr.contains("DEBUG"), "stderr={stderr}");
    assert!(
        stderr.contains("debug line from subprocess"),
        "stderr={stderr}"
    );
}

/// Under `--json` stdout carries the command's documented JSON alone, so the
/// log stays on stderr, in the same compact form as without `--json`.
#[test]
fn init_subscriber_json_mode_keeps_the_log_off_stdout_in_subprocess() {
    let output = run_subprocess("stdout-json");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(output.status.success(), "stderr={stderr}");
    assert!(!stdout.contains("json line"), "stdout={stdout}");
    assert!(!stdout.contains("json warning"), "stdout={stdout}");
    assert!(stderr.contains("json line from subprocess\n"), "{stderr}");
    assert!(
        stderr.contains("\u{26a0} json warning from subprocess (file: /x)"),
        "{stderr}"
    );
}

#[test]
fn init_subscriber_quiet_mode_shows_only_errors() {
    let output = run_subprocess("stdout-quiet");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(output.status.success(), "stderr={stderr}");
    assert!(stderr.contains("quiet error line"), "stderr={stderr}");
    assert!(!stderr.contains("quiet warn line"), "stderr={stderr}");
    assert!(!stderr.contains("quiet info line"), "stderr={stderr}");
}

#[test]
fn init_subscriber_human_output_has_no_timestamps() {
    let output = run_subprocess("stdout-normal");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(output.status.success(), "stderr={stderr}");
    let line = stderr
        .lines()
        .find(|line| line.contains("visible info line"))
        .expect("expected the info line on stderr");
    // A default tracing timestamp leads the line with an ISO-8601 date
    // (`2026-10-03T...`). With `.without_time()` the line opens with the level
    // or the message, so its first non-space character is never a digit.
    let first = line.trim_start().chars().next().expect("non-empty line");
    assert!(
        !first.is_ascii_digit(),
        "human log line still carries a leading timestamp: {line:?}"
    );
}

#[test]
fn init_subscriber_normal_mode_hides_debug() {
    let output = run_subprocess("stdout-normal");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(output.status.success(), "stderr={stderr}");
    assert!(stderr.contains("visible info line"), "stderr={stderr}");
    assert!(!stderr.contains("hidden debug line"), "stderr={stderr}");
}

/// The installed subscriber is the compact console: an info event is its
/// message, with neither the level word nor its fields.
#[test]
fn init_subscriber_normal_mode_prints_the_message_alone() {
    let output = run_subprocess("stdout-normal");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(output.status.success(), "stderr={stderr}");
    assert!(
        stderr.lines().any(|line| line == "visible info line"),
        "stderr={stderr}"
    );
    assert!(!stderr.contains("INFO"), "stderr={stderr}");
    assert!(!stderr.contains("phase="), "stderr={stderr}");
}

#[test]
fn init_subscriber_emits_ansi_only_when_stderr_colour_is_on() {
    let plain = run_subprocess("stdout-normal");
    let plain_stderr = String::from_utf8_lossy(&plain.stderr);
    assert!(!plain_stderr.contains('\u{001b}'), "stderr={plain_stderr}");

    let colored = run_subprocess("stdout-human-color");
    let colored_stderr = String::from_utf8_lossy(&colored.stderr);
    assert!(colored.status.success(), "stderr={colored_stderr}");
    assert!(
        colored_stderr.contains('\u{001b}'),
        "stderr={colored_stderr}"
    );
}

#[test]
fn init_subscriber_trace_verbosity_emits_trace_lines() {
    let output = run_subprocess("stdout-trace");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(output.status.success(), "stderr={stderr}");
    assert!(stderr.contains("TRACE"), "stderr={stderr}");
    assert!(
        stderr.contains("trace line from subprocess"),
        "stderr={stderr}"
    );
}
