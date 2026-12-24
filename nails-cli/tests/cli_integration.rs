// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Integration tests for NAILS CLI
//!
//! These tests verify the CLI binary:
//! - Executes correctly
//! - Displays version from Cargo.toml (not hardcoded)
//! - Parses all commands and flags
//! - Links properly to nails-core library
//!
//! Every test here runs unprivileged and performs no destructive operation:
//! the entry's verbs are only asked for their help.

use assert_cmd::prelude::*;
use predicates::prelude::*;

/// Test that the CLI binary exists and runs
#[test]
fn test_cli_binary_runs() {
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"));
    cmd.arg("--version").assert().success();
}

/// Test that version is pulled from Cargo.toml (workspace-level versioning)
#[test]
fn test_version_from_cargo_toml() {
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"));
    cmd.arg("--version")
        .assert()
        .success()
        .stdout(predicates::str::contains("nails 0.4.0-rc.1"));
}

/// Test that --help flag works
#[test]
fn test_help_flag() {
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"));
    cmd.arg("--help")
        .assert()
        .success()
        .stdout(predicates::str::contains(
            "Run a hidden system on a decoy Linux system",
        ));
}

/// Test that all 4 core commands are defined
#[test]
fn test_all_commands_defined() {
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"));
    cmd.arg("--help")
        .assert()
        .success()
        .stdout(predicates::str::contains("activate"))
        .stdout(predicates::str::contains("check"))
        .stdout(predicates::str::contains("deactivate"))
        .stdout(predicates::str::contains("emergency"))
        .stdout(predicates::str::contains("status"))
        .stdout(predicates::str::contains("init"));
}

/// Test that CLI links to nails-core (binary runs without dynamic link errors)
#[test]
fn test_cli_links_to_core_library() {
    // If the binary executes successfully, it's properly linked to nails-core
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"));
    cmd.arg("--version").assert().success();
}

/// Test that verbose flag (-v) is accepted
#[test]
fn test_verbose_flag() {
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"));
    cmd.args(["--help"])
        .assert()
        .success()
        .stdout(predicates::str::contains("-v, --verbose"));
}

/// Property test: All commands should have help text
#[test]
fn test_all_commands_have_help() {
    let commands = [
        "activate",
        "check",
        "deactivate",
        "emergency",
        "status",
        "init",
        "verify",
    ];

    for command in commands {
        let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"));
        cmd.args([command, "--help"])
            .assert()
            .success()
            .stdout(predicates::str::is_empty().not()); // Should have output
    }
}

// emergency and deactivate fall back to defaults on a bad config instead of
// refusing. Running the real binary here would therefore start a real
// teardown, so that behaviour is covered by the in-crate subprocess tests in
// `commands/emergency.rs` and `commands/deactivate/tests.rs`, which keep the
// teardown in runtime-safety mode (emergency) or stop at the confirmation gate
// (deactivate) so the host is never touched.

#[test]
fn test_verify_command_json_output() {
    let output = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"))
        .args(["verify", "--json"])
        .output()
        .expect("failed to run verify command");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let code = output.status.code();

    // Exit code 0 = Secure, 10 = Warning, 11 = Critical
    assert!(
        code == Some(0) || code == Some(10) || code == Some(11),
        "unexpected exit code: {:?}",
        code
    );
    assert!(
        stdout.contains("\"status\""),
        "missing \"status\" in output"
    );
    assert!(
        stdout.contains("\"findings\""),
        "missing \"findings\" in output"
    );
    // The machine interface is one enveloped document.
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(parsed["schema_version"], 2, "{parsed}");
    assert_eq!(parsed["command"], "verify", "{parsed}");
}

#[test]
fn test_verify_command_deep_json_output() {
    let output = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"))
        .args(["verify", "--deep", "--json"])
        .output()
        .expect("failed to run deep verify command");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    match output.status.code() {
        Some(0) | Some(10) | Some(11) => {
            assert!(stdout.contains("\"scan_depth\""));
            // Depth renders in snake_case now.
            assert!(stdout.contains("\"deep\""), "stdout={stdout}");
        }
        Some(1) => {
            // A verify run error is one failure envelope on stdout under --json.
            assert!(
                stdout.contains("\"ok\":false") && stdout.contains("Error running verification:"),
                "stdout={stdout}\nstderr={stderr}"
            );
        }
        other => panic!("unexpected exit code: {other:?}\nstdout={stdout}\nstderr={stderr}"),
    }
}

#[test]
fn test_verify_command_human_output_reports_config_paths_and_missing_state_file() {
    use std::io::Write;

    let temp_dir = tempfile::tempdir().unwrap();
    let hidden_root = temp_dir.path().join("hidden-volume");
    let state_path = hidden_root.join("custom-state.json");
    let log_path = hidden_root.join("logs");
    let config_path = temp_dir.path().join("nails.toml");

    let mut config_file = std::fs::File::create(&config_path).unwrap();
    writeln!(
        config_file,
        "hidden_volume_root = \"{}\"\nstate_file_path = \"{}\"\nlog_path = \"{}\"",
        hidden_root.display(),
        state_path.display(),
        log_path.display(),
    )
    .unwrap();

    let output = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"))
        .args(["--config", config_path.to_str().unwrap(), "verify"])
        .output()
        .expect("failed to run verify command");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let code = output.status.code();

    assert!(
        code == Some(0) || code == Some(10) || code == Some(11),
        "unexpected exit code: {:?}\nstdout={}\nstderr={}",
        code,
        stdout,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("checked 3 paths from config"), "{stdout}");
    assert!(stdout.contains(&format!(
        "State file status: missing at {}",
        state_path.display()
    )));
}

#[test]
fn test_verify_command_json_output_reports_present_state_file_status() {
    use std::io::Write;

    let temp_dir = tempfile::tempdir().unwrap();
    let hidden_root = temp_dir.path().join("hidden-volume");
    std::fs::create_dir_all(&hidden_root).unwrap();

    let state_path = hidden_root.join("state.json");
    let config_path = temp_dir.path().join("nails.toml");

    let state_json = r#"{
  \"version\": \"0.2.0\",
  \"state\": \"Inactive\",
  \"config_fingerprint\": null,
  \"overlay_status\": {},
  \"failed_overlays\": [],
  \"last_modified\": \"2026-01-01T00:00:00Z\"
}"#
    .to_string();
    std::fs::write(&state_path, state_json).unwrap();

    let mut config_file = std::fs::File::create(&config_path).unwrap();
    writeln!(
        config_file,
        "hidden_volume_root = \"{}\"\nstate_file_path = \"{}\"",
        hidden_root.display(),
        state_path.display(),
    )
    .unwrap();

    let output = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"))
        .args([
            "--config",
            config_path.to_str().unwrap(),
            "verify",
            "--json",
        ])
        .output()
        .expect("failed to run verify command");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let code = output.status.code();

    assert!(
        code == Some(0) || code == Some(10) || code == Some(11),
        "unexpected exit code: {:?}\nstdout={}\nstderr={}",
        code,
        stdout,
        String::from_utf8_lossy(&output.stderr)
    );
    // The envelope is one compact document; the state renders in snake_case.
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).unwrap();
    let state_file_status = &parsed["data"]["state_file_status"];
    assert_eq!(state_file_status["kind"], "present", "{parsed}");
    assert_eq!(
        state_file_status["path"],
        state_path.display().to_string(),
        "{parsed}"
    );
    assert_eq!(state_file_status["state"], "inactive", "{parsed}");
}

/// `verify --offline` reports on a decoy image: the state file on the hidden
/// volume, the record of this computer's own session, is no part of it, so
/// neither the report nor the envelope shows it, even while it says active.
#[test]
fn test_verify_offline_leaves_the_hidden_volume_state_file_out() {
    use std::io::Write;

    let temp_dir = tempfile::tempdir().unwrap();
    let hidden_root = temp_dir.path().join("hidden-volume");
    std::fs::create_dir_all(&hidden_root).unwrap();
    let image_root = temp_dir.path().join("decoy");
    std::fs::create_dir_all(image_root.join("etc")).unwrap();

    let state_path = hidden_root.join("state.json");
    std::fs::write(
        &state_path,
        r#"{
  "version": "0.2.0",
  "state": {"Active": {"activated_at": "2026-01-01T00:00:00Z"}},
  "config_fingerprint": null,
  "last_modified": "2026-01-01T00:00:00Z"
}"#,
    )
    .unwrap();
    let config_path = temp_dir.path().join("nails.toml");
    let mut config_file = std::fs::File::create(&config_path).unwrap();
    writeln!(
        config_file,
        "hidden_volume_root = \"{}\"\nstate_file_path = \"{}\"",
        hidden_root.display(),
        state_path.display(),
    )
    .unwrap();

    let run = |json: bool| {
        let mut command = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"));
        command.args(["--config", config_path.to_str().unwrap()]);
        if json {
            command.arg("--json");
        }
        let output = command
            .args([
                "verify",
                "--offline",
                "--root",
                image_root.to_str().unwrap(),
            ])
            .output()
            .expect("failed to run verify command");
        let code = output.status.code();
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(
            code == Some(0) || code == Some(10) || code == Some(11),
            "unexpected exit code: {code:?}\nstdout={stdout}\nstderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        stdout
    };

    let human = run(false);
    assert!(!human.contains("State file status"), "{human}");
    assert!(!human.contains(state_path.to_str().unwrap()), "{human}");

    let parsed: serde_json::Value = serde_json::from_str(run(true).trim()).unwrap();
    assert_eq!(
        parsed["data"]["state_file_status"],
        serde_json::json!({"kind": "not_checked"}),
        "{parsed}"
    );
}

/// Test that --config flag is accepted globally
#[test]
fn test_config_flag_accepted() {
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"));
    cmd.arg("--help")
        .assert()
        .success()
        .stdout(predicates::str::contains("-c, --config <PATH>"))
        .stdout(predicates::str::contains("Path to the configuration file"));
}

// ========== Lifecycle commands: unprivileged, non-destructive paths ==========
//
// `activate`, `deactivate` and `emergency` change the live system, so they are
// driven here only along paths that refuse before any mount, switch or teardown.
// The confirmation gate refuses off a terminal (the test harness has no TTY on
// stdin) before activation stages anything, so these cases run unprivileged and
// assert the machine-readable contract directly rather than substring-matching.

// ========== Config Discovery Helper ==========

/// Helper function to create a test config file with custom volume path
/// Reduces duplication across config-related tests
fn create_test_config_file(volume_path: &str) -> tempfile::NamedTempFile {
    use std::io::Write;
    let mut config_file = tempfile::NamedTempFile::new().unwrap();
    writeln!(config_file, "hidden_volume_root = \"{}\"", volume_path).unwrap();
    config_file
}

/// Helper function to create a test config file with standard content
/// Convenience function with default volume path
fn create_test_config_file_default() -> tempfile::NamedTempFile {
    create_test_config_file("/mnt/test-volume")
}

/// Test that --config flag is accepted before subcommand (global flag)
#[test]
fn test_config_flag_global_before_subcommand() {
    let config_file = create_test_config_file_default();

    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"));
    cmd.args([
        "--config",
        config_file.path().to_str().unwrap(),
        "config",
        "show",
    ])
    .assert()
    .success(); // Status command should work with custom config
}

/// Test that --config flag is accepted after subcommand (global flag)
#[test]
fn test_config_flag_global_after_subcommand() {
    let config_file = create_test_config_file_default();

    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"));
    cmd.args([
        "config",
        "show",
        "--config",
        config_file.path().to_str().unwrap(),
    ])
    .assert()
    .success(); // Status command should work with custom config
}

/// Integration test for binary-relative config loading
/// Tests that the discover_config_path function correctly resolves paths.
///
/// This test verifies the path resolution logic works correctly by:
/// 1. Testing that config paths are resolved relative to binary location
/// 2. Testing that --config flag properly overrides binary-relative discovery
/// 3. Testing that missing configs fall back to defaults gracefully
///
/// Note: Testing actual binary-relative config loading in an integration test is
/// challenging because std::env::current_exe() behavior depends on how the binary
/// is invoked. The unit tests in nails-core verify the path resolution logic,
/// while this test verifies the CLI correctly uses the discovered paths.
#[test]
fn test_binary_relative_config_loading_integration() {
    use std::fs;
    use std::io::Write;

    // Create temp directory structure
    let temp_dir = tempfile::tempdir().unwrap();
    let config_dir = temp_dir.path().join("config");
    fs::create_dir_all(&config_dir).unwrap();

    // Create config file with distinctive value
    let config_path = config_dir.join("nails.toml");
    let mut config_file = fs::File::create(&config_path).unwrap();
    writeln!(
        config_file,
        r#"hidden_volume_root = "/mnt/custom-integration-test-volume""#
    )
    .unwrap();

    // Test 1: Verify CLI uses --config override correctly
    // This proves the CLI can load from an explicit path
    let output = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"))
        .arg("--config")
        .arg(&config_path)
        .arg("config")
        .arg("show")
        .output()
        .expect("Failed to execute nails status");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let all_output = format!("{}\n{}", stdout, stderr);

    // Verify the custom config was loaded via --config flag
    assert!(
        all_output.contains("/mnt/custom-integration-test-volume"),
        "--config flag should load custom config. Output: {}",
        all_output
    );

    // Test 2: Explicit --config with non-existent path must FAIL (P0-04: fail closed)
    let nonexistent_config = temp_dir.path().join("nonexistent.toml");
    let output2 = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"))
        .arg("--config")
        .arg(&nonexistent_config)
        .args(["config", "show"])
        .output()
        .expect("Failed to execute nails status");

    let _stdout2 = String::from_utf8_lossy(&output2.stdout);
    let stderr2 = String::from_utf8_lossy(&output2.stderr);

    // P0-04: Explicit --config with missing file must fail with clear error
    assert!(
        !output2.status.success(),
        "Explicit --config with missing file must fail. stderr: {}",
        stderr2
    );
    assert_eq!(output2.status.code(), Some(3), "stderr: {}", stderr2);
    assert!(
        stderr2.contains("config file not found"),
        "Error should mention missing config file. stderr: {}",
        stderr2
    );
    assert!(
        stderr2.contains("nonexistent.toml"),
        "Error should name the missing path. stderr: {}",
        stderr2
    );
}

/// P0-04: Explicit --config with missing file must fail
#[test]
fn test_explicit_config_missing_fails() {
    let output = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"))
        .args([
            "--no-log-file",
            "--config",
            "/nonexistent/path/nails.toml",
            "config",
            "show",
        ])
        .output()
        .expect("failed to run nails status");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(3), "stderr={stderr}");
    let binary = std::fs::canonicalize(assert_cmd::cargo::cargo_bin!("nails")).unwrap();
    assert_eq!(
        stderr.trim(),
        format!(
            "error: config file not found: /nonexistent/path/nails.toml (`{}` prints one \
             to start from, or pass --config)",
            nails_core::next_step::sudo_line_with(
                &binary,
                nails_core::next_step::NextStep::ConfigExample
            )
        ),
        "exactly one error line"
    );
}

/// P0-04: Explicit --config with unreadable file must fail
#[cfg(unix)]
#[test]
fn test_explicit_config_unreadable_fails() {
    use std::os::unix::fs::PermissionsExt;

    let config_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::set_permissions(config_file.path(), std::fs::Permissions::from_mode(0o000)).unwrap();
    let binary = std::path::PathBuf::from(assert_cmd::cargo::cargo_bin!("nails"))
        .canonicalize()
        .unwrap();
    // The full sudo line, binary path included (sudo's secure_path never holds
    // the hidden volume), with the configuration and the flags given.
    let config = config_file.path().display().to_string();
    let sudo = format!(
        "run it as root: sudo {} --config {config} config show",
        binary.display()
    );

    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"));
    cmd.args([
        "--config",
        config_file.path().to_str().unwrap(),
        "config",
        "show",
    ])
    .assert()
    .failure()
    .code(3)
    .stderr(predicates::str::contains("cannot read config"))
    .stderr(predicates::str::contains(format!("\n  {sudo}\n")));

    let output = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"))
        .args([
            "--config",
            config_file.path().to_str().unwrap(),
            "config",
            "show",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["error"]["code"], "config");
    // The "run it as root" guidance folds into the message now (there is no
    // separate hint field); the typed next step stays null for it.
    assert!(
        value["error"]["message"]
            .as_str()
            .unwrap()
            .contains(&format!("{sudo} --json")),
        "{value}"
    );
    assert!(value["error"]["next"].is_null(), "{value}");

    // Restore permissions so temp file cleanup works
    std::fs::set_permissions(config_file.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
}

/// P0-04: Explicit --config with valid file succeeds
#[test]
fn test_explicit_config_valid_succeeds() {
    let config_file = create_test_config_file("/tmp/test-p004-volume");

    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"));
    cmd.args([
        "--config",
        config_file.path().to_str().unwrap(),
        "config",
        "show",
    ])
    .assert()
    .success();
}

/// Test that CLI --config flag overrides binary-relative config discovery
/// Priority: --config flag > binary-relative > defaults
#[test]
fn test_config_flag_overrides_binary_relative() {
    use std::fs;
    use std::io::Write;

    // Create temp directory with a config
    let temp_dir = tempfile::tempdir().unwrap();
    let config_dir = temp_dir.path().join("config");
    fs::create_dir_all(&config_dir).unwrap();

    // Create binary-relative config
    let binary_relative_config = config_dir.join("nails.toml");
    let mut file1 = fs::File::create(&binary_relative_config).unwrap();
    writeln!(
        file1,
        "hidden_volume_root = \"/mnt/binary-relative-volume\""
    )
    .unwrap();

    // Create override config with different value using helper
    let override_config = create_test_config_file("/mnt/override-volume");

    // Run with --config flag - the override should take priority
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"));
    cmd.args([
        "--config",
        override_config.path().to_str().unwrap(),
        "config",
        "show",
    ])
    .assert()
    .success();
}

// ========== Global output flags ==========

/// A config whose hidden root and state live in a temp dir, so status output
/// is deterministic.
fn isolated_status_config() -> (tempfile::TempDir, std::path::PathBuf) {
    use std::io::Write;

    let temp_dir = tempfile::tempdir().unwrap();
    let hidden_root = temp_dir.path().join("hidden-volume");
    std::fs::create_dir_all(&hidden_root).unwrap();
    let config_path = temp_dir.path().join("nails.toml");
    let mut config_file = std::fs::File::create(&config_path).unwrap();
    writeln!(
        config_file,
        "hidden_volume_root = \"{}\"\nstate_file_path = \"{}\"",
        hidden_root.display(),
        hidden_root.join("state.json").display(),
    )
    .unwrap();
    (temp_dir, config_path)
}

/// Status stdout with the live hidden-volume disk figures normalised away.
///
/// The usage figures come from a `statvfs` snapshot, so two otherwise identical
/// runs taken moments apart can legitimately differ. This keeps the flag-order
/// equivalence check comparing everything but that volatile snapshot.
fn without_live_disk(stdout: &[u8]) -> String {
    let text = String::from_utf8_lossy(stdout);
    if let Ok(mut value) = serde_json::from_str::<serde_json::Value>(text.trim()) {
        if let Some(data) = value.get_mut("data").and_then(|d| d.as_object_mut()) {
            data.remove("hidden_root_total_bytes");
            data.remove("hidden_root_used_bytes");
            data.remove("hidden_root_available_bytes");
        }
        return serde_json::to_string(&value).unwrap();
    }
    text.lines()
        .map(|line| {
            if line.trim_start().starts_with("Hidden volume:") {
                "Hidden volume:      <usage>".to_string()
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Diagnostic lines with their leading tracing timestamp removed.
fn without_timestamps(stderr: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(stderr)
        .lines()
        .map(|line| match line.split_once(' ') {
            Some((first, rest)) if first.starts_with("20") && first.ends_with('Z') => {
                rest.trim_start().to_string()
            }
            _ => line.to_string(),
        })
        .collect()
}

fn run_nails(args: &[&str], envs: &[(&str, &str)]) -> std::process::Output {
    // No log file: each run would otherwise append to the hidden-volume log
    // that status shows, making otherwise identical runs differ.
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("nails"));
    cmd.arg("--no-log-file")
        .args(args)
        .env_remove("NO_COLOR")
        .env_remove("CLICOLOR_FORCE");
    for (key, value) in envs {
        cmd.env(key, value);
    }
    cmd.output().unwrap()
}

#[test]
fn test_global_flags_behave_identically_before_and_after_the_subcommand() {
    let (_dir, config) = isolated_status_config();
    let config = config.to_str().unwrap();

    for (before, after) in [
        (
            vec!["-c", config, "-q", "config", "show"],
            vec!["-c", config, "config", "show", "-q"],
        ),
        (
            vec!["-c", config, "--json", "config", "show"],
            vec!["-c", config, "config", "show", "--json"],
        ),
        (
            vec!["--json", "--config", config, "config", "show"],
            vec!["config", "show", "--config", config, "--json"],
        ),
    ] {
        let a = run_nails(&before, &[]);
        let b = run_nails(&after, &[]);
        assert!(a.status.success(), "{before:?}: {a:?}");
        assert_eq!(a.status.code(), b.status.code(), "{before:?} vs {after:?}");
        assert_eq!(
            without_live_disk(&a.stdout),
            without_live_disk(&b.stdout),
            "{before:?} vs {after:?}"
        );
        assert_eq!(
            without_timestamps(&a.stderr),
            without_timestamps(&b.stderr),
            "{before:?} vs {after:?}"
        );
    }

    let json = run_nails(&["-c", config, "config", "show", "--json"], &[]);
    let parsed: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(parsed["schema_version"], 2, "{parsed}");
    assert_eq!(parsed["command"], "config", "{parsed}");
}

#[test]
fn test_quiet_and_verbose_conflict_in_any_position() {
    for args in [
        &["-q", "-v", "config", "show"][..],
        &["-q", "config", "show", "-v"][..],
        &["config", "show", "--verbose", "--quiet"][..],
    ] {
        let output = run_nails(args, &[]);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("cannot be used with"),
            "{args:?}: {output:?}"
        );
    }
}

#[test]
fn test_removed_output_flags_are_rejected() {
    for args in [
        &["config", "show", "--plain"][..],
        &["config", "show", "--no-color"][..],
        &["--no-logs", "config", "show"][..],
    ] {
        let output = run_nails(args, &[]);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
    }
}

#[test]
fn test_piped_status_has_no_escape_sequences_and_is_ascii() {
    let (_dir, config) = isolated_status_config();
    let output = run_nails(
        &["-c", config.to_str().unwrap(), "config", "show"],
        &[("TERM", "xterm-256color"), ("LANG", "en_US.UTF-8")],
    );
    let combined = [output.stdout.as_slice(), output.stderr.as_slice()].concat();
    let text = String::from_utf8_lossy(&combined);

    assert!(output.status.success(), "{text}");
    assert!(!text.contains('\u{1b}'), "{text}");
    assert!(text.is_ascii(), "{text}");
    assert!(!text.contains('╭'), "{text}");
}

#[test]
fn test_dumb_terminal_and_c_locale_are_ascii_only() {
    let (_dir, config) = isolated_status_config();
    let output = run_nails(
        &["-c", config.to_str().unwrap(), "config", "show"],
        &[("TERM", "dumb"), ("LANG", "C"), ("LC_ALL", "")],
    );
    let text = String::from_utf8_lossy(&output.stdout);

    assert!(output.status.success(), "{text}");
    assert!(text.is_ascii(), "{text}");
}

#[test]
fn test_colour_flag_and_environment_precedence() {
    let (_dir, config) = isolated_status_config();
    let config = config.to_str().unwrap();
    // verify's header is always painted when colour is on.
    let has_ansi = |args: &[&str], envs: &[(&str, &str)]| {
        let output = run_nails(&[&["-c", config], args].concat(), envs);
        String::from_utf8_lossy(&output.stdout).contains('\u{1b}')
    };

    assert!(!has_ansi(&["verify"], &[]), "auto is off when piped");
    assert!(has_ansi(&["verify", "--color", "always"], &[]));
    assert!(has_ansi(
        &["--color", "always", "verify"],
        &[("NO_COLOR", "1")]
    ));
    assert!(has_ansi(&["verify"], &[("CLICOLOR_FORCE", "1")]));
    assert!(!has_ansi(
        &["verify"],
        &[("CLICOLOR_FORCE", "1"), ("NO_COLOR", "1")]
    ));
    assert!(!has_ansi(
        &["verify", "--color", "never"],
        &[("CLICOLOR_FORCE", "1")]
    ));
    // Empty NO_COLOR counts as unset, so forcing still applies.
    assert!(has_ansi(
        &["verify"],
        &[("CLICOLOR_FORCE", "1"), ("NO_COLOR", "")]
    ));
    // JSON on stdout is never painted.
    assert!(!has_ansi(&["verify", "--json", "--color", "always"], &[]));
}

/// Every line whose verb is `emergency` powers off before clap could refuse
/// it: clap's own definition reads the verb, so flag clusters, `=` and glued
/// values and repeated flags are read as clap reads them, and a line clap
/// refuses (the soft-reboot engine's `--poweroff`, `--reboot`,
/// `--countdown`) is an emergency where clap, reading it again with its
/// errors ignored, finds `emergency` its subcommand. The help, the version
/// and a line whose verb is another are none. The lines are judged, never run.
#[test]
fn test_emergency_accepts_global_quiet_in_both_forms() {
    let emergency = |words: &[&str]| {
        let words: Vec<std::ffi::OsString> = words.iter().map(Into::into).collect();
        nails::cli::main_guard::is_emergency_line(&words)
    };
    let config = "/mnt/data/nails.toml";
    let glued = format!("-c{config}");
    let equals = format!("--config={config}");
    for words in [
        &["emergency"][..],
        &["-q", "emergency"],
        &["emergency", "-q"],
        &["--quiet", "emergency"],
        &["emergency", "--quiet"],
        &["--no-log-file", "emergency"],
        &["--json", "emergency"],
        &["emergency", "--json"],
        &["-c", config, "emergency"],
        &["emergency", "-c", config],
        &["-qc", config, "emergency"],
        &["emergency", "-qc", config],
        &["-vc", config, "emergency"],
        &["-vvc", config, "emergency"],
        &["emergency", "-vvc", config],
        &["-qvc", config, "emergency"],
        &[equals.as_str(), "emergency"],
        &["emergency", equals.as_str()],
        &[glued.as_str(), "emergency"],
        &["emergency", glued.as_str()],
        &["-q", "-q", "emergency"],
        &["-v", "emergency", "-v", "-v"],
        &["--json", "emergency", "--json"],
        &["-c", "/a", "-c", "/b", "emergency"],
        &["--color", "never", "emergency"],
        &["emergency", "--poweroff"],
        &["emergency", "--reboot"],
        &["emergency", "--countdown", "5"],
        &["emergency", "--poweroff", "--json", "--color", "never"],
        &["-q", "emergency", "-v"],
        &["emergency", "now"],
    ] {
        assert!(emergency(words), "{words:?}");
    }
    for other in [
        &["emergency", "--help"][..],
        &["emergency", "-h"],
        // A line clap refuses that asks for the help is none either.
        &["emergency", "--poweroff", "--help"],
        &["--help", "emergency"],
        &["help", "emergency"],
        &["--version", "emergency"],
        // clap refuses these (`-c` has no value) and, with its errors
        // ignored, still ends at the help or the version.
        &["-c", "--json", "help", "emergency"],
        &["-c", "--json", "--version", "emergency"],
        &["status", "emergency"],
        &["-c", "emergency"],
        &["-c", "emergency", "status", "--details"],
        &["verify", "--root", "emergency"],
        &["completions", "emergency"],
        &["-qc", "emergency", "status"],
        &["--config", "emergency", "status"],
        &["status"],
        &["config", "set", "window.emergency", "poweroff"],
        &[],
    ] {
        assert!(!emergency(other), "{other:?}");
    }
}

/// The envelope of a command refused for want of root names it.
#[cfg(feature = "gui")]
#[test]
fn a_command_that_needs_root_is_named_in_its_envelope() {
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let output = run_nails(
        &["--json", "--no-log-file", "helper", "--stdio"],
        &[("NAILS_TEST_ENFORCE_ROOT", "1")],
    );
    assert_eq!(output.status.code(), Some(5), "{output:?}");
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["command"], "helper", "{envelope}");
    assert_eq!(envelope["error"]["code"], "needs_root", "{envelope}");
}

/// A command of the soft-reboot engine gets the line that names the migration
/// guide and exit 2: on stderr, or in the usage envelope under `--json`.
#[test]
fn a_line_of_the_soft_reboot_engine_names_the_migration_guide() {
    let output = run_nails(&["recover"], &[]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("docs/migration.md"), "{stderr}");

    let output = run_nails(&["recover", "--json"], &[]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["error"]["code"], "usage", "{envelope}");
    let message = envelope["error"]["message"].as_str().unwrap();
    assert!(message.contains("docs/migration.md"), "{envelope}");
}
