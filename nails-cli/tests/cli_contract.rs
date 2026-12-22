// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! CLI contract tests: help/version snapshots, the machine-readable (`--json`)
//! envelope against the committed JSON Schemas, the colour/ASCII rendering
//! matrix, the error envelope, and one case per documented exit code.
//!
//! Everything here runs with no root and no VM. Each case drives the real binary
//! through a temporary hidden root, a hand-written `state.json` and `--config`,
//! so inactive, active, degraded and tampered states are all reachable without a
//! real activation. Snapshots are committed under `tests/snapshots/`; regenerate
//! them with `INSTA_UPDATE=always cargo test -p nails-cli --test cli_contract`
//! and review the diff before committing.
//!
//! Scope note: the ticket also asks for colour snapshots of `--plain`/`--no-color`.
//! Those flags were removed in favour of `--color`/`--ascii`/`NO_COLOR`, and in a
//! piped (non-TTY) harness stdout is ASCII with colour off, so the human status
//! renderings coincide. The colour *contract* is still enforced here through
//! `verify` (whose header paints regardless of ASCII) and through the assertion
//! that `--json` never carries ANSI. True PTY colour stays in the VM tier.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use insta_cmd::assert_cmd_snapshot;
use nails_core::test_support::ScratchTmpfs;
use nails_core::time::Timestamp;
use nails_core::{StateFile, SystemState};
use serde_json::Value;

/// A fixed overlay target used by the active/degraded fixtures. It is an
/// absolute path that is never a real mount point, so `is_mounted` reports it
/// unmounted deterministically and nothing temporary leaks into a snapshot.
const CONTRACT_TARGET: &str = "/opt/nails-contract-home";

/// Substrings that must never appear in user-facing text: the old acronym
/// expansion would identify the tool's purpose on a decoy system, and default
/// hidden-storage paths would point an examiner at the backend. Checked against
/// both the rendered help/version output and every catalogue message.
const BLOCKED_SUBSTRINGS: &[&str] = &[
    "Anti-forensics",
    "anti-forensic",
    "Isolation & Layering",
    "/mnt/hidden",
    "hidden-volume",
];

/// Every `--help` surface plus `--version`, as argument lists.
const HELP_INVOCATIONS: &[&[&str]] = &[
    &["--help"],
    &["--version"],
    &["activate", "--help"],
    &["deactivate", "--help"],
    &["emergency", "--help"],
    &["recover", "--help"],
    &["status", "--help"],
    &["verify", "--help"],
    &["check", "--help"],
    &["init", "--help"],
    &["discard", "--help"],
    &["rehearse", "--help"],
    &["config", "--help"],
    &["config", "path", "--help"],
    &["config", "show", "--help"],
    &["config", "validate", "--help"],
    &["config", "set", "--help"],
    &["config", "unset", "--help"],
    &["completions", "--help"],
    &["transition", "--help"],
];

/// A fresh `nails` command with the colour-affecting environment cleared, so a
/// test decides rendering through explicit flags and env rather than inheriting
/// the runner's terminal.
fn nails() -> Command {
    let mut cmd = Command::new(assert_cmd::cargo::cargo_bin!("nails"));
    cmd.env_remove("NO_COLOR")
        .env_remove("CLICOLOR")
        .env_remove("CLICOLOR_FORCE")
        .env_remove("TERM");
    cmd
}

/// A fixed activation instant so active-state output is deterministic.
fn fixed_instant() -> Timestamp {
    Timestamp::from_unix_seconds(1_700_000_000).unwrap()
}

/// An isolated hidden root plus a strict `nails.toml` pointing at it.
struct Harness {
    // Declared first so a tmpfs hidden root is detached before the directories go.
    _volume: Option<ScratchTmpfs>,
    _dir: tempfile::TempDir,
    config: PathBuf,
    hidden_root: PathBuf,
    state_path: PathBuf,
    log_path: PathBuf,
}

impl Harness {
    /// A hidden root that is a plain directory: the attach gate refuses it.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let hidden_root = dir.path().join("hidden-volume");
        std::fs::create_dir_all(&hidden_root).unwrap();
        Self::with_root(dir, hidden_root, None)
    }

    /// A hidden root that is a tmpfs of its own, which the attach gate accepts.
    /// Build it only inside a `Rerun::in_user_mount_ns` body.
    fn on_a_volume() -> Self {
        let volume = ScratchTmpfs::new("");
        let hidden_root = volume.path().to_path_buf();
        Self::with_root(tempfile::tempdir().unwrap(), hidden_root, Some(volume))
    }

    fn with_root(
        dir: tempfile::TempDir,
        hidden_root: PathBuf,
        volume: Option<ScratchTmpfs>,
    ) -> Self {
        let state_path = hidden_root.join("state.json");
        let log_path = hidden_root.join("logs");
        let config = dir.path().join("nails.toml");
        std::fs::write(
            &config,
            format!(
                "hidden_volume_root = {root:?}\n\
                 state_file_path = {state:?}\n\
                 log_path = {log:?}\n\
                 show_opsec_reminders = false\n",
                root = hidden_root.display().to_string(),
                state = state_path.display().to_string(),
                log = log_path.display().to_string(),
            ),
        )
        .unwrap();
        Self {
            _volume: volume,
            _dir: dir,
            config,
            hidden_root,
            state_path,
            log_path,
        }
    }

    /// Write `state` as a valid, integrity-stamped state file on the hidden root.
    fn write_state(&self, state: SystemState) {
        let file = StateFile {
            state,
            ..StateFile::default()
        };
        file.save(&self.state_path, self.hidden_root.to_str().unwrap())
            .expect("save state file on the hidden root");
    }

    /// Write a valid active state, then corrupt its integrity digest so the file
    /// loads as untrusted (`unknown`) rather than as a confident claim.
    fn write_tampered_state(&self) {
        self.write_state(active_state());
        let text = std::fs::read_to_string(&self.state_path).unwrap();
        let mut value: Value = serde_json::from_str(&text).unwrap();
        value["integrity_sha256"] = Value::String("0".repeat(64));
        std::fs::write(&self.state_path, value.to_string()).unwrap();
    }
}

/// An active state record. The live view on the test host is the plain decoy,
/// so status reports the record next to a decoy posture.
fn active_state() -> SystemState {
    SystemState::Active {
        activated_at: fixed_instant(),
    }
}

/// Persist [`active_state`].
fn write_active_harness() -> Harness {
    write_active(Harness::new())
}

/// [`Harness`] with an active state record written to it.
fn write_active(harness: Harness) -> Harness {
    let file = StateFile {
        state: active_state(),
        ..StateFile::default()
    };
    file.save(&harness.state_path, harness.hidden_root.to_str().unwrap())
        .expect("save active state");
    harness
}

/// Load a committed JSON Schema (the canonical set under `docs/schemas/`, shared
/// with the E2E contract tests). `name` is the command, e.g. `"status"`.
fn load_schema(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../docs/schemas")
        .join(format!("{name}.schema.json"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {name}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {name}: {e}"))
}

/// Validate `instance` against `schema`, failing with every error at once.
fn assert_matches_schema(schema: &Value, instance: &Value) {
    let validator = jsonschema::validator_for(schema).expect("compile fixture schema");
    let errors: Vec<String> = validator
        .iter_errors(instance)
        .map(|error| error.to_string())
        .collect();
    assert!(
        errors.is_empty(),
        "schema violations: {errors:#?}\ninstance: {instance:#}"
    );
}

/// Run `nails` and capture the completed output.
fn run(config: &Path, envs: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = nails();
    cmd.arg("--no-log-file").arg("--config").arg(config);
    for (key, value) in envs {
        cmd.env(key, value);
    }
    cmd.args(args);
    cmd.output().expect("run nails")
}

/// Run a `--json` command and return (exit code, the one parsed document): the
/// contract is exactly one envelope line on stdout, so anything more fails.
fn run_json(config: &Path, args: &[&str]) -> (i32, Value) {
    let output = run(config, &[], &{
        let mut v = args.to_vec();
        v.push("--json");
        v
    });
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 1, "exactly one envelope line: {output:?}");
    let value: Value = serde_json::from_str(lines[0])
        .unwrap_or_else(|e| panic!("stdout is not one JSON document ({e}): {stdout}"));
    (output.status.code().unwrap_or(-1), value)
}

// ---------------------------------------------------------------------------
// Help and version
// ---------------------------------------------------------------------------

#[test]
fn help_and_version_snapshots() {
    // clap pads blank continuation lines with spaces; strip that trailing
    // whitespace so the committed snapshot survives the trailing-whitespace lint
    // and still round-trips (the filter runs on every capture and comparison).
    insta::with_settings!({filters => vec![(r"[ \t]+\n", "\n")]}, {
        for args in HELP_INVOCATIONS {
            let name = format!("help__{}", args.join("_").replace("--", ""));
            assert_cmd_snapshot!(name, nails().args(*args));
        }
    });
}

#[test]
fn help_and_version_carry_no_blocked_substrings() {
    for args in HELP_INVOCATIONS {
        let output = nails().args(*args).output().expect("run help");
        assert!(output.status.success(), "{args:?} should exit 0");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        for blocked in BLOCKED_SUBSTRINGS {
            assert!(
                !text.contains(blocked),
                "{args:?} output contains blocked substring {blocked:?}"
            );
        }
    }

    // Widened from the help text to every string: no catalogue message carries
    // a blocked substring either, so the guard holds as the message surface
    // moves into the catalogue. The copy lint (nails-base) enforces the
    // full avoid list per surface; this keeps the CLI contract's own check.
    for message in nails_core::catalog::CATALOG {
        for blocked in BLOCKED_SUBSTRINGS {
            assert!(
                !message.text.contains(blocked),
                "catalogue message {:?} contains blocked substring {blocked:?}",
                message.id
            );
        }
    }
}

/// Internal commands that run but are marked `hide = true`: the watcher and the
/// notification dispatcher are started by the tool itself. No help or version
/// text a user can reach may name them.
const HIDDEN_COMMANDS: &[&str] = &["watch", "sleep-guard", "transition"];

/// Every command the public help promises; each one's long help renders an
/// EXAMPLES section.
const PUBLIC_COMMANDS: &[&str] = &[
    "init",
    "check",
    "activate",
    "deactivate",
    "emergency",
    "recover",
    "status",
    "verify",
    "config",
];

/// Run a help or version invocation, require exit 0, and return stdout and
/// stderr together after checking that no hidden command leaked onto either.
fn public_help_text(args: &[&str]) -> String {
    let output = nails().args(args).output().expect("run help");
    assert!(output.status.success(), "{args:?} should exit 0");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for hidden in HIDDEN_COMMANDS {
        assert!(
            !text.contains(hidden),
            "{args:?}: internal command token {hidden:?} leaked into public output:\n{text}"
        );
    }
    text
}

// The help and version surface never names an internal command. The snapshots
// above pin the wording; these assert the property as a whole, so dropping a
// `hide = true` fails even after the snapshots are regenerated. They replace the
// help-version-no-leak VM test: none of it needs a kernel, root or a boot.

#[test]
fn root_help_lists_public_commands_and_no_internal_one() {
    for flag in ["--help", "-h"] {
        let root = public_help_text(&[flag]);
        for command in PUBLIC_COMMANDS {
            assert!(root.contains(command), "{flag}: {command} missing:\n{root}");
        }
    }
    let long_help = public_help_text(&["--help"]);
    for section in [
        "full path from the mounted volume",
        "The workflow has four steps",
        "EXIT STATUS:",
    ] {
        assert!(
            long_help.contains(section),
            "{section:?} missing:\n{long_help}"
        );
    }
}

#[test]
fn version_prints_only_the_name_and_semver() {
    let version = public_help_text(&["--version"]);
    let version = version.trim();
    assert!(version.starts_with("nails "), "{version:?}");
    // A leaked install path or hostname would carry a separator; the version
    // line is just "nails X.Y.Z".
    assert!(!version.contains('/'), "{version:?}");
    assert!(!version.contains('\n'), "{version:?}");
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let host = host.trim();
    if !host.is_empty() {
        assert!(!version.contains(host), "{host:?} in {version:?}");
    }
}

#[test]
fn every_public_command_long_help_renders_examples() {
    for command in PUBLIC_COMMANDS {
        let help = public_help_text(&[command, "--help"]);
        assert!(help.contains("EXAMPLES:"), "{command}:\n{help}");
    }
}

#[test]
fn hidden_commands_still_run_they_are_only_absent_from_help() {
    // Being hidden is a help-surface property, not a removal: each internal
    // command's own --help still resolves.
    for hidden in HIDDEN_COMMANDS {
        let status = nails()
            .args([hidden, "--help"])
            .output()
            .expect("run hidden help")
            .status;
        assert!(status.success(), "{hidden} --help should exit 0");
    }
}

#[test]
fn completions_print_to_stdout_and_write_no_files() {
    for shell in ["bash", "zsh", "fish"] {
        // Run with the working directory set to a fresh empty temp dir so any
        // stray file a completion generator might write would land here and be
        // detected. `nails completions` must only print to stdout.
        let dir = tempfile::tempdir().unwrap();
        let output = nails()
            .current_dir(dir.path())
            .args(["completions", shell])
            .output()
            .expect("run completions");
        assert!(output.status.success(), "completions {shell} should exit 0");
        assert!(
            !output.stdout.is_empty(),
            "completions {shell} should print a script to stdout"
        );
        assert!(
            output.stderr.is_empty(),
            "completions {shell} should print nothing to stderr"
        );
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert!(
            leftovers.is_empty(),
            "completions {shell} wrote files: {leftovers:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// status --json: schema + snapshot for each state shape
// ---------------------------------------------------------------------------

/// Replace the volatile parts of a status envelope (live disk figures and a
/// wall-clock uptime) with fixed placeholders, leaving the contract-bearing
/// structure deterministic for snapshotting.
fn redact_status(mut value: Value) -> Value {
    if let Some(data) = value.get_mut("data").and_then(Value::as_object_mut) {
        for key in [
            "hidden_root_total_bytes",
            "hidden_root_used_bytes",
            "hidden_root_available_bytes",
        ] {
            if data.contains_key(key) {
                data[key] = Value::String("[bytes]".to_string());
            }
        }
        // The decoy-persistence flag is probed from the live host journald/syslog
        // posture, so it varies by environment; fix it for a stable snapshot. The
        // schema (checked on the un-redacted value) still enforces its boolean type.
        if data.contains_key("decoy_persistent") {
            data["decoy_persistent"] = Value::String("[decoy_persistent]".to_string());
        }
        // kdump is probed from the live host's /sys/kernel/kexec_crash_loaded.
        if data.contains_key("decoy_kdump_armed") {
            data["decoy_kdump_armed"] = Value::String("[decoy_kdump_armed]".to_string());
        }
        // So is unattended-upgrades' install at shutdown, from the host's apt
        // configuration and its running helper.
        if data.contains_key("decoy_installs_at_shutdown") {
            data["decoy_installs_at_shutdown"] =
                Value::String("[decoy_installs_at_shutdown]".to_string());
        }
        if data.contains_key("uptime_seconds") {
            data["uptime_seconds"] = Value::String("[uptime_s]".to_string());
        }
        if data.contains_key("uptime_formatted") {
            data["uptime_formatted"] = Value::String("[uptime]".to_string());
        }
        // The hidden root is the harness's temp directory.
        if data.contains_key("hidden_root") {
            data["hidden_root"] = Value::String("[hidden_root]".to_string());
        }
        // The remediation names the running binary's absolute path in its
        // `sudo <path> <command>` hint, which varies by build.
        if let Some(remediation) = data.get("remediation").and_then(Value::as_str) {
            data["remediation"] = Value::String(redact_sudo_path(remediation));
        }
    }
    value
}

/// Replace the binary path in a `sudo <path> <command>` hint with a placeholder,
/// so a snapshot does not depend on where the test binary was built.
fn redact_sudo_path(s: &str) -> String {
    let Some(at) = s.find("sudo ") else {
        return s.to_string();
    };
    let after = &s[at + "sudo ".len()..];
    match after.find(' ') {
        Some(space) => format!("{}sudo [binary] {}", &s[..at], &after[space + 1..]),
        None => s.to_string(),
    }
}

#[test]
fn status_json_missing_state_matches_schema_and_snapshot() {
    let harness = Harness::new(); // no state file written
    let (code, value) = run_json(&harness.config, &["status"]);
    assert_eq!(code, 0, "status always exits 0: {value}");
    assert_matches_schema(&load_schema("status"), &value);
    assert_eq!(value["data"]["place"], "decoy");
    assert!(value["data"]["attention"].is_null());
    insta::assert_json_snapshot!("status_json_missing", redact_status(value));
}

#[test]
fn status_json_inactive_matches_schema_and_snapshot() {
    let harness = Harness::new();
    harness.write_state(SystemState::Inactive);
    let (code, value) = run_json(&harness.config, &["status"]);
    assert_eq!(code, 0);
    assert_matches_schema(&load_schema("status"), &value);
    assert_eq!(value["data"]["place"], "decoy");
    assert!(value["data"]["attention"].is_null());
    insta::assert_json_snapshot!("status_json_inactive", redact_status(value));
}

#[test]
fn status_json_active_matches_schema_and_snapshot() {
    let harness = write_active_harness();
    let (code, value) = run_json(&harness.config, &["status"]);
    // The live view on the test host is the plain decoy: an active record there
    // means the session ended without updating the record, and no uptime is
    // claimed for it.
    assert_eq!(code, 0);
    assert_matches_schema(&load_schema("status"), &value);
    assert_eq!(value["data"]["place"], "decoy");
    assert_eq!(value["data"]["attention"], "ended_abnormally");
    assert!(value["data"].get("uptime_seconds").is_none());
    insta::assert_json_snapshot!("status_json_active", redact_status(value));
}

#[test]
fn status_json_switch_refused_matches_schema_and_snapshot() {
    // An entry the soft-reboot refused: recorded active before the switch, and
    // the switch's reason kept on the hidden volume.
    let why = "the next root has neither /etc/os-release nor /usr/lib/os-release";
    let harness = write_active_harness();
    std::fs::write(
        harness.hidden_root.join("last-switch.json"),
        serde_json::json!({ "reason": why, "at": 1_700_000_000 }).to_string(),
    )
    .unwrap();

    let (code, value) = run_json(&harness.config, &["status"]);

    assert_eq!(code, 0);
    assert_matches_schema(&load_schema("status"), &value);
    assert_eq!(value["data"]["place"], "decoy");
    assert_eq!(value["data"]["attention"], "switch_refused");
    assert_eq!(value["data"]["reason"], why);
    assert_eq!(value["data"]["switch_refusal"]["reason"], why);
    assert_eq!(
        value["data"]["switch_refusal"]["at"],
        "2023-11-14T22:13:20+00:00"
    );
    insta::assert_json_snapshot!("status_json_switch_refused", redact_status(value));

    // The human report names it, with its time in the local zone.
    let stdout =
        String::from_utf8(run(&harness.config, &[("TZ", "UTC0")], &["status"]).stdout).unwrap();
    assert!(
        stdout.contains("Last switch:        refused at 2023-11-14 22:13:20 +00:00"),
        "{stdout}"
    );
    assert!(stdout.contains(why), "{stdout}");
    assert!(
        stdout.contains("the switch into it was refused"),
        "{stdout}"
    );
}

#[test]
fn status_json_tampered_state_is_unknown_and_matches_schema() {
    let harness = Harness::new();
    harness.write_tampered_state();
    let (code, value) = run_json(&harness.config, &["status"]);
    // An untrusted state file means the record cannot be read: fail closed, and
    // say so as the one attention that matters.
    assert_eq!(code, 6, "an unreadable record exits InvalidState");
    assert_matches_schema(&load_schema("status"), &value);
    assert_eq!(value["data"]["place"], "decoy");
    assert_eq!(value["data"]["attention"], "record_unreadable");
    assert_eq!(value["ok"], false);
    insta::assert_json_snapshot!("status_json_tampered", redact_status(value));
}

#[test]
fn status_json_degraded_matches_schema_and_snapshot() {
    let harness = Harness::new();
    harness.write_state(SystemState::Degraded {
        since: fixed_instant(),
        reason: "in the hidden root without its session plan".to_string(),
    });
    let (code, value) = run_json(&harness.config, &["status"]);
    // The place comes from the live view (the plain decoy here); a degraded
    // record while safely on the decoy needs no attention of its own.
    assert_eq!(code, 0);
    assert_matches_schema(&load_schema("status"), &value);
    assert_eq!(value["data"]["place"], "decoy");
    insta::assert_json_snapshot!("status_json_degraded", redact_status(value));
}

#[test]
fn status_reports_the_last_activation_duration() {
    let harness = Harness::new();
    let file = StateFile {
        state: SystemState::Inactive,
        last_activation: Some(nails_core::LastActivation {
            duration_ms: 92_000,
            finished_at: fixed_instant(),
            setup_failure: None,
        }),
        ..StateFile::default()
    };
    file.save(&harness.state_path, harness.hidden_root.to_str().unwrap())
        .expect("save state");

    let (code, value) = run_json(&harness.config, &["status"]);
    assert_eq!(code, 0);
    assert_matches_schema(&load_schema("status"), &value);
    assert_eq!(value["data"]["last_activation"]["duration_ms"], 92_000);
    assert!(value["data"].get("activation_in_flight").is_none());

    // The human report shows the time in the local zone with its offset (TZ
    // here, as POSIX rules so no zone database is needed); the JSON above
    // keeps UTC.
    let stdout =
        String::from_utf8(run(&harness.config, &[("TZ", "UTC0")], &["status"]).stdout).unwrap();
    assert!(
        stdout.contains("Last activation:    took 1m32s (finished 2023-11-14 22:13:20 +00:00)"),
        "{stdout}"
    );
    let stdout =
        String::from_utf8(run(&harness.config, &[("TZ", "<+02>-2")], &["status"]).stdout).unwrap();
    assert!(
        stdout.contains("Last activation:    took 1m32s (finished 2023-11-15 00:13:20 +02:00)"),
        "{stdout}"
    );
}

// ---------------------------------------------------------------------------
// verify --json: schema + snapshot
// ---------------------------------------------------------------------------

#[test]
fn verify_json_matches_schema_and_snapshot() {
    let harness = Harness::new();
    let (code, value) = run_json(&harness.config, &["verify"]);
    // Verify scans the live system, so the headline status and the findings are
    // environment-dependent (a secure run exits 0, a warning 10, a critical 11).
    // The schema is enforced over the whole document; only the stable structural
    // envelope is snapshotted.
    assert!(matches!(code, 0 | 10 | 11), "unexpected verify exit {code}");
    assert_matches_schema(&load_schema("verify"), &value);
    assert_eq!(value["command"], "verify");
    assert_eq!(value["data"]["config_aware"], true);
    // `ok` now follows the scan's exit code (secure 0, warning 10, critical 11),
    // which varies with the host, so it is checked against the code rather than
    // snapshotted; the snapshot keeps the stable structural fields.
    assert_eq!(value["ok"], code == 0, "{value}");
    let projection = serde_json::json!({
        "schema_version": value["schema_version"],
        "command": value["command"],
        "data": {
            "config_aware": value["data"]["config_aware"],
            "scan_depth": value["data"]["scan_depth"],
            "config_paths_checked": value["data"]["config_paths_checked"],
            "state_file_status_kind": value["data"]["state_file_status"]["kind"],
        }
    });
    insta::assert_json_snapshot!("verify_json_envelope", projection);
}

#[test]
fn verify_offline_examiner_json_matches_schema_and_groups_traces() {
    let harness = Harness::new();
    let image = tempfile::tempdir().unwrap();
    let lvm = image.path().join("etc/lvm/archive");
    std::fs::create_dir_all(&lvm).unwrap();
    std::fs::write(
        lvm.join("vg_00001.vg"),
        "description = \"Created *before* executing 'vgcreate vg /dev/sdb'\"\nvg {\n}\n",
    )
    .unwrap();
    let root = image.path().to_str().unwrap();

    let (code, value) = run_json(
        &harness.config,
        &["verify", "--offline", "--root", root, "--examiner"],
    );

    // Setup traces never change the session-residue exit status.
    assert_eq!(code, 0, "{value:#}");
    assert_matches_schema(&load_schema("verify"), &value);
    let groups = value["data"]["examiner"]["groups"].as_array().unwrap();
    assert_eq!(groups.len(), 1, "{value:#}");
    assert_eq!(
        groups[0]["findings"][0]["catalog_id"],
        "lvm-metadata-archive"
    );

    // A plain offline scan carries no examiner section.
    let (_, plain) = run_json(&harness.config, &["verify", "--offline", "--root", root]);
    assert!(plain["data"].get("examiner").is_none(), "{plain:#}");
}

#[test]
fn verify_offline_refuses_a_root_with_nothing_to_scan() {
    // Each of these read as a secure image (exit 0), with no setup trace under
    // --examiner. The empty folder is the mount point of an image that was
    // never mounted, and a btrfs partition mounted whole shows its top level,
    // whose system is in the subvolume @.
    let harness = Harness::new();
    let dir = tempfile::tempdir().unwrap();
    let image = dir.path().join("decoy.img");
    std::fs::write(&image, b"not a tree").unwrap();
    let mount_point = dir.path().join("decoy");
    std::fs::create_dir(&mount_point).unwrap();
    let fresh = dir.path().join("fresh");
    std::fs::create_dir_all(fresh.join("lost+found")).unwrap();
    let kept = dir.path().join("kept");
    std::fs::create_dir(&kept).unwrap();
    std::fs::write(kept.join(".keep"), b"").unwrap();
    let top = dir.path().join("top");
    std::fs::create_dir_all(top.join("@/etc")).unwrap();
    std::fs::create_dir(top.join("@home")).unwrap();
    // Every next step starts with a mount that cannot write to the disk; a
    // root with no etc adds the btrfs subvolumes.
    let first = "Mount the decoy's root filesystem on a folder so that nothing can write to it";
    let journal = "a plain `-o ro` can replay a journal onto the disk.";
    let btrfs = "On btrfs the system is a subvolume: add `subvol=@` (Fedora: `subvol=root`) to its \
                 mount, and mount each subvolume its /etc/fstab mounts, such as @home, on its \
                 folder.";
    let no_etc = "holds no etc folder, so it is not the root of a decoy system";
    for (root, says, last) in [
        (
            dir.path().join("absent"),
            "does not exist, so there is nothing to scan",
            journal,
        ),
        (
            image,
            "is not a folder, so there is nothing to scan",
            journal,
        ),
        (
            mount_point.clone(),
            "is empty, so there is nothing to scan",
            journal,
        ),
        (fresh, no_etc, btrfs),
        (kept, no_etc, btrfs),
        (top.clone(), no_etc, btrfs),
    ] {
        let root = root.to_str().unwrap();
        for examiner in [&[][..], &["--examiner"][..]] {
            let args = [&["verify", "--offline", "--root", root][..], examiner].concat();
            let (code, value) = run_json(&harness.config, &args);
            assert_eq!(code, 1, "{args:?}: {value:#}");
            assert_matches_schema(&load_schema("verify"), &value);
            assert_eq!(value["ok"], false, "{value:#}");
            assert!(value.get("data").is_none(), "{value:#}");
            assert_eq!(value["error"]["code"], "nothing_to_scan", "{value:#}");
            assert_eq!(value["error"]["next"], Value::Null, "{value:#}");
            let message = value["error"]["message"].as_str().unwrap();
            assert!(
                message.starts_with(&format!("{root} {says}\n{first}")),
                "{message}"
            );
            assert!(message.ends_with(last), "{message}");
        }
    }
    // The subvolume that holds the system is scanned.
    let subvolume = top.join("@");
    let (code, value) = run_json(
        &harness.config,
        &["verify", "--offline", "--root", subvolume.to_str().unwrap()],
    );
    assert_eq!(code, 0, "{value:#}");
    assert_eq!(value["data"]["status"], "secure", "{value:#}");

    // A person reads the same, the next step indented under the error.
    let shown = mount_point.to_str().unwrap();
    let output = run(
        &harness.config,
        &[],
        &["verify", "--offline", "--root", shown],
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!(
            "error: {shown} is empty, so there is nothing to scan\n  {first}"
        )),
        "{stderr}"
    );

    // Once the mount point holds the image's files, they are scanned.
    std::fs::create_dir(mount_point.join("etc")).unwrap();
    let (code, value) = run_json(&harness.config, &["verify", "--offline", "--root", shown]);
    assert_eq!(code, 0, "{value:#}");
    assert_matches_schema(&load_schema("verify"), &value);
    assert_eq!(value["data"]["status"], "secure", "{value:#}");
}

#[test]
fn verify_offline_lists_what_the_decoy_mounts_but_the_root_does_not_hold() {
    // A btrfs decoy scanned by its system subvolume @ alone: its fstab mounts
    // @home on /home, which is the empty folder in @, and the history that
    // names the tool lies in @home beside it. This read as a clean, complete
    // scan (exit 0, nothing not checked), with --deep and --examiner too.
    let harness = Harness::new();
    let top = tempfile::tempdir().unwrap();
    let system = top.path().join("@");
    std::fs::create_dir_all(system.join("etc")).unwrap();
    std::fs::create_dir(system.join("home")).unwrap();
    std::fs::write(
        system.join("etc/passwd"),
        "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n",
    )
    .unwrap();
    std::fs::write(
        system.join("etc/fstab"),
        "UUID=1 / btrfs subvol=/@ 0 0\nUUID=1 /home btrfs subvol=/@home 0 0\n",
    )
    .unwrap();
    let history = "sudo /mnt/data/nails activate\n";
    std::fs::create_dir_all(top.path().join("@home/alice")).unwrap();
    std::fs::write(top.path().join("@home/alice/.bash_history"), history).unwrap();
    let root = system.to_str().unwrap();
    // Its device is not on this machine: it is made read-only and mounted on
    // the folder without a replay of the btrfs tree log.
    let not_checked: &str = &format!(
        "/home, which the decoy's /etc/fstab mounts (missing or empty under the root. Its device \
         is not mounted here: make it read-only and mount it there without a journal replay \
         before the scan, with `sudo blockdev --setro /dev/disk/by-uuid/1 && sudo mount -o \
         ro,rescue=nologreplay,subvol=/@home /dev/disk/by-uuid/1 {root}/home`)"
    );

    for examiner in [&[][..], &["--examiner"][..]] {
        let args = [
            &["verify", "--offline", "--root", root, "--deep"][..],
            examiner,
        ]
        .concat();
        let (code, value) = run_json(&harness.config, &args);
        assert_eq!(code, 0, "{args:?}: {value:#}");
        assert_matches_schema(&load_schema("verify"), &value);
        let areas: Vec<&str> = value["data"]["areas_not_checked"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            areas.iter().filter(|area| **area == not_checked).count(),
            1,
            "{args:?}: {areas:#?}"
        );
        if !examiner.is_empty() {
            let report = &value["data"]["examiner"]["not_checked"];
            assert!(
                report
                    .as_array()
                    .unwrap()
                    .contains(&Value::from(not_checked)),
                "{report:#}"
            );
        }
    }

    // With @home in place, its history is found and /home is not listed.
    std::fs::create_dir(system.join("home/alice")).unwrap();
    std::fs::write(system.join("home/alice/.bash_history"), history).unwrap();
    let (code, value) = run_json(
        &harness.config,
        &["verify", "--offline", "--root", root, "--deep"],
    );
    assert_eq!(code, 10, "{value:#}");
    assert!(
        !value["data"]["areas_not_checked"]
            .as_array()
            .unwrap()
            .contains(&Value::from(not_checked)),
        "{value:#}"
    );
}

// ---------------------------------------------------------------------------
// activate: the schema refuses the version-1 shapes
//
// The envelope `activate --json` prints is checked against this schema where it
// is built (`activate_envelope_line`, for every kind of result) and, from the
// real binary, by the kernel test in `activate_gate.rs`. Here the schema itself
// is pinned: it accepts each documented shape and refuses the version-1 line
// stream.
// ---------------------------------------------------------------------------

#[test]
fn activate_schema_accepts_one_result_or_error_envelope() {
    let schema = load_schema("activate");
    // A prepared entry: one ok envelope carrying the data payload.
    let entering = serde_json::json!({
        "schema_version": 2, "command": "activate", "ok": true,
        "data": {
            "status": "entering", "duration": 12.5,
            "hidden_system": "/nix/store/0000-nixos-system-hidden",
            "filesystems": ["/boot: read-only", "/home: overlaid"],
            "masked_units": ["dev-vda3.swap"],
            "message": "Prepared in 12.5s; soft-rebooting into the hidden session"
        }
    });
    assert_matches_schema(&schema, &entering);

    // A refused activation keeps its data with ok false and an error body.
    let refused = serde_json::json!({
        "schema_version": 2, "command": "activate", "ok": false,
        "error": {"code": "not_ready", "message": "Pre-flight checks failed", "next": null},
        "data": {
            "status": "failed", "duration": 0.2, "filesystems": [], "masked_units": [],
            "message": "Pre-flight checks failed",
            "failed_checks": [{"name": "systemd-version", "reason": "systemd 252 is too old", "fix": "Use Debian 13"}]
        }
    });
    assert_matches_schema(&schema, &refused);

    // The one cancel shape: an error, no data.
    let cancelled = serde_json::json!({
        "schema_version": 2, "command": "activate", "ok": false,
        "error": {"code": "cancelled", "message": "Activation cancelled. It wrote nothing to this computer's disk.", "next": null}
    });
    assert_matches_schema(&schema, &cancelled);

    // A usage error (no terminal to confirm on).
    let usage = serde_json::json!({
        "schema_version": 2, "command": "activate", "ok": false,
        "error": {"code": "needs_confirmation", "message": "no terminal to confirm on", "next": null}
    });
    assert_matches_schema(&schema, &usage);

    // The version-1 line-stream shapes are gone: a progress event is rejected,
    // and so is a data payload missing its required fields.
    let validator = jsonschema::validator_for(&schema).unwrap();
    let progress = serde_json::json!({
        "schema_version": 2, "command": "activate", "type": "progress", "phase": "preparing"
    });
    assert!(!validator.is_valid(&progress), "no line-stream event");
    let bad = serde_json::json!({
        "schema_version": 2, "command": "activate", "ok": true, "data": {"status": "entering"}
    });
    assert!(
        !validator.is_valid(&bad),
        "incomplete data must be rejected"
    );
}

// ---------------------------------------------------------------------------
// deactivate / emergency / recover / init / discard: real output, against the
// schema
//
// Each runs the real binary along a path that is safe without root and
// validates what it printed. The paths that need a hidden session or root are
// covered where their envelope is built: deactivate's success and failure in
// `commands/deactivate/tests.rs`, from the real reporting code in a child
// process.
// ---------------------------------------------------------------------------

/// Whether this test process runs as root, where `emergency` and `recover`
/// would act on the host: their real-output cases run only without it.
fn running_as_root() -> bool {
    nix::unistd::geteuid().is_root()
}

#[test]
fn deactivate_json_off_the_hidden_root_is_its_schema() {
    // Off the hidden root deactivate refuses before it asks or touches
    // anything, root or not, and names `recover` as the next step.
    let harness = Harness::new();
    let (code, value) = run_json(&harness.config, &["deactivate", "-y"]);
    assert_eq!(code, 6, "{value}");
    assert_matches_schema(&load_schema("deactivate"), &value);
    assert_eq!(value["ok"], false, "{value}");
    assert_eq!(value["error"]["code"], "invalid_state", "{value}");
    assert_eq!(value["error"]["next"]["command"], "recover", "{value}");
    assert!(value.get("data").is_none(), "{value}");
}

#[test]
fn emergency_json_without_a_session_is_its_schema() {
    if running_as_root() {
        eprintln!("skipped: as root emergency would act on this host");
        return;
    }
    // Without root the hot path only reports what it would do: with no session
    // plan on this host there is nothing to tear down, and a power action is
    // reported as dispatched without being enqueued.
    let harness = Harness::new();
    let schema = load_schema("emergency");
    for (args, requested) in [
        (&["emergency"][..], "default"),
        (&["emergency", "--poweroff"], "poweroff"),
    ] {
        let (code, value) = run_json(&harness.config, args);
        assert_eq!(code, 0, "{args:?}: {value}");
        assert_matches_schema(&schema, &value);
        assert_eq!(value["ok"], true, "{value}");
        assert_eq!(value["data"]["side"], "none", "{value}");
        assert_eq!(value["data"]["requested"], requested, "{value}");
    }
}

#[test]
fn recover_json_on_the_plain_decoy_is_its_schema() {
    if running_as_root() {
        eprintln!("skipped: as root recover would act on this host");
        return;
    }
    // On the plain decoy, with no record to reset, there is nothing to
    // recover: a clean, ok outcome.
    let harness = Harness::new();
    let (code, value) = run_json(&harness.config, &["recover"]);
    assert_eq!(code, 0, "{value}");
    assert_matches_schema(&load_schema("recover"), &value);
    assert_eq!(value["ok"], true, "{value}");
    assert_eq!(
        value["data"],
        serde_json::json!({"outcome": "clean", "remaining_mounts": [], "backend": []})
    );
}

#[test]
fn discard_json_refusing_a_folder_root_is_its_schema() {
    // The state lock refuses a hidden root that is a plain folder.
    let harness = Harness::new();
    let (code, value) = run_json(&harness.config, &["discard", CONTRACT_TARGET, "-y"]);
    assert_eq!(code, 4, "{value}");
    assert_matches_schema(&load_schema("discard"), &value);
    assert_eq!(value["ok"], false, "{value}");
    assert_eq!(value["error"]["code"], "not_separate_volume", "{value}");
}

// ---------------------------------------------------------------------------
// Error envelope
// ---------------------------------------------------------------------------

#[test]
fn config_failure_is_one_error_envelope_on_stdout() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.toml");
    let (code, value) = run_json(&missing, &["status"]);
    assert_eq!(code, 3, "a missing explicit config exits Config(3)");
    assert_matches_schema(&load_schema("status"), &value);
    assert_eq!(value["ok"], false);
    assert_eq!(value["error"]["code"], "config");
    insta::assert_json_snapshot!("error_envelope_config", value, {
        ".error.message" => "[message]",
    });
}

#[test]
fn config_without_a_subcommand_is_the_usage_envelope_in_either_position() {
    // Before `config`, --json is a flag of the top level, and clap would print
    // the help of `config` on stderr; it is the usage envelope all the same.
    let schema = load_schema("config");
    for args in [&["--json", "config"][..], &["config", "--json"]] {
        let output = nails().arg("--no-log-file").args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(stdout.lines().count(), 1, "{args:?}: {output:?}");
        let value: Value = serde_json::from_str(stdout.trim()).unwrap();
        assert_matches_schema(&schema, &value);
        assert_eq!(value["ok"], false, "{value}");
        assert_eq!(value["error"]["code"], "usage", "{value}");
    }
    let output = nails()
        .args(["--no-log-file", "--json", "config"])
        .output()
        .unwrap();
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        value["error"]["message"],
        "config needs a subcommand: path, show, validate, set or unset"
    );
    assert!(output.stderr.is_empty(), "{output:?}");
}

#[test]
fn status_json_with_a_record_it_may_not_read_claims_no_place() {
    use std::os::unix::fs::PermissionsExt;
    if nix::unistd::geteuid().is_root() {
        eprintln!("skipped: root reads the state file whatever its mode");
        return;
    }
    // The record is root's alone on a real volume; run without root, the read
    // is refused. Nothing was established about where the machine is, so the
    // place is unknown, never the decoy by default.
    let harness = write_active_harness();
    std::fs::set_permissions(&harness.state_path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let (code, value) = run_json(&harness.config, &["status"]);
    assert_eq!(code, 6, "an unreadable record exits InvalidState: {value}");
    assert_matches_schema(&load_schema("status"), &value);
    assert_eq!(value["ok"], false, "{value}");
    assert_eq!(value["data"]["place"], "unknown", "{value}");
    assert_eq!(value["data"]["attention"], "record_unreadable", "{value}");
    assert_eq!(value["error"]["code"], "record_unreadable", "{value}");
    assert!(
        value["error"]["message"]
            .as_str()
            .unwrap()
            .contains("\nrun it as root: sudo "),
        "{value}"
    );
}

// ---------------------------------------------------------------------------
// Rendering matrix: human, ASCII, colour toggles, non-TTY
// ---------------------------------------------------------------------------

#[test]
fn status_human_default_rendering_snapshot() {
    let harness = Harness::new();
    harness.write_state(SystemState::Inactive);
    let stdout = String::from_utf8(run(&harness.config, &[], &["status"]).stdout).unwrap();
    // The line of unattended-upgrades' install at shutdown is probed from the
    // live host's apt configuration and its running helper, which an
    // unprivileged run cannot read: whichever of its lines the host gives is
    // left out, as its JSON flag is redacted.
    let stdout = stdout
        .lines()
        .filter(|line| !line.contains("unattended-upgrades"))
        .collect::<Vec<_>>()
        .join("\n");
    insta::assert_snapshot!("status_human_default", redact_volume_line(&stdout));
}

/// Replace the live hidden-volume usage line (byte figures vary per filesystem)
/// with a fixed placeholder so the rendering snapshot stays deterministic.
fn redact_volume_line(text: &str) -> String {
    text.lines()
        .map(|line| {
            if line.starts_with("Hidden volume:") {
                "Hidden volume: [SIZE]".to_string()
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn colour_and_ascii_toggles_do_not_change_inactive_status() {
    // In a piped run stdout is ASCII with colour off; `--color never`, `--ascii`,
    // `NO_COLOR` and `TERM=dumb` must all land on exactly that same output and
    // never emit an ANSI escape.
    let harness = Harness::new();
    harness.write_state(SystemState::Inactive);
    let baseline = run(&harness.config, &[], &["status"]).stdout;

    let check = |envs: &[(&str, &str)], args: &[&str]| {
        let out = run(&harness.config, envs, args).stdout;
        assert_eq!(
            out, baseline,
            "{args:?} with {envs:?} drifted from baseline"
        );
        assert!(
            !out.contains(&0x1b),
            "{args:?} with {envs:?} emitted an ANSI escape"
        );
    };

    check(&[], &["status", "--color", "never"]);
    check(&[], &["status", "--ascii"]);
    check(&[("NO_COLOR", "1")], &["status"]);
    check(&[("TERM", "dumb")], &["status"]);
}

#[test]
fn colour_contract_is_honoured_for_human_and_suppressed_for_json() {
    // `verify`'s header paints even in ASCII mode, so it is the vehicle for the
    // colour toggle in a non-TTY harness.
    let harness = Harness::new();
    let coloured = run(&harness.config, &[], &["verify", "--color", "always"]).stdout;
    assert!(
        coloured.contains(&0x1b),
        "--color always should emit ANSI on human output"
    );
    let plain = run(&harness.config, &[], &["verify", "--color", "never"]).stdout;
    assert!(!plain.contains(&0x1b), "--color never must not emit ANSI");
    // JSON stays machine-parseable regardless of the colour request.
    let json = run(
        &harness.config,
        &[],
        &["verify", "--color", "always", "--json"],
    )
    .stdout;
    assert!(
        !json.contains(&0x1b),
        "--json must never carry ANSI, even with --color always"
    );
}

// ---------------------------------------------------------------------------
// Exit-code table: one case per documented code, all without root or a VM
// ---------------------------------------------------------------------------

#[test]
fn exit_code_0_ok_on_status() {
    let harness = Harness::new();
    harness.write_state(SystemState::Inactive);
    let code = run(&harness.config, &[], &["status"]).status.code();
    assert_eq!(code, Some(0));
}

#[test]
fn exit_code_6_invalid_state_on_unknown_status() {
    // A tampered (untrusted) state file makes the real state unknown; status
    // fails closed with the invalid-state code.
    let harness = Harness::new();
    harness.write_tampered_state();
    let code = run(&harness.config, &[], &["status"]).status.code();
    assert_eq!(code, Some(6));
}

#[test]
fn exit_code_2_usage_on_unknown_flag() {
    let code = nails()
        .arg("--definitely-not-a-flag")
        .output()
        .unwrap()
        .status
        .code();
    assert_eq!(code, Some(2));
}

#[test]
fn exit_code_3_config_on_missing_config() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.toml");
    let code = run(&missing, &[], &["status"]).status.code();
    assert_eq!(code, Some(3));
}

#[test]
fn exit_code_4_preflight_refused_on_check() {
    // `check` runs the activation pre-flights and stages nothing; in this
    // unprivileged, non-mounted sandbox they cannot all pass, so it refuses
    // with code 4.
    let harness = Harness::new();
    let code = run(&harness.config, &[], &["check"]).status.code();
    assert_eq!(code, Some(4));
}

#[test]
fn init_refuses_a_folder_with_not_separate_volume_and_writes_nothing() {
    // A TempDir is a folder, never a mount point: the attach gate refuses it.
    let dir = tempfile::tempdir().unwrap();
    let output = nails()
        .args(["--no-log-file", "init", "--no-hardware-config", "--json"])
        .arg(dir.path())
        .output()
        .expect("run nails");
    assert_eq!(output.status.code(), Some(4));
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_matches_schema(&load_schema("init"), &value);
    assert_eq!(value["error"]["code"], "not_separate_volume", "{value}");
    // "Nothing was written." ends the first line; the attach gate's guidance
    // folds in below it, so it is now in the message rather than at its end.
    assert!(
        value["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Nothing was written."),
        "{value}"
    );
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn exit_code_5_needs_root_on_privileged_commands_run_unprivileged() {
    // The integration binary carries `test-hooks`, so the root gate is off by
    // default (the rest of the suite drives activate/deactivate/emergency
    // unprivileged). `NAILS_TEST_ENFORCE_ROOT` turns it on for this case; the
    // sandbox runs as a non-root user, so each privileged command must refuse
    // with code 5 and a copy-pasteable sudo hint before touching anything.
    if running_as_root() {
        // As root the gate lets them run, and emergency's hot path would act
        // on a session plan this host has.
        eprintln!("skipped: as root emergency would act on this host");
        return;
    }
    for subcommand in ["activate", "deactivate", "emergency"] {
        let harness = Harness::new();
        let output = nails()
            .arg("--config")
            .arg(&harness.config)
            .env("NAILS_TEST_ENFORCE_ROOT", "1")
            .arg(subcommand)
            .output()
            .expect("run privileged command unprivileged");

        assert_eq!(
            output.status.code(),
            Some(5),
            "{subcommand} should exit 5 when run without root",
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("must run as root") && stderr.contains("sudo"),
            "{subcommand} stderr missing sudo hint: {stderr}",
        );
        assert!(
            stderr.contains(subcommand),
            "{subcommand} hint should name the subcommand: {stderr}",
        );
        // The gate runs before logging init and before the handler, so no log or
        // state file is created on the hidden root.
        assert!(
            !harness.state_path.exists(),
            "{subcommand} must not create a state file when refused",
        );
        assert!(
            !harness.log_path.exists(),
            "{subcommand} must not create a log directory when refused",
        );
    }
}

#[test]
#[ignore = "verify exits 10 only when the live scan finds a warning and no \
            critical; under `cargo test` a concurrent process whose argv \
            contains the project path trips the process check (critical), so a \
            clean warning is not deterministic here. The severity->exit mapping \
            is covered by the verify.rs unit tests; the critical path is \
            exercised by exit_code_11_verify_critical_on_active_state."]
fn exit_code_10_verify_warning() {
    let harness = Harness::new();
    let (code, value) = run_json(&harness.config, &["verify"]);
    assert_eq!(code, 10);
    assert_eq!(value["data"]["status"], "warning");
}

#[test]
fn exit_code_11_verify_critical_on_active_state() {
    // A state file still claiming the system is active is a critical verify
    // finding (the hidden environment was not torn down).
    let harness = write_active_harness();
    let (code, value) = run_json(&harness.config, &["verify"]);
    assert_eq!(code, 11);
    assert_eq!(value["data"]["status"], "critical");
}

// ---------------------------------------------------------------------------
// Logging is off: no log file is written
// ---------------------------------------------------------------------------

#[test]
fn no_log_file_is_written_when_logging_is_off() {
    let harness = Harness::new();
    harness.write_state(SystemState::Inactive);
    // discard is a writing command; with --no-log-file it must leave no log.
    let _ = run(&harness.config, &[], &["discard", CONTRACT_TARGET, "-y"]);
    let mut found = Vec::new();
    collect_logs(&harness.hidden_root, &mut found);
    collect_logs(&harness.log_path, &mut found);
    assert!(found.is_empty(), "no log file expected, found: {found:?}");
}

/// Collect any `nails.log` under `dir` (recursively), ignoring a missing dir.
fn collect_logs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_logs(&path, out);
        } else if path.file_name().and_then(|n| n.to_str()) == Some("nails.log") {
            out.push(path);
        }
    }
}

/// The cases that need the attach gate to accept the hidden root: each runs in
/// an unprivileged user + mount namespace with a tmpfs as the hidden root, and
/// the binary it spawns inherits that namespace.
mod kernel_tests {
    use super::*;
    use nails_core::test_path;
    use nails_core::test_support::Rerun;

    #[test]
    fn discard_follows_the_live_view_not_an_active_record() {
        let _ = Rerun::new(test_path!(
            discard_follows_the_live_view_not_an_active_record
        ))
        .in_user_mount_ns()
        .run(|| {
            // discard is refused only inside the hidden root. On the decoy
            // an active record left behind does not block it. The state lock
            // refuses an unmounted hidden root, so the root is a tmpfs.
            let harness = write_active(Harness::on_a_volume());
            let (code, value) = run_json(&harness.config, &["discard", CONTRACT_TARGET, "-y"]);
            assert_eq!(code, 0, "{value:#}");
            assert_matches_schema(&load_schema("discard"), &value);
            assert_eq!(value["command"], "discard");
            assert_eq!(value["ok"], true);
            assert_eq!(value["data"]["target"], CONTRACT_TARGET, "{value:#}");
        });
    }

    #[test]
    fn init_json_on_a_volume_is_its_schema() {
        let _ = Rerun::new(test_path!(init_json_on_a_volume_is_its_schema))
            .in_user_mount_ns()
            .run(|| {
                let volume = nails_core::test_support::ScratchTmpfs::new("");
                let output = nails()
                    .args(["--no-log-file", "init", "--no-hardware-config", "--json"])
                    .arg(volume.path())
                    .output()
                    .expect("run nails init");
                let stdout = String::from_utf8_lossy(&output.stdout);
                assert_eq!(stdout.lines().count(), 1, "one envelope: {output:?}");
                let value: Value = serde_json::from_str(stdout.trim()).unwrap();
                assert_eq!(output.status.code(), Some(0), "{value:#}");
                assert_matches_schema(&load_schema("init"), &value);
                assert_eq!(value["ok"], true, "{value:#}");
                assert!(
                    value["data"]["items"]
                        .as_array()
                        .is_some_and(|items| !items.is_empty()),
                    "{value:#}"
                );
            });
    }
}
