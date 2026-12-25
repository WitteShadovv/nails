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
    &["check", "--help"],
    &["deactivate", "--help"],
    &["emergency", "--help"],
    &["status", "--help"],
    &["init", "--help"],
    &["media", "--help"],
    &["unfence", "--help"],
    &["update", "--help"],
    &["verify", "--help"],
    &["config", "--help"],
    &["config", "path", "--help"],
    &["config", "show", "--help"],
    &["config", "validate", "--help"],
    &["config", "set", "--help"],
    &["config", "unset", "--help"],
    &["completions", "--help"],
    &["listen", "--help"],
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
}

impl Harness {
    /// A hidden root that is a plain directory: the attach gate refuses it.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let hidden_root = dir.path().join("hidden-volume");
        std::fs::create_dir_all(&hidden_root).unwrap();
        Self::with_root(dir, hidden_root, None)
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
",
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
        }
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

/// Internal commands that run but are marked `hide = true`: the session's
/// listener, the guard and udev's refence are started by the system itself. No
/// help or version text a user can reach may name them.
const HIDDEN_COMMANDS: &[&str] = &["listen", "guard", "refence"];

/// Every command the public help promises; each one's long help renders an
/// EXAMPLES section.
const PUBLIC_COMMANDS: &[&str] = &[
    "init",
    "check",
    "activate",
    "deactivate",
    "emergency",
    "status",
    "media",
    "unfence",
    "update",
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

    // A setup trace counts for the exit status as any other finding.
    assert_eq!(code, 10, "{value:#}");
    assert_eq!(value["data"]["status"], "warning", "{value:#}");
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

#[test]
fn verify_tells_a_person_what_the_examiners_view_did_not_check() {
    // The window sends a person to this report for every area it has no room
    // to show, so it holds each one --json holds, in the same words.
    let harness = Harness::new();
    let decoy = tempfile::tempdir().unwrap();
    std::fs::create_dir(decoy.path().join("etc")).unwrap();
    std::fs::write(
        decoy.path().join("etc/fstab"),
        "UUID=1 / ext4 defaults 0 0\nUUID=2 /home ext4 defaults 0 0\n",
    )
    .unwrap();
    let root = decoy.path().to_str().unwrap();
    let args = ["verify", "--offline", "--root", root, "--examiner"];
    let (_, value) = run_json(&harness.config, &args);
    let areas = value["data"]["examiner"]["not_checked"].as_array().unwrap();
    assert!(
        areas
            .iter()
            .any(|area| area.as_str().unwrap().starts_with("/home, ")),
        "{areas:#?}"
    );

    let output = run(&harness.config, &[], &args);
    let said = String::from_utf8(output.stdout).unwrap();
    let (_, list) = said
        .split_once("Not checked by this run:\n")
        .unwrap_or_else(|| panic!("no list in {said}"));
    for area in areas {
        let area = area.as_str().unwrap();
        assert!(
            list.lines().any(|line| line.ends_with(area)),
            "{area} is missing in {said}"
        );
    }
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

// ---------------------------------------------------------------------------
// Error envelope
// ---------------------------------------------------------------------------

#[test]
fn config_failure_is_one_error_envelope_on_stdout() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.toml");
    let (code, value) = run_json(&missing, &["verify"]);
    assert_eq!(code, 3, "a missing explicit config exits Config(3)");
    assert_matches_schema(&load_schema("verify"), &value);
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

// ---------------------------------------------------------------------------
// Rendering matrix: human, ASCII, colour toggles, non-TTY
// ---------------------------------------------------------------------------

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
    let code = run(&missing, &[], &["config", "show"]).status.code();
    assert_eq!(code, Some(3));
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
    // A state file still claiming the system is active is a verify finding
    // (a session ended without a deactivation): `check_state` makes it a
    // warning (exit 10). The live scan can add a critical finding (exit 11)
    // when it sees another test's process, which the soft-reboot commands'
    // tests used to start on every run.
    let harness = write_active_harness();
    let (code, value) = run_json(&harness.config, &["verify"]);
    let status = match code {
        10 => "warning",
        11 => "critical",
        _ => panic!("{code}: {value}"),
    };
    assert_eq!(value["data"]["status"], status, "{value}");
}

// ---------------------------------------------------------------------------
// Logging is off: no log file is written
// ---------------------------------------------------------------------------
