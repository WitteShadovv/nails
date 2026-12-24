// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `nails helper --stdio` through the real binary: the handshake, and every
//! operation answered with exactly the envelope and exit code the CLI gives
//! for the same command under `--json`.
//!
//! The tests of a configuration change need the engine on a volume of its
//! own, so they run in an unprivileged user + mount namespace with a tmpfs,
//! and skip where user namespaces are unavailable (`just kernel-tests` fails
//! instead). No test here runs an operation that could power off: the
//! emergency and the session's verbs are asked only off a session, where the
//! helper refuses them before anything runs.

#![cfg(feature = "gui")]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use nails_api::protocol::{
    ConfigEditArgs, ConfigEditPlanData, ConfigShowArgs, EmergencyArgs, ErrorCode, Frame, Hello, Op,
    PROTOCOL_VERSION, Request, SettingArg, SettingValue, Token, UnfenceArgs, VerifyArgs,
};
use nails_core::test_path;
use nails_core::test_support::{Rerun, ScratchTmpfs};
use serde_json::Value;

/// A running helper and both ends of its pipe.
struct Helper {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl Helper {
    /// Start the helper on `config` and read its hello.
    fn start(config: &Path) -> Self {
        Self::start_with(config, &[])
    }

    /// [`start`](Self::start) with the variables `vars` set, as the launcher
    /// sets `NAILS_TARGET_UID` for its helper.
    fn start_with(config: &Path, vars: &[(&str, &str)]) -> Self {
        Self::launch(assert_cmd::cargo::cargo_bin!("nails"), Some(config), vars)
    }

    /// Start the helper of the engine at `binary`, on `config` or, without
    /// one, on the configuration beside the engine, and read its hello.
    fn start_at(binary: &Path, config: Option<&Path>) -> Self {
        Self::launch(binary, config, &[])
    }

    /// Start the helper of the engine at `binary`, on `config` or the
    /// configuration beside the engine, with the variables `vars` set, and
    /// read its hello.
    fn launch(binary: &Path, config: Option<&Path>, vars: &[(&str, &str)]) -> Self {
        let mut command = Command::new(binary);
        command.envs(vars.iter().copied()).arg("--no-log-file");
        if let Some(config) = config {
            command.arg("--config").arg(config);
        }
        let mut child = command
            .args(["helper", "--stdio"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the helper");
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut helper = Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        };
        match helper.frame() {
            Some(Frame::Hello(hello)) => assert_eq!(hello, ours()),
            other => panic!("the helper's first frame is {other:?}"),
        }
        helper
    }

    /// Start the helper and complete the handshake.
    fn greeted(config: &Path) -> Self {
        Self::greeted_with(config, &[])
    }

    /// [`greeted`](Self::greeted) with the variables `vars` set.
    fn greeted_with(config: &Path, vars: &[(&str, &str)]) -> Self {
        let mut helper = Self::start_with(config, vars);
        let (exit, envelope) = helper.result(Op::Hello(ours()));
        assert_eq!(exit, 0);
        assert_eq!(envelope["data"], serde_json::to_value(ours()).unwrap());
        helper
    }

    fn send_line(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
    }

    fn send(&mut self, op: Op) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let line = Request {
            v: PROTOCOL_VERSION,
            id,
            op,
        }
        .to_line();
        self.send_line(&line);
        id
    }

    /// The next frame, or `None` once the helper closed its end.
    fn frame(&mut self) -> Option<Frame> {
        let mut line = String::new();
        if self.stdout.read_line(&mut line).unwrap() == 0 {
            return None;
        }
        Some(serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line}")))
    }

    /// Every frame up to and including the answer to the next request.
    fn answer(&mut self, op: Op) -> (Vec<Frame>, Frame) {
        let id = self.send(op);
        let mut events = Vec::new();
        loop {
            match self.frame().expect("an answer") {
                frame @ Frame::Event { .. } => events.push(frame),
                frame => {
                    match &frame {
                        Frame::Result { id: got, .. } | Frame::Error { id: Some(got), .. } => {
                            assert_eq!(*got, id)
                        }
                        other => panic!("{other:?}"),
                    }
                    return (events, frame);
                }
            }
        }
    }

    /// The exit code and envelope of the answer to `op`.
    fn result(&mut self, op: Op) -> (i32, Value) {
        match self.answer(op).1 {
            Frame::Result { exit, envelope, .. } => (i32::from(exit), envelope),
            other => panic!("not a result: {other:?}"),
        }
    }

    /// Close the window's end and return the helper's exit code.
    fn close(mut self) -> i32 {
        drop(self.stdin.take());
        assert!(self.frame().is_none(), "no frame after the window closed");
        self.child.wait().unwrap().code().unwrap_or(-1)
    }
}

fn ours() -> Hello {
    Hello {
        protocol: PROTOCOL_VERSION,
        engine: env!("CARGO_PKG_VERSION").to_string(),
    }
}

/// Run the CLI's `args` with `--json` on `config`: its exit code and envelope.
fn cli_json(config: &Path, args: &[&str]) -> (i32, Value) {
    let output = Command::new(assert_cmd::cargo::cargo_bin!("nails"))
        .arg("--no-log-file")
        .arg("--config")
        .arg(config)
        .args(args)
        .arg("--json")
        .output()
        .expect("run nails");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("not one envelope ({e}): {stdout}"));
    (output.status.code().unwrap_or(-1), value)
}

/// A configuration whose hidden root is a plain scratch directory.
fn scratch_config() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("hidden-volume");
    std::fs::create_dir_all(&root).unwrap();
    let config = dir.path().join("nails.toml");
    std::fs::write(
        &config,
        format!(
            "hidden_volume_root = {:?}\nstate_file_path = {:?}\nshow_opsec_reminders = false\n",
            root.display().to_string(),
            root.join("state.json").display().to_string()
        ),
    )
    .unwrap();
    (dir, config)
}

#[test]
fn the_helper_answers_as_the_cli_does_for_config() {
    let (_dir, config) = scratch_config();
    let mut helper = Helper::greeted(&config);
    for (op, args) in [
        (Op::ConfigPath, vec!["config", "path"]),
        (Op::ConfigValidate, vec!["config", "validate"]),
        (
            Op::ConfigShow(ConfigShowArgs { nixos_flake: None }),
            vec!["config", "show"],
        ),
        (
            Op::ConfigShow(ConfigShowArgs {
                nixos_flake: Some("/srv/cfg#host".to_string()),
            }),
            vec!["config", "show", "--nixos-flake", "/srv/cfg#host"],
        ),
    ] {
        assert_eq!(helper.result(op), cli_json(&config, &args), "{args:?}");
    }
    assert_eq!(helper.close(), 0, "a closed pipe ends the helper cleanly");
}

/// Off a hidden session the emergency and every session verb are refused
/// before anything runs: the build host is no session, and nothing powers
/// off. The session goes on after each refusal.
#[test]
fn off_a_session_the_emergency_and_the_session_verbs_are_refused() {
    let (_dir, config) = scratch_config();
    let mut helper = Helper::greeted(&config);
    for (op, command) in [
        (Op::Emergency(EmergencyArgs::default()), "emergency"),
        (
            Op::Emergency(EmergencyArgs {
                poweroff: true,
                reboot: false,
            }),
            "emergency",
        ),
        (Op::SessionStatus, "session_status"),
        (Op::SessionEnd, "session_end"),
        (Op::SessionMedia, "session_media"),
        (
            Op::SessionUnfence(UnfenceArgs {
                identity: "8:16:42".to_string(),
            }),
            "session_unfence",
        ),
    ] {
        let (exit, envelope) = helper.result(op);
        assert_eq!(exit, 8, "{envelope}");
        assert_eq!(envelope["command"], command, "{envelope}");
        assert_eq!(envelope["ok"], false, "{envelope}");
    }
    assert_eq!(helper.close(), 0);
}

/// An offline verify answers exactly as `nails verify --offline` does.
#[test]
fn an_offline_verify_answers_as_the_cli_does() {
    let (dir, config) = scratch_config();
    let mut helper = Helper::greeted(&config);
    let image = dir.path().join("image");
    std::fs::create_dir_all(image.join("etc")).unwrap();
    let image = image.display().to_string();
    let offline = VerifyArgs {
        offline: true,
        root: Some(image.clone()),
        ..VerifyArgs::default()
    };
    let answer = helper.result(Op::Verify(offline));
    assert_eq!(
        answer,
        cli_json(&config, &["verify", "--offline", "--root", image.as_str()])
    );
    assert!(answer.1["data"].get("token").is_none());
    assert_eq!(helper.close(), 0);
}

#[test]
fn a_window_of_another_release_gets_no_operation() {
    let (_dir, config) = scratch_config();
    let mut helper = Helper::start(&config);
    let theirs = Hello {
        protocol: PROTOCOL_VERSION,
        engine: "0.0.0-other".to_string(),
    };
    let (_, answer) = helper.answer(Op::Hello(theirs));
    let Frame::Error { error, .. } = answer else {
        panic!("{answer:?}");
    };
    assert_eq!(error.code, ErrorCode::Handshake);
    assert!(error.message.contains("0.0.0-other"), "{}", error.message);
    // The session is over: the helper reads nothing more and exits 1.
    assert!(helper.frame().is_none());
    assert_eq!(helper.child.wait().unwrap().code(), Some(1));
}

#[test]
fn a_malformed_request_ends_the_session() {
    let (_dir, config) = scratch_config();
    let mut helper = Helper::greeted(&config);
    helper.send_line(r#"{"v":2,"id":2,"op":"reboot"}"#);
    match helper.frame() {
        Some(Frame::Error { id: None, error }) => assert_eq!(error.code, ErrorCode::Malformed),
        other => panic!("{other:?}"),
    }
    assert!(helper.frame().is_none());
    assert_eq!(helper.child.wait().unwrap().code(), Some(1));
}

/// pkexec starts the helper on the one command line its polkit action covers,
/// `<engine> helper --stdio`, whose dialog shows no argument: started by
/// pkexec with any other, `--help` included, the helper refuses before it
/// reads a configuration or says hello, prints nothing on stdout, and exits 2.
#[test]
fn under_pkexec_the_helper_takes_no_argument_but_stdio() {
    let (_dir, config) = scratch_config();
    let uid = nix::unistd::getuid().to_string();
    let run = |args: &[&std::ffi::OsStr]| {
        Command::new(assert_cmd::cargo::cargo_bin!("nails"))
            .env("PKEXEC_UID", &uid)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("run the helper")
    };
    let config = config.as_os_str();
    for args in [
        &[
            "helper".as_ref(),
            "--stdio".as_ref(),
            "--config".as_ref(),
            config,
        ][..],
        &[
            "--config".as_ref(),
            config,
            "helper".as_ref(),
            "--stdio".as_ref(),
        ],
        &[
            "helper".as_ref(),
            "--stdio".as_ref(),
            "--no-log-file".as_ref(),
        ],
        &["helper".as_ref(), "--stdio".as_ref(), "--json".as_ref()],
        // clap's own answers, which would print and exit 0.
        &["helper".as_ref(), "--help".as_ref()],
        &["helper".as_ref(), "-h".as_ref()],
        &["helper".as_ref(), "--stdio".as_ref(), "--help".as_ref()],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{args:?} said hello: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("only as `helper --stdio`"),
            "{args:?}: {stderr}"
        );
    }
    // Exactly `helper --stdio` speaks first, and ends with the closed pipe.
    let output = run(&["helper".as_ref(), "--stdio".as_ref()]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let first: Frame = serde_json::from_str(stdout.lines().next().unwrap_or_default())
        .unwrap_or_else(|e| panic!("{e}: {stdout}"));
    assert_eq!(first, Frame::Hello(ours()));
}

/// A live verify answers with the verify envelope and the exit its verdict
/// earns. (The CLI's own run is no comparison here: it would see the helper
/// running beside it.)
#[test]
fn a_live_verify_answers_with_its_verdict() {
    let (_dir, config) = scratch_config();
    let mut helper = Helper::greeted(&config);
    let (exit, envelope) = helper.result(Op::Verify(VerifyArgs::default()));
    assert!(matches!(exit, 0 | 10 | 11), "{envelope}");
    assert_eq!(envelope["command"], "verify");
    assert_eq!(envelope["ok"], exit == 0, "{envelope}");
    helper.close();
}

// ---------------------------------------------------------------------------
// a configuration change: plan, token, apply
// ---------------------------------------------------------------------------

/// A configuration change through the helper, on an engine of a tmpfs
/// volume, in the kernel tier.
mod kernel_tests {
    use super::*;

    /// Run `body` in a fresh user + mount namespace (see the module docs).
    fn in_namespace(test: &str, body: impl FnOnce()) {
        let _ = Rerun::new(test).in_user_mount_ns().run(body);
    }

    fn refused_token(helper: &mut Helper, op: Op) {
        match helper.answer(op).1 {
            Frame::Error { error, .. } => assert_eq!(error.code, ErrorCode::BadToken),
            other => panic!("{other:?}"),
        }
    }

    /// A tmpfs hidden volume laid out as `init` lays it out, with the test
    /// binary bound into it as `<volume>/nails`, so that is the volume the
    /// engine runs from and its configuration the one beside it. Build it
    /// inside [`in_namespace`].
    struct EngineVolume {
        _tmpfs: ScratchTmpfs,
        root: PathBuf,
    }

    impl EngineVolume {
        fn new() -> Self {
            let tmpfs = ScratchTmpfs::new("");
            let root = tmpfs.path().canonicalize().unwrap();
            std::fs::create_dir(root.join("config")).unwrap();
            std::fs::write(root.join("state.json"), "{}").unwrap();
            std::fs::write(
                root.join("config/nails.toml"),
                nails_core::Config::init_template(&root),
            )
            .unwrap();
            let binary = root.join("nails");
            std::fs::write(&binary, "").unwrap();
            nix::mount::mount(
                Some(assert_cmd::cargo::cargo_bin!("nails")),
                &binary,
                None::<&str>,
                nix::mount::MsFlags::MS_BIND,
                None::<&str>,
            )
            .expect("bind the engine onto the volume");
            Self {
                _tmpfs: tmpfs,
                root,
            }
        }

        fn binary(&self) -> PathBuf {
            self.root.join("nails")
        }

        fn config(&self) -> PathBuf {
            self.root.join("config/nails.toml")
        }

        fn text(&self) -> String {
            std::fs::read_to_string(self.config()).unwrap()
        }

        fn helper(&self) -> Helper {
            let mut helper = Helper::start_at(&self.binary(), None);
            let (exit, _) = helper.result(Op::Hello(ours()));
            assert_eq!(exit, 0);
            helper
        }

        /// The CLI's `config` subcommand `args` with `--json`, run from the
        /// volume: its exit code and envelope.
        fn cli(&self, args: &[&str]) -> (i32, Value) {
            let output = Command::new(self.binary())
                .arg("--no-log-file")
                .arg("--json")
                .args(args)
                .output()
                .expect("run nails");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let value = serde_json::from_str(stdout.trim())
                .unwrap_or_else(|e| panic!("not one envelope ({e}): {stdout}"));
            (output.status.code().unwrap_or(-1), value)
        }
    }

    impl Drop for EngineVolume {
        fn drop(&mut self) {
            let _ = nix::mount::umount(&self.binary());
        }
    }

    fn change(set: &[(&str, SettingValue)], unset: &[&str]) -> Op {
        Op::ConfigEditPlan(ConfigEditArgs {
            set: set
                .iter()
                .map(|(key, value)| SettingArg {
                    key: (*key).to_string(),
                    value: value.clone(),
                })
                .collect(),
            unset: unset.iter().map(|key| (*key).to_string()).collect(),
        })
    }

    fn change_plan(helper: &mut Helper, op: Op) -> ConfigEditPlanData {
        let (exit, envelope) = helper.result(op);
        assert_eq!(exit, 0, "{envelope}");
        serde_json::from_value(envelope["data"].clone())
            .unwrap_or_else(|e| panic!("{e}: {envelope}"))
    }

    fn change_apply(token: &str) -> Op {
        Op::ConfigEditApply(Token {
            token: token.to_string(),
        })
    }

    #[test]
    fn a_configuration_change_writes_only_with_its_token_and_the_file_it_read() {
        in_namespace(
            test_path!(a_configuration_change_writes_only_with_its_token_and_the_file_it_read),
            || {
                let volume = EngineVolume::new();
                let template = volume.text();
                let mut helper = volume.helper();

                let plan = change_plan(
                    &mut helper,
                    change(
                        &[("persona.mode", SettingValue::Text("fresh-home".into()))],
                        &["nixos_flake"],
                    ),
                );
                assert_eq!(plan.path, volume.config().display().to_string());
                assert_eq!(plan.changes.len(), 2, "{plan:?}");
                assert_eq!(plan.changes[0].after, Some(serde_json::json!("fresh-home")));
                assert_eq!(volume.text(), template, "a plan writes nothing");

                let (exit, envelope) = helper.result(change_apply(&plan.token));
                assert_eq!(exit, 0, "{envelope}");
                assert_eq!(envelope["command"], "config");
                assert_eq!(envelope["data"]["written"], true, "{envelope}");
                assert_eq!(
                    volume.text(),
                    format!("{template}\n[persona]\nmode = \"fresh-home\"\n")
                );
                // The token was spent.
                refused_token(&mut helper, change_apply(&plan.token));

                // A change the file already holds answers as the CLI does,
                // with no token.
                let answer = helper.result(change(
                    &[("persona.mode", SettingValue::Text("fresh-home".into()))],
                    &[],
                ));
                assert_eq!(answer.1["data"]["written"], false, "{}", answer.1);
                assert_eq!(
                    answer,
                    volume.cli(&["config", "set", "persona.mode", "fresh-home"])
                );

                // A plan of a file that changed since is not applied.
                let plan = change_plan(
                    &mut helper,
                    change(&[("minimum_space_mb", SettingValue::Integer(2000))], &[]),
                );
                let changed = format!("{}# changed meanwhile\n", volume.text());
                std::fs::write(volume.config(), &changed).unwrap();
                let (exit, envelope) = helper.result(change_apply(&plan.token));
                assert_eq!(exit, 1, "{envelope}");
                assert_eq!(envelope["error"]["code"], "plan_stale", "{envelope}");
                assert_eq!(volume.text(), changed);

                // Any other request withdraws a plan.
                let plan = change_plan(
                    &mut helper,
                    change(&[("minimum_space_mb", SettingValue::Integer(2000))], &[]),
                );
                helper.result(Op::ConfigPath);
                refused_token(&mut helper, change_apply(&plan.token));
                assert_eq!(volume.text(), changed);

                // An invalid value is the CLI's error, the file untouched.
                let answer = helper.result(change(
                    &[("hidden_volume_root", SettingValue::Text("/mnt/a,b".into()))],
                    &[],
                ));
                assert_eq!(
                    answer,
                    volume.cli(&["config", "set", "hidden_volume_root", "/mnt/a,b"])
                );
                assert_eq!(answer.0, 3, "{}", answer.1);
                assert_eq!(volume.text(), changed);
                assert_eq!(helper.close(), 0);
            },
        );
    }
}
