// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::cli::helper::session::FrameWriter;
use nails_api::protocol::Token;

/// The test password named `name` in `tests/fixtures/passwords.txt`, read at
/// run time, so no password is a literal in the code.
fn fixture_password(name: &str) -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/passwords.txt");
    let text = std::fs::read_to_string(path).unwrap();
    let line = text
        .lines()
        .filter(|l| !l.starts_with('#'))
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '));
    line.unwrap_or_else(|| panic!("no password {name} in {path}"))
        .to_string()
}

/// A scratch configuration whose hidden root is a plain directory (no mount
/// point, so the attach gate refuses it).
fn scratch_config() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("hidden");
    std::fs::create_dir_all(&root).unwrap();
    let config = dir.path().join("nails.toml");
    std::fs::write(
        &config,
        format!(
            "hidden_volume_root = {:?}\nstate_file_path = {:?}\n",
            root.display().to_string(),
            root.join("state.json").display().to_string()
        ),
    )
    .unwrap();
    (dir, config)
}

fn events() -> EventOut {
    EventOut::for_test(FrameWriter::new(Box::new(std::io::sink())))
}

fn result(answer: Answer) -> (ExitStatus, serde_json::Value) {
    match answer {
        Answer::Result { exit, envelope } => (exit, envelope),
        Answer::Refused(error) => panic!("refused: {error:?}"),
    }
}

#[test]
fn the_config_operations_answer_with_the_config_envelopes() {
    let (_dir, config) = scratch_config();
    let env = RuntimeEnv::default();
    let mut engine = Engine::new(&env, Some(config.clone()));
    let (exit, path) = result(engine.run(Op::ConfigPath, events()));
    assert_eq!(exit, ExitStatus::Ok);
    assert_eq!(path["data"]["path"], config.display().to_string());
    assert_eq!(path["data"]["exists"], true);

    let (exit, valid) = result(engine.run(Op::ConfigValidate, events()));
    assert_eq!(exit, ExitStatus::Ok);
    assert_eq!(valid["data"]["valid"], true);

    let show = Op::ConfigShow(ConfigShowArgs {});
    let (exit, shown) = result(engine.run(show, events()));
    assert_eq!(exit, ExitStatus::Ok);
    assert_eq!(shown["command"], "config");
    assert_eq!(shown["data"]["exists"], true, "{shown}");
}

fn change(set: &[(&str, SettingValue)], unset: &[&str]) -> Op {
    use nails_api::protocol::SettingArg;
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

/// The helper runs from the build tree in these tests, which is no volume of
/// its own, so a configuration change is refused there as `config set`
/// refuses it, the file untouched and no plan held.
#[test]
fn a_configuration_change_off_the_engines_volume_is_refused_and_holds_no_plan() {
    let (_dir, config) = scratch_config();
    let before = std::fs::read_to_string(&config).unwrap();
    let env = RuntimeEnv::default();
    let mut engine = Engine::new(&env, Some(config.clone()));
    let op = change(
        &[("window.emergency", SettingValue::Text("poweroff".into()))],
        &["log_path"],
    );
    let (exit, envelope) = result(engine.run(op, events()));
    assert_eq!(exit, ExitStatus::PreflightRefused, "{envelope}");
    assert_eq!(envelope["command"], "config");
    assert_eq!(envelope["ok"], false);
    assert_eq!(envelope["error"]["code"], "config_off_volume", "{envelope}");
    assert!(!engine.has_plan());
    assert_eq!(std::fs::read_to_string(&config).unwrap(), before);
}

/// A key the file does not have and a value of another kind are refused as
/// the CLI refuses them, before the file or its volume is looked at.
#[test]
fn a_key_or_a_value_the_file_does_not_take_is_a_usage_error() {
    let (_dir, config) = scratch_config();
    let env = RuntimeEnv::default();
    let mut engine = Engine::new(&env, Some(config));
    for op in [
        change(
            &[("window.emergancy", SettingValue::Text("poweroff".into()))],
            &[],
        ),
        change(
            &[(
                "session_mounts.read_only",
                SettingValue::Text("2000".into()),
            )],
            &[],
        ),
        change(
            &[("session_mounts.read_only", SettingValue::Integer(1))],
            &[],
        ),
        change(
            &[("window.emergency", SettingValue::Text("reboot".into()))],
            &[],
        ),
        change(&[], &["bogus"]),
        change(&[("window.emergency", SettingValue::List(Vec::new()))], &[]),
    ] {
        let (exit, envelope) = result(engine.run(op.clone(), events()));
        assert_eq!(exit, ExitStatus::Usage, "{op:?}: {envelope}");
        assert_eq!(envelope["error"]["code"], "usage", "{op:?}");
        assert!(!engine.has_plan());
    }
    // No names at all is refused in the words `config set` has for none.
    let op = change(&[("window.emergency", SettingValue::List(Vec::new()))], &[]);
    let (_, envelope) = result(engine.run(op, events()));
    assert_eq!(
        envelope["error"]["message"],
        "`window.emergency` takes only `poweroff`, because a restart can leave the volume's keys \
         in memory"
    );
}

#[test]
fn a_configuration_apply_with_no_plan_is_refused() {
    let env = RuntimeEnv::default();
    let mut engine = Engine::new(&env, None);
    let apply = Op::ConfigEditApply(Token {
        token: "0".repeat(TOKEN_HEX_DIGITS),
    });
    match engine.run(apply, events()) {
        Answer::Refused(error) => assert_eq!(error.code, ErrorCode::BadToken),
        Answer::Result { envelope, .. } => panic!("an apply without a plan ran: {envelope}"),
    }
}

#[test]
fn an_apply_with_no_plan_is_refused() {
    let env = RuntimeEnv::default();
    let mut engine = Engine::new(&env, None);
    let apply = Op::KexecApply(Token {
        token: "0".repeat(TOKEN_HEX_DIGITS),
    });
    match engine.run(apply, events()) {
        Answer::Refused(error) => assert_eq!(error.code, ErrorCode::BadToken),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_passed_on_hello_is_refused() {
    let env = RuntimeEnv::default();
    let mut engine = Engine::new(&env, None);
    let hello = Op::Hello(super::super::session::our_hello());
    match engine.run(hello, events()) {
        Answer::Refused(error) => assert_eq!(error.code, ErrorCode::Handshake),
        other => panic!("{other:?}"),
    }
}

#[test]
fn tokens_are_fresh_lowercase_hex_of_the_protocol_length() {
    let first = random_token().unwrap();
    let second = random_token().unwrap();
    assert_ne!(first, second);
    for token in [&first, &second] {
        let op = Op::KexecApply(Token {
            token: token.clone(),
        });
        assert_eq!(nails_api::protocol::validate(&op), Ok(()), "{token}");
    }
}

/// A token applies only the plan of its own kind: an apply of another kind is
/// refused and spends the plan, so the right apply after it is refused too,
/// and the entry's question is never answered.
#[test]
fn a_token_applies_only_the_plan_of_its_kind_and_is_spent_either_way() {
    crate::cli::helper::kexec::tests::within(|| {
        let dir = tempfile::tempdir().unwrap();
        let env = RuntimeEnv::default();
        let mut engine = Engine::new(&env, None);
        let answered = dir.path().join("answer");
        let token = held(&mut engine, &answered);
        let other = Op::ConfigEditApply(Token {
            token: token.clone(),
        });
        match engine.run(other, events()) {
            Answer::Refused(error) => assert_eq!(error.code, ErrorCode::BadToken),
            answer => panic!("{answer:?}"),
        }
        assert!(!engine.has_plan(), "the other apply spent the plan");
        match engine.run(Op::KexecApply(Token { token }), events()) {
            Answer::Refused(error) => assert_eq!(error.code, ErrorCode::BadToken),
            answer => panic!("{answer:?}"),
        }
        assert_ne!(
            std::fs::read_to_string(&answered).unwrap_or_default(),
            "yes",
            "a spent token answered the question"
        );
    });
}

/// A handler that printed no envelope answers as a failure of its command,
/// never with an empty result.
#[test]
fn a_handler_without_an_envelope_answers_as_a_failure() {
    let (exit, envelope) = result(captured("verify", || ExitStatus::Ok));
    assert_eq!(exit, ExitStatus::Failed);
    assert_eq!(envelope["command"], "verify");
    assert_eq!(envelope["ok"], false);
}

#[test]
fn a_helper_pkexec_started_refuses_every_kexec_operation() {
    let env = RuntimeEnv {
        pkexec_uid: Some("1000".to_string()),
        ..RuntimeEnv::default()
    };
    let mut engine = Engine::new(&env, None);
    for op in [
        Op::KexecPlan(nails_api::protocol::KexecArgs::default()),
        Op::KexecCancel,
        Op::KexecStatus,
        Op::KexecClone(nails_api::protocol::KexecCloneArgs {
            with: Vec::new(),
            password: fixture_password("short"),
        }),
        Op::KexecSwapCheck,
    ] {
        let (exit, envelope) = result(engine.run(op, events()));
        assert_eq!(exit, ExitStatus::Unsupported, "{envelope}");
        assert_eq!(envelope["ok"], false, "{envelope}");
    }
}

/// The helper's own reading decides, whatever the window offers.
#[test]
fn a_helper_in_a_hidden_session_refuses_every_operation_of_the_decoy() {
    let env = RuntimeEnv::default();
    let mut engine = Engine::new(&env, None);
    engine.session = kexec_session::tests::Fake::new(true, &[]);
    for op in [
        Op::KexecPlan(nails_api::protocol::KexecArgs::default()),
        Op::KexecCancel,
        Op::KexecClone(nails_api::protocol::KexecCloneArgs {
            with: Vec::new(),
            password: fixture_password("short"),
        }),
    ] {
        let (exit, envelope) = result(engine.run(op, events()));
        assert_eq!(exit, ExitStatus::Unsupported, "{envelope}");
        let why = envelope["error"]["message"].as_str().unwrap_or_default();
        assert!(why.contains("only from the decoy"), "{envelope}");
    }
}

#[test]
fn a_program_that_is_not_roots_alone_refuses_the_entry() {
    // The test binary is no file that root alone may write.
    let env = RuntimeEnv::default();
    let mut engine = Engine::new(&env, None);
    let op = Op::KexecPlan(nails_api::protocol::KexecArgs::default());
    let (exit, envelope) = result(engine.run(op, events()));
    assert_eq!(exit, ExitStatus::Failed, "{envelope}");
    assert_eq!(envelope["ok"], false, "{envelope}");
}

#[test]
fn a_kexec_run_passes_on_exit_code_zero_alone() {
    let data = |code| nails_api::protocol::KexecRunData {
        lines: vec!["handed over (ok)".to_string()],
        code,
    };
    for code in [Some(1), Some(2), None] {
        let (exit, envelope) = result(kexec_answer(KEXEC_APPLY, data(code)));
        assert_eq!(exit, ExitStatus::Failed, "{code:?}");
        assert_eq!(envelope["ok"], false);
    }
    let (exit, envelope) = result(kexec_answer(KEXEC_APPLY, data(Some(0))));
    assert_eq!(exit, ExitStatus::Ok);
    assert_eq!(envelope["ok"], true);
}

/// A plan held as the engine holds it: its token applies it once, and
/// anything else withdraws it, which the program reads as no answer.
fn held(engine: &mut Engine<'_>, answered: &std::path::Path) -> String {
    let script = format!(
        "echo \"$Q\"; read a; printf '%s' \"$a\" > {}; [ \"$a\" = yes ]",
        answered.display()
    );
    let mut command = std::process::Command::new("sh");
    command.arg("-c").arg(script).env("Q", kexec::QUESTION);
    let Ok(kexec::Planned::Asked(asked)) = kexec::plan(command, &mut events(), None) else {
        panic!("no question");
    };
    let data = asked.data(String::new());
    let (_, envelope) = result(
        engine.hold(KEXEC_PLAN, Planned::Kexec(asked), move |token| {
            nails_api::protocol::KexecPlanData { token, ..data }
        }),
    );
    envelope["data"]["token"].as_str().unwrap().to_string()
}

#[test]
fn the_kexec_apply_answers_yes_only_with_its_plans_token() {
    crate::cli::helper::kexec::tests::within(|| {
        let dir = tempfile::tempdir().unwrap();
        let env = RuntimeEnv::default();
        let mut engine = Engine::new(&env, None);

        let answered = dir.path().join("first");
        let token = held(&mut engine, &answered);
        let (exit, _) = result(engine.run(Op::KexecApply(Token { token }), events()));
        assert_eq!(exit, ExitStatus::Ok);
        assert_eq!(std::fs::read_to_string(&answered).unwrap(), "yes");

        let answered = dir.path().join("second");
        held(&mut engine, &answered);
        let wrong = Token {
            token: "0".repeat(TOKEN_HEX_DIGITS),
        };
        assert!(matches!(
            engine.run(Op::KexecApply(wrong), events()),
            Answer::Refused(_)
        ));
        assert!(!engine.has_plan());
        assert_eq!(
            std::fs::read_to_string(&answered).unwrap(),
            "",
            "a wrong token answered"
        );
    });
}

/// A verb the window has no answer for finds its input closed: it refuses in
/// its own words instead of waiting for ever.
#[test]
fn a_verb_that_asks_all_the_same_reads_no_answer_and_ends() {
    let answer = kexec::tests::within(|| {
        let shell = crate::cli::trust::Trusted::unjudged(Path::new("/bin/sh"));
        let script = "printf 'Go on? [Y/n] '; read a || { echo 'no answer (asked)'; exit 1; }";
        let args = ["-c".to_string(), script.to_string()];
        kexec_run(KEXEC_STATUS, shell, &args, events())
    });
    let (exit, envelope) = result(answer);
    assert_eq!(exit, ExitStatus::Failed);
    assert_eq!(envelope["data"]["code"], 1);
    assert_eq!(
        envelope["data"]["lines"][0],
        "Go on? [Y/n] no answer (asked)"
    );
}

/// Closing the window in the middle of a scan ends the helper on the decoy,
/// so that nothing keeps the volume in use. In a hidden session the helper
/// stays for an Emergency that waits on its pipe. Each case runs in a child,
/// since the helper's end is the end of its process.
#[test]
fn a_scan_ends_with_the_window_on_the_decoy_alone() {
    const CASE: &str = "NAILS_HELPER_SCAN_CASE";
    const NAME: &str = "cli::helper::ops::tests::a_scan_ends_with_the_window_on_the_decoy_alone";
    if let Ok(case) = std::env::var(CASE) {
        scan_without_a_window(&case);
        return;
    }
    for (case, stays) in [
        ("decoy verify", false),
        ("decoy closed during verify", false),
        ("decoy closed later", false),
        ("session verify", true),
        ("session closed during verify", true),
        ("session closed later", true),
    ] {
        // An ended helper removes no scratch folder: this one holds them.
        let scratch = tempfile::tempdir().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .env("TMPDIR", scratch.path())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(CASE, case)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{case}: {output:?}");
        assert!(said.contains("the scan starts"), "{case}: {said}");
        assert_eq!(said.contains("the helper stayed"), stays, "{case}: {said}");
    }
}

/// The child's part: a scan whose window is gone before it starts, or goes
/// while it runs.
fn scan_without_a_window(case: &str) {
    let (_dir, config) = scratch_config();
    let image = tempfile::tempdir().unwrap();
    std::fs::create_dir(image.path().join("etc")).unwrap();
    let env = RuntimeEnv::default();
    let (ours, window) = std::os::unix::net::UnixStream::pair().unwrap();
    let mut engine = Engine::new(&env, Some(config.clone())).watching(ours.into());
    engine.session = kexec_session::tests::Fake::new(case.starts_with("session"), &[]);
    let limit = std::time::Duration::from_secs(if engine.session.in_session() { 1 } else { 30 });
    println!("\nthe scan starts");
    if case.ends_with("verify") {
        if case.contains("during") {
            close_during_verify(config, window, limit);
        } else {
            drop(window);
        }
        let args = nails_api::protocol::VerifyArgs {
            offline: true,
            root: Some(image.path().display().to_string()),
            ..Default::default()
        };
        let (_, envelope) = result(engine.run(Op::Verify(args), events()));
        assert_eq!(envelope["command"], "verify", "{envelope}");
    } else {
        let _watch = engine.end_with_the_window();
        drop(window);
        std::thread::sleep(limit);
    }
    println!("\nthe helper stayed");
}

/// Close `window` while the scan runs. The configuration becomes a FIFO, which
/// opens for writing only once the scan reads it. The scan then waits in that
/// read until `limit` after the window is gone.
fn close_during_verify(
    config: PathBuf,
    window: std::os::unix::net::UnixStream,
    limit: std::time::Duration,
) {
    let contents = std::fs::read(&config).unwrap();
    std::fs::remove_file(&config).unwrap();
    nix::unistd::mkfifo(&config, nix::sys::stat::Mode::S_IRWXU).unwrap();
    std::thread::spawn(move || {
        let mut fifo = std::fs::OpenOptions::new()
            .write(true)
            .open(&config)
            .unwrap();
        drop(window);
        std::thread::sleep(limit);
        std::io::Write::write_all(&mut fifo, &contents).unwrap();
    });
}
