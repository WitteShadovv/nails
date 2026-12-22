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
fn status_answers_with_the_status_envelope() {
    let (_dir, config) = scratch_config();
    let env = RuntimeEnv::default();
    let mut engine = Engine::new(&env, Some(config));
    let (exit, envelope) = result(engine.run(Op::Status, events()));
    assert_eq!(envelope["command"], "status");
    assert_eq!(envelope["schema_version"], nails_api::SCHEMA_VERSION);
    // The exit follows the posture, as `nails status` exits.
    assert_eq!(envelope["ok"], exit == ExitStatus::Ok, "{envelope}");
}

#[test]
fn a_configuration_that_cannot_be_loaded_answers_as_the_cli_does() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("absent.toml");
    let env = RuntimeEnv::default();
    let mut engine = Engine::new(&env, Some(missing));
    for (op, command) in [
        (Op::Status, "status"),
        (
            Op::DiscardPlan(DiscardPlanArgs {
                target: "/home".to_string(),
                allow_decoy_storage: false,
            }),
            "discard",
        ),
        (Op::Check(CheckArgs::default()), "check"),
    ] {
        let (exit, envelope) = result(engine.run(op, events()));
        assert_eq!(exit, ExitStatus::Config, "{envelope}");
        assert_eq!(envelope["command"], command);
        assert_eq!(envelope["ok"], false);
        assert_eq!(envelope["error"]["code"], "config");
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

    let show = Op::ConfigShow(ConfigShowArgs {
        nixos_flake: Some("/srv/cfg#host".to_string()),
    });
    let (exit, shown) = result(engine.run(show, events()));
    assert_eq!(exit, ExitStatus::Ok);
    assert_eq!(shown["command"], "config");
    assert!(
        shown["data"].to_string().contains("/srv/cfg#host"),
        "{shown}"
    );
}

#[test]
fn a_discard_on_a_root_the_gate_refuses_takes_no_lock_and_no_token() {
    let (_dir, config) = scratch_config();
    let env = RuntimeEnv::default();
    let mut engine = Engine::new(&env, Some(config));
    let plan = Op::DiscardPlan(DiscardPlanArgs {
        target: "/home".to_string(),
        allow_decoy_storage: false,
    });
    let (exit, envelope) = result(engine.run(plan, events()));
    assert_eq!(exit, ExitStatus::PreflightRefused, "{envelope}");
    assert_eq!(envelope["ok"], false);
    assert!(engine.pending.is_none());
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
        &[("persona.mode", SettingValue::Text("fresh-home".into()))],
        &["nixos_flake"],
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
            &[("persona.mod", SettingValue::Text("fresh-home".into()))],
            &[],
        ),
        change(
            &[("minimum_space_mb", SettingValue::Text("2000".into()))],
            &[],
        ),
        change(&[("show_opsec_reminders", SettingValue::Integer(1))], &[]),
        change(
            &[("persona.mode", SettingValue::Text("separate-user".into()))],
            &[],
        ),
        change(&[], &["bogus"]),
        change(
            &[("persona.mask_inherited", SettingValue::List(Vec::new()))],
            &[],
        ),
    ] {
        let (exit, envelope) = result(engine.run(op.clone(), events()));
        assert_eq!(exit, ExitStatus::Usage, "{op:?}: {envelope}");
        assert_eq!(envelope["error"]["code"], "usage", "{op:?}");
        assert!(!engine.has_plan());
    }
    // No names at all is refused in the words `config set` has for none.
    let op = change(
        &[("persona.mask_inherited", SettingValue::List(Vec::new()))],
        &[],
    );
    let (_, envelope) = result(engine.run(op, events()));
    assert_eq!(
        envelope["error"]["message"],
        "`persona.mask_inherited` takes one or more entry names, or `*` for all"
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
    let apply = Op::DiscardApply(Token {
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
        let op = Op::DiscardApply(Token {
            token: token.clone(),
        });
        assert_eq!(nails_api::protocol::validate(&op), Ok(()), "{token}");
    }
}

/// A token applies only the plan of its own kind: an apply of another kind is
/// refused and spends the plan, so the right apply after it is refused too.
#[test]
fn a_token_applies_only_the_plan_of_its_kind_and_is_spent_either_way() {
    let env = RuntimeEnv::default();
    let mut engine = Engine::new(&env, None);
    let token = "0".repeat(TOKEN_HEX_DIGITS);
    let plan_init = |engine: &mut Engine<'_>| {
        engine.pending = Some(Pending {
            token: token.clone(),
            planned: Planned::Init(crate::cli::args::InitArgs {
                path: PathBuf::from("/nonexistent/volume"),
                allow_decoy_storage: false,
                hardware_config: None,
                no_hardware_config: true,
            }),
        });
    };
    let tokened = Token {
        token: token.clone(),
    };
    for other in [
        Op::DiscardApply(tokened.clone()),
        Op::ActivateApply(tokened.clone()),
        Op::DeactivateApply(tokened.clone()),
    ] {
        plan_init(&mut engine);
        match engine.run(other.clone(), events()) {
            Answer::Refused(error) => assert_eq!(error.code, ErrorCode::BadToken, "{other:?}"),
            answer => panic!("{other:?}: {answer:?}"),
        }
        assert!(engine.pending.is_none(), "{other:?} spent the plan");
        match engine.run(Op::InitApply(tokened.clone()), events()) {
            Answer::Refused(error) => assert_eq!(error.code, ErrorCode::BadToken),
            answer => panic!("{answer:?}"),
        }
    }
    // Its own apply runs it: here init's, which finds no such volume.
    plan_init(&mut engine);
    let (exit, envelope) = result(engine.run(Op::InitApply(tokened), events()));
    assert_eq!(envelope["command"], "init", "{envelope}");
    assert_eq!(envelope["ok"], false, "{envelope}");
    assert_ne!(exit, ExitStatus::Ok, "{envelope}");
}

/// A handler that printed no envelope answers as a failure of its command,
/// never with an empty result.
#[test]
fn a_handler_without_an_envelope_answers_as_a_failure() {
    let (exit, envelope) = result(captured("recover", || ExitStatus::Ok));
    assert_eq!(exit, ExitStatus::Failed);
    assert_eq!(envelope["command"], "recover");
    assert_eq!(envelope["ok"], false);
}

/// A discard that cannot be planned answers as `nails discard` reports it:
/// in the hidden session `invalid_state` with exit 6, otherwise exit 1.
#[test]
fn a_discard_plan_that_cannot_be_made_answers_as_the_cli_does() {
    let (exit, envelope) = result(discard_failure(&NailsError::InvalidState(
        "discard is refused inside the hidden root".to_string(),
    )));
    assert_eq!(exit, ExitStatus::InvalidState);
    assert_eq!(envelope["command"], "discard");
    assert_eq!(envelope["error"]["code"], "discard");
    let (exit, _) = result(discard_failure(&NailsError::io(
        "/mnt/data/root/upper/home",
        std::io::Error::other("read-only"),
    )));
    assert_eq!(exit, ExitStatus::Failed);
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
        Op::KexecInit(nails_api::protocol::KexecInitArgs {
            source: "/etc/nixos#hidden".to_string(),
        }),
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

#[test]
fn without_a_program_of_roots_beside_the_engine_the_entry_refuses() {
    // The test binary's directory holds no nails-kexec owned by root.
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
