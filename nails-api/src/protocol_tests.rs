// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

fn decode(line: &str) -> Result<Request, DecodeError> {
    decode_request(line.as_bytes())
}

fn code(line: &str) -> ErrorCode {
    decode(line).expect_err(line).error.code
}

fn token() -> String {
    "0123456789abcdef".repeat(2)
}

/// Every operation a window can send survives the trip through its own line.
#[test]
fn every_operation_round_trips_through_its_line() {
    let ops = [
        Op::Hello(Hello {
            protocol: PROTOCOL_VERSION,
            engine: "0.3.0-rc.3".to_string(),
        }),
        Op::Status,
        Op::Check(CheckArgs {
            overlay_only: false,
            nixos_flake: Some("/mnt/data/nixos#host".to_string()),
            allow_persistent_decoy: true,
            allow_decoy_storage: true,
            allow_discards: true,
        }),
        Op::ConfigPath,
        Op::ConfigShow(ConfigShowArgs {
            nixos_flake: Some("/srv/cfg#host".to_string()),
        }),
        Op::ConfigValidate,
        Op::DiscardPlan(DiscardPlanArgs {
            target: "/home".to_string(),
            allow_decoy_storage: true,
        }),
        Op::DiscardApply(Token { token: token() }),
        Op::ActivatePlan(ActivateArgs {
            overlay_only: true,
            nixos_flake: None,
            allow_persistent_decoy: true,
            allow_decoy_storage: true,
            allow_discards: true,
        }),
        Op::ActivateApply(Token { token: token() }),
        Op::DeactivatePlan(DeactivateArgs { poweroff: true }),
        Op::DeactivateApply(Token { token: token() }),
        Op::Emergency(EmergencyArgs {
            poweroff: false,
            reboot: true,
        }),
        Op::Recover,
        Op::Verify(VerifyArgs {
            deep: true,
            offline: true,
            root: Some("/mnt/decoy".to_string()),
            examiner: true,
            disk: Some("/dev/sdb".to_string()),
        }),
        Op::RehearseStatus,
        Op::RehearsePlant(RehearsePlantArgs {
            user: Some("alice".to_string()),
        }),
        Op::RehearseScan(RehearseScanArgs {
            devices: Vec::new(),
            offline: true,
            images: vec!["/srv/decoy.raw".to_string()],
            token_file: Some("/mnt/data/token".to_string()),
            allow_same_boot: true,
            max_bytes: Some(1 << 30),
        }),
        Op::RehearseReset,
        Op::InitPlan(InitArgs {
            path: "/mnt/data".to_string(),
            allow_decoy_storage: true,
            hardware_config: Some("/etc/nixos/hardware-configuration.nix".to_string()),
            no_hardware_config: false,
        }),
        Op::InitApply(Token { token: token() }),
        Op::ConfigEditPlan(ConfigEditArgs {
            set: vec![
                SettingArg {
                    key: "persona.mode".to_string(),
                    value: SettingValue::Text("fresh-home".to_string()),
                },
                SettingArg {
                    key: "minimum_space_mb".to_string(),
                    value: SettingValue::Integer(2000),
                },
                SettingArg {
                    key: "show_opsec_reminders".to_string(),
                    value: SettingValue::Bool(false),
                },
                SettingArg {
                    key: "persona.mask_inherited".to_string(),
                    value: SettingValue::List(vec!["dropbox".to_string(), "*".to_string()]),
                },
            ],
            unset: vec!["nixos_flake".to_string()],
        }),
        Op::ConfigEditApply(Token { token: token() }),
        Op::KexecPlan(KexecArgs::default()),
        Op::KexecPlan(KexecArgs {
            kernel: Some("6.12.30".to_string()),
        }),
        Op::KexecApply(Token { token: token() }),
        Op::KexecCancel,
        Op::KexecInit(KexecInitArgs {
            source: "/etc/nixos#hidden".to_string(),
        }),
        Op::KexecStatus,
        Op::KexecClone(KexecCloneArgs {
            with: vec!["/opt".to_string()],
            password: "correct horse".to_string(), // pragma: allowlist secret
        }),
        Op::KexecSwapCheck,
        Op::SessionStatus,
        Op::SessionEnd,
        Op::SessionMedia,
        Op::SessionUnfence(UnfenceArgs {
            identity: "8:16:42".to_string(),
        }),
    ];
    for (id, op) in ops.into_iter().enumerate() {
        let request = Request {
            v: PROTOCOL_VERSION,
            id: id as u64,
            op,
        };
        let line = request.to_line();
        assert!(!line.contains('\n'), "{line}");
        assert_eq!(decode(&line).as_ref(), Ok(&request), "{line}");
        assert_eq!(request.op.name(), op_name_on_the_wire(&line), "{line}");
    }
}

/// The name an operation goes by in `line`: the string itself, or the one key
/// of its object.
fn op_name_on_the_wire(line: &str) -> String {
    let value: serde_json::Value = serde_json::from_str(line).unwrap();
    match &value["op"] {
        serde_json::Value::String(name) => name.clone(),
        serde_json::Value::Object(map) => {
            assert_eq!(map.len(), 1);
            map.keys().next().unwrap().clone()
        }
        other => panic!("op is {other}"),
    }
}

#[test]
fn the_wire_shapes_are_the_documented_ones() {
    let status = decode(r#"{"v":2,"id":7,"op":"status"}"#).unwrap();
    assert_eq!(status.id, 7);
    assert_eq!(status.op, Op::Status);
    let check = decode(r#"{"v":2,"id":8,"op":{"check":{}}}"#).unwrap();
    assert_eq!(check.op, Op::Check(CheckArgs::default()));
    let plan = decode(r#"{"v":2,"id":9,"op":{"discard_plan":{"target":"/home"}}}"#).unwrap();
    assert_eq!(
        plan.op,
        Op::DiscardPlan(DiscardPlanArgs {
            target: "/home".to_string(),
            allow_decoy_storage: false,
        })
    );
    let edit = decode(
        r#"{"v":2,"id":10,"op":{"config_edit_plan":{"set":[{"key":"sleep_policy.mode","value":"block"},{"key":"backend_watch.poll_interval_secs","value":3}]}}}"#,
    )
    .unwrap();
    assert_eq!(
        edit.op,
        Op::ConfigEditPlan(ConfigEditArgs {
            set: vec![
                SettingArg {
                    key: "sleep_policy.mode".to_string(),
                    value: SettingValue::Text("block".to_string()),
                },
                SettingArg {
                    key: "backend_watch.poll_interval_secs".to_string(),
                    value: SettingValue::Integer(3),
                },
            ],
            unset: Vec::new(),
        })
    );
}

#[test]
fn a_line_longer_than_the_limit_is_refused_before_it_is_parsed() {
    let padding = " ".repeat(MAX_LINE_BYTES);
    let line = format!(r#"{{"v":2,"id":1,"op":"status"}}{padding}"#);
    assert_eq!(code(&line), ErrorCode::TooLong);
    // At the limit exactly, trailing blanks are still one request.
    let request = r#"{"v":2,"id":1,"op":"status"}"#;
    let fits = format!("{request}{}", " ".repeat(MAX_LINE_BYTES - request.len()));
    assert_eq!(fits.len(), MAX_LINE_BYTES);
    assert!(decode(&fits).is_ok());
}

/// The limit the changelog and the docs state: 16 KiB, a line of exactly that
/// many bytes read, one byte more refused before it is parsed.
#[test]
fn the_line_limit_is_sixteen_kib() {
    assert_eq!(MAX_LINE_BYTES, 16_384);
    let request = r#"{"v":2,"id":1,"op":"status"}"#;
    let at_the_limit = format!("{request}{}", " ".repeat(16_384 - request.len()));
    assert!(decode(&at_the_limit).is_ok());
    assert_eq!(code(&format!("{at_the_limit} ")), ErrorCode::TooLong);
}

#[test]
fn a_newline_inside_the_line_is_refused() {
    assert_eq!(
        code("{\"v\":1,\n\"id\":1,\"op\":\"status\"}"),
        ErrorCode::Malformed
    );
}

#[test]
fn anything_but_exactly_a_request_is_malformed() {
    for line in [
        "",
        "not json",
        "[]",
        "null",
        r#"{"v":2,"id":1}"#,
        r#"{"v":2,"op":"status"}"#,
        r#"{"id":1,"op":"status"}"#,
        r#"{"v":2,"id":1,"op":"status","extra":true}"#,
        r#"{"v":2,"id":1,"op":"reboot"}"#,
        r#"{"v":2,"id":1,"op":{"check":{"force":true}}}"#,
        r#"{"v":2,"id":1,"op":{"check":{},"status":null}}"#,
        r#"{"v":2,"id":1,"id":2,"op":"status"}"#,
        r#"{"v":2,"id":1,"op":{"discard_plan":{"target":"/a","target":"/b"}}}"#,
        r#"{"v":2,"id":1,"op":{"discard_plan":{}}}"#,
        r#"{"v":2,"id":-1,"op":"status"}"#,
        r#"{"v":2,"id":1.5,"op":"status"}"#,
        r#"{"v":"1","id":1,"op":"status"}"#,
        r#"{"v":2,"id":1,"op":{"check":{"overlay_only":"yes"}}}"#,
        r#"{"v":2,"id":1,"op":{"hello":{"protocol":1}}}"#,
        r#"{"v":2,"id":1,"op":"status"} {"v":2,"id":2,"op":"status"}"#,
        // A configuration value of no type a key takes, or a change of
        // another shape.
        r#"{"v":2,"id":1,"op":{"config_edit_plan":{"set":[{"key":"minimum_space_mb","value":1.5}]}}}"#,
        r#"{"v":2,"id":1,"op":{"config_edit_plan":{"set":[{"key":"minimum_space_mb","value":-1}]}}}"#,
        r#"{"v":2,"id":1,"op":{"config_edit_plan":{"set":[{"key":"nixos_flake","value":null}]}}}"#,
        r#"{"v":2,"id":1,"op":{"config_edit_plan":{"set":[{"key":"persona","value":{"mode":"x"}}]}}}"#,
        r#"{"v":2,"id":1,"op":{"config_edit_plan":{"set":[{"key":"persona.mask_inherited","value":[1]}]}}}"#,
        r#"{"v":2,"id":1,"op":{"config_edit_plan":{"set":[{"key":"persona.mode"}]}}}"#,
        r#"{"v":2,"id":1,"op":{"config_edit_plan":{"set":[{"key":"a","value":true,"why":1}]}}}"#,
        r#"{"v":2,"id":1,"op":{"config_edit_plan":{"set":{"persona.mode":"fresh-home"}}}}"#,
        r#"{"v":2,"id":1,"op":{"config_edit_plan":{"unset":"nixos_flake"}}}"#,
        r#"{"v":2,"id":1,"op":{"config_edit_plan":{"unset":[],"unset":["a"]}}}"#,
        r#"{"v":2,"id":1,"op":{"config_edit_plan":{"path":"/etc/nails.toml"}}}"#,
    ] {
        assert_eq!(code(line), ErrorCode::Malformed, "{line}");
        assert_eq!(decode(line).unwrap_err().id, None, "{line}");
    }
}

#[test]
fn a_request_of_another_protocol_version_is_refused_with_its_id() {
    let error = decode(r#"{"v":1,"id":5,"op":"status"}"#).unwrap_err();
    assert_eq!(error.id, Some(5));
    assert_eq!(error.error.code, ErrorCode::UnsupportedVersion);
}

#[test]
fn arguments_of_the_wrong_shape_are_refused_with_the_id() {
    let token_of =
        |token: &str| format!(r#"{{"v":2,"id":3,"op":{{"discard_apply":{{"token":"{token}"}}}}}}"#);
    let lines = [
        r#"{"v":2,"id":3,"op":{"discard_plan":{"target":"home"}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"discard_plan":{"target":""}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"discard_plan":{"target":"/home\u0000x"}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"check":{"nixos_flake":""}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"config_show":{"nixos_flake":"a\nb"}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"hello":{"protocol":1,"engine":""}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"hello":{"protocol":1,"engine":"0.3 rc"}}}"#.to_string(),
        format!(
            r#"{{"v":2,"id":3,"op":{{"hello":{{"protocol":1,"engine":"{}"}}}}}}"#,
            "9".repeat(MAX_ENGINE_BYTES + 1)
        ),
        token_of(&token()[1..]),
        token_of(&format!("{}0", token())),
        token_of(&token().to_uppercase()),
        token_of(&format!("{}g", &token()[1..])),
        // What the CLI refuses together, or one option without the one it
        // needs.
        r#"{"v":2,"id":3,"op":{"check":{"overlay_only":true,"nixos_flake":"/f#h"}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"activate_plan":{"overlay_only":true,"nixos_flake":"/f#h"}}}"#
            .to_string(),
        r#"{"v":2,"id":3,"op":{"activate_plan":{"nixos_flake":""}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"emergency":{"poweroff":true,"reboot":true}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"verify":{"offline":true}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"verify":{"root":"/mnt"}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"verify":{"offline":true,"root":"mnt"}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"verify":{"examiner":true}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"verify":{"offline":true,"root":"/m","disk":"/dev/sdb"}}}"#
            .to_string(),
        r#"{"v":2,"id":3,"op":{"rehearse_plant":{"user":""}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"rehearse_plant":{"user":"../root"}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"rehearse_plant":{"user":"a\u0007"}}}"#.to_string(),
        format!(
            r#"{{"v":2,"id":3,"op":{{"rehearse_plant":{{"user":"{}"}}}}}}"#,
            "a".repeat(MAX_USER_BYTES + 1)
        ),
        r#"{"v":2,"id":3,"op":{"rehearse_scan":{"devices":["/dev/sda"],"offline":true,"images":["/i"]}}}"#
            .to_string(),
        r#"{"v":2,"id":3,"op":{"rehearse_scan":{"offline":true}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"rehearse_scan":{"images":["/i"]}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"rehearse_scan":{"token_file":"/t"}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"rehearse_scan":{"devices":["sda"]}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"rehearse_scan":{"offline":true,"images":["i.raw"]}}}"#
            .to_string(),
        r#"{"v":2,"id":3,"op":{"init_plan":{"path":"data"}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"init_plan":{"path":"/d","hardware_config":"hw.nix"}}}"#
            .to_string(),
        r#"{"v":2,"id":3,"op":{"init_plan":{"path":"/d","hardware_config":"/h","no_hardware_config":true}}}"#
            .to_string(),
        token_of("x").replace("discard_apply", "activate_apply"),
        token_of("x").replace("discard_apply", "deactivate_apply"),
        token_of("x").replace("discard_apply", "init_apply"),
        token_of("x").replace("discard_apply", "config_edit_apply"),
        // A configuration change that names no key, one twice, or a key or a
        // value of no shape a setting has.
        r#"{"v":2,"id":3,"op":{"config_edit_plan":{}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"config_edit_plan":{"set":[],"unset":[]}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"config_edit_plan":{"set":[{"key":"persona.mode","value":"x"}],"unset":["persona.mode"]}}}"#
            .to_string(),
        r#"{"v":2,"id":3,"op":{"config_edit_plan":{"unset":["a","a"]}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"config_edit_plan":{"unset":["Persona.mode"]}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"config_edit_plan":{"unset":["a.b.c"]}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"config_edit_plan":{"unset":[".mode"]}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"config_edit_plan":{"unset":[""]}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"config_edit_plan":{"unset":["a b"]}}}"#.to_string(),
        format!(
            r#"{{"v":2,"id":3,"op":{{"config_edit_plan":{{"unset":["{}"]}}}}}}"#,
            "a".repeat(MAX_KEY_BYTES + 1)
        ),
        format!(
            r#"{{"v":2,"id":3,"op":{{"config_edit_plan":{{"unset":[{}]}}}}}}"#,
            (0..=MAX_SETTINGS)
                .map(|n| format!("\"k{n}\""))
                .collect::<Vec<_>>()
                .join(",")
        ),
        r#"{"v":2,"id":3,"op":{"config_edit_plan":{"set":[{"key":"nixos_flake","value":"/a\nb"}]}}}"#
            .to_string(),
        format!(
            r#"{{"v":2,"id":3,"op":{{"config_edit_plan":{{"set":[{{"key":"nixos_flake","value":"{}"}}]}}}}}}"#,
            "a".repeat(MAX_SETTING_BYTES + 1)
        ),
        format!(
            r#"{{"v":2,"id":3,"op":{{"config_edit_plan":{{"set":[{{"key":"persona.mask_inherited","value":[{}]}}]}}}}}}"#,
            vec!["\"x\""; MAX_LIST_ENTRIES + 1].join(",")
        ),
        r#"{"v":2,"id":3,"op":{"config_edit_plan":{"set":[{"key":"persona.mask_inherited","value":["a\u0000"]}]}}}"#
            .to_string(),
    ];
    for line in &lines {
        let error = decode(line).expect_err(line);
        assert_eq!(error.id, Some(3), "{line}");
        assert_eq!(error.error.code, ErrorCode::InvalidArgument, "{line}");
    }
    let longest = "9".repeat(MAX_ENGINE_BYTES);
    assert!(valid_engine(&longest).is_ok());
}

/// The shapes the CLI accepts are accepted: an option with the one it needs,
/// a longest account name, and every apply's token.
#[test]
fn arguments_of_the_right_shape_are_accepted() {
    for line in [
        r#"{"v":2,"id":3,"op":{"activate_plan":{}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"activate_plan":{"nixos_flake":"/f#h"}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"deactivate_plan":{}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"emergency":{}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"emergency":{"poweroff":true}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"verify":{}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"verify":{"deep":true}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"verify":{"offline":true,"root":"/m","examiner":true}}}"#
            .to_string(),
        r#"{"v":2,"id":3,"op":{"rehearse_plant":{}}}"#.to_string(),
        format!(
            r#"{{"v":2,"id":3,"op":{{"rehearse_plant":{{"user":"{}"}}}}}}"#,
            "a".repeat(MAX_USER_BYTES)
        ),
        r#"{"v":2,"id":3,"op":{"rehearse_scan":{}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"rehearse_scan":{"devices":["/dev/sda","/dev/sdb"]}}}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"init_plan":{"path":"/mnt/data","no_hardware_config":true}}}"#
            .to_string(),
        r#"{"v":2,"id":3,"op":"recover"}"#.to_string(),
        r#"{"v":2,"id":3,"op":"rehearse_status"}"#.to_string(),
        r#"{"v":2,"id":3,"op":"rehearse_reset"}"#.to_string(),
        r#"{"v":2,"id":3,"op":{"config_edit_plan":{"unset":["nixos_flake","persona.mode"]}}}"#
            .to_string(),
        r#"{"v":2,"id":3,"op":{"config_edit_plan":{"set":[{"key":"persona.mask_inherited","value":[]}]}}}"#
            .to_string(),
        format!(
            r#"{{"v":2,"id":3,"op":{{"config_edit_plan":{{"set":[{{"key":"{}","value":"{}"}}]}}}}}}"#,
            "a".repeat(MAX_KEY_BYTES),
            "b".repeat(MAX_SETTING_BYTES)
        ),
        // Which keys exist, and what each takes, is the engine's to judge.
        r#"{"v":2,"id":3,"op":{"config_edit_plan":{"set":[{"key":"bogus","value":1}]}}}"#
            .to_string(),
    ] {
        assert!(decode(&line).is_ok(), "{line}");
    }
}

/// Exactly the apply halves carry a token.
#[test]
fn only_an_apply_carries_a_token() {
    let token = Token { token: token() };
    for op in [
        Op::DiscardApply(token.clone()),
        Op::ActivateApply(token.clone()),
        Op::DeactivateApply(token.clone()),
        Op::InitApply(token.clone()),
        Op::ConfigEditApply(token.clone()),
        Op::KexecApply(token.clone()),
    ] {
        assert_eq!(op.apply_token(), Some(token.token.as_str()), "{op:?}");
    }
    for op in [
        Op::Status,
        Op::Recover,
        Op::DeactivatePlan(DeactivateArgs::default()),
        Op::Emergency(EmergencyArgs::default()),
        Op::KexecPlan(KexecArgs::default()),
        Op::KexecCancel,
        Op::KexecInit(KexecInitArgs {
            source: "/etc/nixos#a".to_string(),
        }),
        Op::KexecStatus,
        Op::SessionStatus,
        Op::SessionEnd,
        Op::SessionMedia,
        Op::SessionUnfence(UnfenceArgs {
            identity: "8:16:42".to_string(),
        }),
    ] {
        assert_eq!(op.apply_token(), None, "{op:?}");
    }
}

#[test]
fn every_frame_round_trips_and_names_its_kind() {
    let frames = [
        (
            Frame::Hello(Hello {
                protocol: PROTOCOL_VERSION,
                engine: "0.3.0".to_string(),
            }),
            "hello",
        ),
        (
            Frame::Event {
                id: 1,
                event: Event::Finished { success: true },
            },
            "event",
        ),
        (
            Frame::Result {
                id: 1,
                exit: 4,
                envelope: serde_json::json!({"schema_version": 2, "ok": false}),
            },
            "result",
        ),
        (
            Frame::Error {
                id: None,
                error: ProtocolError {
                    code: ErrorCode::BadToken,
                    message: "no such plan".to_string(),
                },
            },
            "error",
        ),
    ];
    for (frame, kind) in frames {
        let line = frame.to_line();
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert!(value.get(kind).is_some(), "{line}");
        assert_eq!(serde_json::from_str::<Frame>(&line).unwrap(), frame);
    }
}

#[test]
fn every_error_code_has_a_snake_case_name() {
    for (code, name) in [
        (ErrorCode::TooLong, "\"too_long\""),
        (ErrorCode::Malformed, "\"malformed\""),
        (ErrorCode::UnsupportedVersion, "\"unsupported_version\""),
        (ErrorCode::InvalidArgument, "\"invalid_argument\""),
        (ErrorCode::Handshake, "\"handshake\""),
        (ErrorCode::BadToken, "\"bad_token\""),
    ] {
        assert_eq!(serde_json::to_string(&code).unwrap(), name);
    }
}

/// The release both ends name is one the helper's decoder takes: a window's
/// hello naming it decodes, so a window and an engine of one build always
/// pass the handshake's shape check.
#[test]
fn the_release_is_an_engine_version_the_decoder_takes() {
    assert!(valid_engine(RELEASE).is_ok(), "{RELEASE}");
    let line = Request {
        v: PROTOCOL_VERSION,
        id: 1,
        op: Op::Hello(Hello {
            protocol: PROTOCOL_VERSION,
            engine: RELEASE.to_string(),
        }),
    }
    .to_line();
    assert!(decode(&line).is_ok(), "{line}");
}

/// An activation's plan carries its advisories, and a deactivation's why a
/// return powers off instead; a plan of either without them reads as having
/// none.
#[test]
fn plans_carry_advisories_and_the_reason_a_return_powers_off() {
    let activation: ActivatePlanData = serde_json::from_value(serde_json::json!({
        "warning": null, "defaults_notice": null, "builds_hidden_system": false,
        "advisories": [{"name": "package-drift", "message": "drifted", "fix": "discard it"}],
        "token": "0".repeat(32)}))
    .unwrap();
    assert_eq!(
        activation.advisories,
        [PlanAdvisory {
            name: "package-drift".to_string(),
            message: "drifted".to_string(),
            fix: Some("discard it".to_string()),
        }]
    );
    let deactivation: DeactivatePlanData = serde_json::from_value(serde_json::json!({
        "poweroff": false, "warnings": [],
        "powers_off_instead": {"what": "The way back cannot delete tunl0", "certain": true},
        "token": "0".repeat(32)}))
    .unwrap();
    assert_eq!(
        deactivation.powers_off_instead,
        Some(PowerOffInstead {
            what: "The way back cannot delete tunl0".to_string(),
            certain: true,
        })
    );
    let older: ActivatePlanData = serde_json::from_value(serde_json::json!({
        "warning": null, "defaults_notice": null, "builds_hidden_system": false,
        "token": "0".repeat(32)}))
    .unwrap();
    assert!(older.advisories.is_empty());
    let older: DeactivatePlanData = serde_json::from_value(serde_json::json!({
        "poweroff": false, "warnings": [], "token": "0".repeat(32)}))
    .unwrap();
    assert_eq!(older.powers_off_instead, None);
    // An unknown field in either is still refused.
    assert!(
        serde_json::from_value::<PowerOffInstead>(serde_json::json!({
            "what": "x", "certain": false, "more": 1}))
        .is_err()
    );
}

/// `--kernel` takes a release, never an option, a path or a control
/// character.
#[test]
fn a_kexec_plan_takes_only_a_kernel_release() {
    let plan = |kernel: &str| {
        validate(&Op::KexecPlan(KexecArgs {
            kernel: Some(kernel.to_string()),
        }))
    };
    assert_eq!(plan("6.12.30-1-lts"), Ok(()));
    assert_eq!(validate(&Op::KexecPlan(KexecArgs::default())), Ok(()));
    let long = "6".repeat(256);
    for refused in [
        "",
        "--cancel",
        "-x",
        "../6.12",
        "6.12\n",
        "6 12",
        long.as_str(),
    ] {
        assert!(plan(refused).is_err(), "{refused:?} passed");
    }
    assert!(plan(&"6".repeat(255)).is_ok());
}

/// `unfence` takes `<major>:<minor>:<diskseq>` and nothing else: never an
/// option, a path or a word of its own.
#[test]
fn an_unfence_takes_only_a_disk_identity() {
    let unfence = |identity: &str| {
        validate(&Op::SessionUnfence(UnfenceArgs {
            identity: identity.to_string(),
        }))
    };
    for ok in ["8:16:42", "259:0:1", "0:0:0"] {
        assert_eq!(unfence(ok), Ok(()), "{ok}");
    }
    let long = format!("8:16:{}", "1".repeat(60));
    for refused in [
        "",
        "8:16",
        "8:16:42:1",
        "8::42",
        "-8:16:42",
        "8:16:4a",
        "8:16:42\n",
        "/dev/sdb",
        "--all",
        " 8:16:42",
        long.as_str(),
    ] {
        assert!(unfence(refused).is_err(), "{refused:?} passed");
    }
}

/// `init` takes `<absolute flake directory>#<name>` and nothing else.
#[test]
fn a_kexec_init_takes_only_an_absolute_flake_and_a_plain_name() {
    let init = |source: &str| {
        validate(&Op::KexecInit(KexecInitArgs {
            source: source.to_string(),
        }))
    };
    let edge = format!("/{}#a", "d".repeat(1021));
    assert_eq!(edge.len(), 1024);
    for ok in [
        "/etc/nixos#hidden",
        "/mnt/v/flake#host-1.x_y",
        "/etc/nixos/#a",
        "/a+b#c",
        edge.as_str(),
    ] {
        assert_eq!(init(ok), Ok(()), "{ok}");
    }
    let long = format!("/{}#a", "d".repeat(1022));
    for refused in [
        "",
        "/etc/nixos",
        "etc/nixos#a",
        "-x#a",
        "/etc/nixos#",
        "/etc/nixos#-a",
        "/etc/nixos#a b",
        "/etc/nixos#a/b",
        "/etc/../root#a",
        "/etc/nix\nos#a",
        "/a#b#c",
        "/#a",
        "/home/me/my flake#x",
        "/etc/nixos?dir=x#a",
        "/etc/./nixos#a",
        "/etc//nixos#a",
        "/etc/ni$os#a",
        "/etc/n\u{e9}#a",
        long.as_str(),
    ] {
        assert!(init(refused).is_err(), "{refused:?} passed");
    }
}

/// A clone adds only the folders the program takes, each once, and a
/// password the program can read; its `Debug` never shows the password.
#[test]
fn a_kexec_clone_takes_known_folders_and_a_plain_password() {
    let clone = |with: &[&str], password: &str| {
        validate(&Op::KexecClone(KexecCloneArgs {
            with: with.iter().map(|dir| (*dir).to_string()).collect(),
            password: password.to_string(),
        }))
    };
    assert_eq!(clone(&[], "pw"), Ok(()));
    assert_eq!(clone(&["/opt", "/usr/local", "/var/lib/sss"], "pw"), Ok(()));
    assert_eq!(clone(&[], &"p".repeat(512)), Ok(()));
    assert!(clone(&["/etc"], "pw").is_err());
    assert!(clone(&["/opt", "/opt"], "pw").is_err());
    assert!(clone(&["/opt/"], "pw").is_err());
    for bad in [
        "", "a\nb", "a\rb", "a\u{3}b", "a\u{1a}b", "a\u{1c}b", "a\0b",
    ] {
        assert!(clone(&[], bad).is_err(), "{bad:?}");
    }
    assert!(clone(&[], &"p".repeat(513)).is_err());
    let shown = format!(
        "{:?}",
        Op::KexecClone(KexecCloneArgs {
            with: Vec::new(),
            password: "hunter2-secret".to_string(),
        })
    );
    assert!(!shown.contains("hunter2-secret"), "{shown}");
}
