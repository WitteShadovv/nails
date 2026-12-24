// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use nails_api::protocol::KexecRunData;
use serde_json::json;

fn run(data: serde_json::Value) -> serde_json::Value {
    json!({"schema_version": 2, "command": "kexec_status", "ok": true, "data": data})
}

#[test]
fn a_run_envelope_reads_with_its_lines_and_exit_code() {
    let envelope: Envelope<KexecRunData> = read(
        &run(json!({"lines": ["No start yet."], "code": 0})),
        "kexec_status",
    )
    .unwrap();
    assert!(envelope.ok);
    let data = envelope.data.unwrap();
    assert_eq!(data.lines, ["No start yet."]);
    assert_eq!(data.code, Some(0));
}

#[test]
fn a_failure_reads_with_its_code_message_and_next_step() {
    let value = json!({
        "schema_version": 2,
        "command": "kexec_status",
        "ok": false,
        "error": {"code": "kexec_status", "message": "the program could not start", "next": {"command": "check"}},
    });
    let envelope: Envelope<KexecRunData> = read(&value, "kexec_status").unwrap();
    assert!(!envelope.ok);
    let error = envelope.error.unwrap();
    assert_eq!(error.code, "kexec_status");
    assert_eq!(error.next.unwrap().command, "check");
    assert!(envelope.data.is_none());
}

#[test]
fn an_envelope_of_another_shape_version_or_command_is_refused() {
    let cases = [
        (
            json!({"schema_version": 1, "command": "kexec_status", "ok": true}),
            "contract 1",
        ),
        (
            json!({"schema_version": 2, "command": "verify", "ok": true}),
            "came from verify",
        ),
        (
            json!({"schema_version": 2, "command": "kexec_status", "ok": true, "extra": 1}),
            "not an envelope",
        ),
        (
            json!({"schema_version": 2, "command": "kexec_status"}),
            "not an envelope",
        ),
        (run(json!({"lines": "one"})), "not an envelope"),
    ];
    for (value, words) in cases {
        let error = read::<KexecRunData>(&value, "kexec_status").unwrap_err();
        assert!(error.to_string().contains(words), "{value}: {error}");
    }
}
