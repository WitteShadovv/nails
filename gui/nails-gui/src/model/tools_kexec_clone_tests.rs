// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! Copy This System onto the Volume through the model.

use std::path::PathBuf;

use nails_api::protocol::KexecCloneArgs;
use serde_json::{Value, json};

use super::*;
use crate::client::Answer;
use crate::model::View;
use crate::worker::{Ask, Kind, Update};

fn answered(kind: Kind, envelope: Value) -> Update {
    let exit = u8::from(envelope["ok"] != true);
    Update::Answered(kind, Answer { exit, envelope })
}

fn opened() -> Model {
    let mut model = Model::new(Some(PathBuf::from("/mnt/data/nails")), false).offering_kexec(true);
    model.apply(Update::Connected(crate::client::ours()));
    model.apply(answered(
        Kind::Status,
        json!({"schema_version": 2, "command": "status", "ok": true, "data": {
            "place": "decoy", "attention": null, "hidden_root": "/mnt/data"}}),
    ));
    model.apply(answered(
        Kind::Check,
        json!({"schema_version": 2, "command": "check", "ok": true, "data": {
            "ready": true, "checks": [], "summary": {"passed": 3, "warnings": 0, "failed": 0}}}),
    ));
    let index = model
        .page()
        .links
        .iter()
        .position(|link| link.tool == ToolKind::KexecClone)
        .expect("the copy is offered on the decoy");
    assert_eq!(model.open(index), None);
    assert_eq!(model.page().view, View::Tool(ToolKind::KexecClone));
    model
}

fn typed(model: &mut Model, with: &str, password: &str, again: &str) {
    model.edited(with);
    model.edited_more(0, password);
    model.edited_more(1, again);
}

#[test]
fn the_password_fields_show_dots_and_must_match() {
    let mut model = opened();
    let page = model.page();
    assert!(page.more_fields_secret);
    assert_eq!(page.more_fields.len(), 2);
    assert!(page.action_locked, "an empty password copies nothing");
    typed(&mut model, "", "pw1", "pw2");
    let page = model.page();
    assert!(page.action_locked);
    assert_eq!(page.more_fields[1].hint, text::KEXEC_PASSWORDS_DIFFER);
    assert_eq!(model.action(), None);
    assert!(model.page().question.is_none());
    typed(&mut model, "/etc", "pw", "pw");
    assert!(model.page().action_locked, "a folder --with does not take");
    typed(&mut model, "/opt /var/lib/sss", "pw", "pw");
    assert!(!model.page().action_locked);
}

#[test]
fn the_copy_asks_first_and_sends_what_its_question_showed_once() {
    let mut model = opened();
    typed(&mut model, "/opt", "s3cret", "s3cret");
    assert_eq!(model.action(), None, "the action only asks");
    let question = model.page().question.expect("its question");
    assert!(question.body.contains("/opt"));
    assert!(!question.body.contains("s3cret"));
    assert_eq!(model.answer(false), None);
    model.action();
    model.edited("/usr/local");
    assert_eq!(
        model.answer(true),
        Some(Ask::KexecClone(KexecCloneArgs {
            with: vec!["/opt".to_string()],
            password: "s3cret".to_string(),
        }))
    );
    // The window forgets the password, and asks for no second copy.
    assert_eq!(model.page().action, None);
    assert_eq!(model.tool_action(text::KEXEC_CLONE_ACTION), None);
    assert!(!format!("{model:?}").contains("s3cret"));
}

#[test]
fn a_refused_copy_shows_its_refusal_with_its_remedy_and_only_zero_copies() {
    let mut model = opened();
    typed(&mut model, "", "pw", "pw");
    model.action();
    model.answer(true);
    model.apply(answered(
        Kind::KexecClone,
        json!({"schema_version": 2, "command": "kexec_clone", "ok": false,
            "data": {"lines": ["dnf runs now (clone-busy)"], "code": 1}}),
    ));
    let page = model.page();
    assert_eq!(page.heading, text::KEXEC_CLONE_FAILED);
    let fix = page
        .groups
        .iter()
        .flat_map(|group| &group.rows)
        .find(|row| row.message.ends_with("(clone-busy)"))
        .map(|row| row.fix.clone());
    assert_eq!(fix.as_deref(), crate::kexec_lines::remedy("clone-busy"));
    assert_eq!(page.action, Some(text::KEXEC_CLONE_ACTION));
}

#[test]
fn a_hidden_session_never_copies() {
    let mut model = opened().in_hidden_session(true);
    typed(&mut model, "", "pw", "pw");
    assert_eq!(model.page().action, None);
    assert_eq!(model.tool_action(text::KEXEC_CLONE_ACTION), None);
    let args = KexecCloneArgs {
        with: Vec::new(),
        password: "pw".to_string(), // pragma: allowlist secret
    };
    assert_eq!(model.kexec_clone_start(args), None);
}
