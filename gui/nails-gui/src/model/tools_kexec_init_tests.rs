// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! Install the Volume's System through the model: the field, the question,
//! the install, and every way it refuses.

use std::path::PathBuf;

use nails_api::Event;
use nails_api::protocol::KexecInitArgs;
use serde_json::{Value, json};

use super::*;
use crate::client::Answer;
use crate::model::View;
use crate::worker::{Ask, Kind, Update};

fn answered(kind: Kind, envelope: Value) -> Update {
    let exit = u8::from(envelope["ok"] != true);
    Update::Answered(kind, Answer { exit, envelope })
}

fn settled(model: &mut Model) {
    model.apply(Update::Connected(crate::client::ours()));
}

/// The decoy's window with the install page open.
fn opened() -> Model {
    let mut model = Model::new(Some(PathBuf::from("/mnt/data/nails")), false).offering_kexec(true);
    settled(&mut model);
    let index = model
        .page()
        .links
        .iter()
        .position(|link| link.tool == ToolKind::KexecInit)
        .expect("the install is offered on the decoy");
    assert_eq!(model.open(index), None);
    assert_eq!(model.page().view, View::Tool(ToolKind::KexecInit));
    model
}

fn ended(code: Option<i32>, lines: &[&str]) -> Value {
    json!({"schema_version": 2, "command": "kexec_init", "ok": code == Some(0),
        "data": {"lines": lines, "code": code}})
}

/// Type `source` and confirm the install: the ask it gives.
fn installed(model: &mut Model, source: &str) -> Option<Ask> {
    model.edited(source);
    assert_eq!(model.action(), None, "the action only asks");
    assert!(model.page().question.is_some(), "no question");
    model.answer(true)
}

#[test]
fn the_install_is_offered_only_on_the_decoy_beside_nails_kexec() {
    let mut model = Model::new(Some(PathBuf::from("/mnt/data/nails")), false);
    settled(&mut model);
    assert!(
        model
            .page()
            .links
            .iter()
            .all(|link| link.tool != ToolKind::KexecInit)
    );
    let mut model = Model::new(Some(PathBuf::from("/mnt/data/nails")), false)
        .in_kexec_session(true)
        .offering_kexec(true);
    settled(&mut model);
    assert!(
        model
            .page()
            .links
            .iter()
            .all(|link| link.tool != ToolKind::KexecInit)
    );
}

#[test]
fn only_a_configuration_the_helper_takes_unlocks_the_install() {
    let mut model = opened();
    assert!(
        model.page().action_locked,
        "an empty field installs nothing"
    );
    for refused in [
        "etc/nixos#a",
        "/etc/nixos",
        "/etc/nixos#-a",
        "/etc/../x#a",
        "/home/me/my flake#x",
    ] {
        model.edited(refused);
        let page = model.page();
        assert!(page.action_locked, "{refused}");
        assert_eq!(
            page.field.unwrap().hint,
            text::KEXEC_CONFIGURATION_NOT_TAKEN,
            "{refused}"
        );
        assert_eq!(model.action(), None);
        assert!(model.page().question.is_none(), "{refused} asked");
    }
    model.edited("/etc/nixos#hidden");
    assert!(!model.page().action_locked);
}

#[test]
fn the_install_asks_first_and_runs_only_on_yes() {
    let mut model = opened();
    model.edited("/etc/nixos#hidden");
    assert_eq!(model.action(), None);
    let question = model.page().question.expect("the question");
    assert_eq!(question.heading, text::KEXEC_INIT_QUESTION);
    assert!(question.body.contains("/etc/nixos#hidden"));
    assert_eq!(model.answer(false), None, "no installed");
    assert_eq!(
        installed(&mut model, "/etc/nixos#hidden"),
        Some(Ask::KexecInit(KexecInitArgs {
            source: "/etc/nixos#hidden".to_string()
        }))
    );
}

#[test]
fn a_refused_install_shows_each_refusal_with_its_remedy() {
    let mut model = opened();
    installed(&mut model, "/etc/nixos#hidden");
    model.apply(Update::Running(Kind::KexecInit));
    assert_eq!(model.page().busy.as_deref(), Some(text::KEXEC_INSTALLING));
    model.apply(Update::Event(Event::KexecLine {
        text: "building".to_string(),
    }));
    // The line shows while the build runs, before any answer.
    let notes: Vec<String> = model
        .page()
        .groups
        .iter()
        .filter(|group| group.title == text::GROUP_KEXEC_LINES)
        .flat_map(|group| group.rows.iter().map(|row| row.message.clone()))
        .collect();
    assert_eq!(notes, ["building"]);
    model.apply(answered(
        Kind::KexecInit,
        ended(
            Some(1),
            &["building", "cannot build: nix ended with 1 (init-build)"],
        ),
    ));
    let page = model.page();
    assert_eq!(page.heading, text::KEXEC_INIT_FAILED);
    assert!(page.urgent);
    let refusals: Vec<_> = page
        .groups
        .iter()
        .filter(|group| group.title == text::GROUP_REFUSALS)
        .flat_map(|group| &group.rows)
        .collect();
    assert_eq!(refusals.len(), 1);
    assert!(refusals[0].message.ends_with("(init-build)"));
    assert_eq!(
        refusals[0].fix,
        crate::kexec_lines::remedy("init-build").unwrap()
    );
}

#[test]
fn only_exit_code_zero_reads_as_installed() {
    for code in [Some(1), None] {
        let mut model = opened();
        installed(&mut model, "/etc/nixos#hidden");
        model.apply(answered(Kind::KexecInit, ended(code, &["done", "ok"])));
        let page = model.page();
        assert_eq!(page.heading, text::KEXEC_INIT_FAILED, "{code:?}");
        assert_eq!(page.note, text::kexec_failed(code));
    }
    let mut model = opened();
    installed(&mut model, "/etc/nixos#hidden");
    model.apply(answered(Kind::KexecInit, ended(Some(0), &[])));
    assert_eq!(model.page().heading, text::KEXEC_INIT_DONE);
}

#[test]
fn a_helper_that_refused_the_install_says_why() {
    let mut model = opened();
    installed(&mut model, "/etc/nixos#hidden");
    model.apply(answered(
        Kind::KexecInit,
        json!({"schema_version": 2, "command": "kexec_init", "ok": false, "error": {
            "code": "failed", "message": "init would replace /mnt/data/nails", "next": null}}),
    ));
    let page = model.page();
    assert_eq!(page.heading, text::KEXEC_INIT_FAILED);
    assert!(page.note.contains("would replace"), "{}", page.note);
}

#[test]
fn a_hidden_session_never_installs() {
    let mut model = opened().in_kexec_session(true);
    model.edited("/etc/nixos#hidden");
    assert_eq!(model.page().action, None);
    assert_eq!(model.tool_action(text::KEXEC_INIT_ACTION), None);
    assert!(model.page().question.is_none());
    let args = KexecInitArgs {
        source: "/etc/nixos#hidden".to_string(),
    };
    assert_eq!(model.kexec_init_start(args), None);
}

/// The yes installs the source its question showed, even when the field
/// changed behind the dialog; a second install waits for the first.
#[test]
fn the_install_runs_the_source_its_question_showed_once() {
    let mut model = opened();
    model.edited("/etc/nixos#shown");
    model.action();
    model.edited("/etc/nixos#other");
    assert_eq!(
        model.answer(true),
        Some(Ask::KexecInit(KexecInitArgs {
            source: "/etc/nixos#shown".to_string()
        }))
    );
    // No second question, and no second install, before the first answers.
    assert_eq!(model.page().action, None);
    assert_eq!(model.tool_action(text::KEXEC_INIT_ACTION), None);
    assert!(model.page().question.is_none());
    model.apply(answered(Kind::KexecInit, ended(Some(1), &[])));
    assert_eq!(model.page().action, Some(text::KEXEC_INIT_ACTION));
}

/// While the question is up, neither the page's action nor Escape goes
/// behind it: the question stays as it was asked.
#[test]
fn an_open_question_takes_neither_the_action_nor_escape() {
    let mut model = opened();
    model.edited("/etc/nixos#hidden");
    assert_eq!(model.action(), None);
    let asked = model.page().question;
    model.edited("/etc/nixos#other");
    assert_eq!(model.action(), None);
    assert_eq!(model.page().question, asked);
    assert_eq!(model.escape(), None);
    assert_eq!(model.page().question, asked);
    assert_eq!(model.page().view, View::Tool(ToolKind::KexecInit));
}
