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

fn answered(kind: Kind, envelope: Value) -> Update {
    let exit = u8::from(envelope["ok"] != true);
    Update::Answered(kind, Answer { exit, envelope })
}

fn opened() -> Model {
    let mut model = Model::new(Some(PathBuf::from("/mnt/data/nails")), false).offering_kexec(true);
    model.apply(Update::Connected(crate::client::ours()));
    let index = model
        .page()
        .links
        .iter()
        .position(|link| link.tool == ToolKind::KexecClone)
        .expect("the copy is offered on the decoy");
    // The swap check comes first.
    assert_eq!(model.open(index), Some(Ask::KexecSwapCheck));
    assert_eq!(model.page().view, View::Tool(ToolKind::KexecClone));
    assert!(
        model.page().more_fields.is_empty(),
        "a password field before the swap check"
    );
    assert!(model.apply(swap(true)).is_empty());
    model
}

fn swap(passed: bool) -> Update {
    let (code, lines) = if passed {
        (0, json!(["no swap on a disk"]))
    } else {
        (
            1,
            json!([
                "swap: refused: swap is on /dev/sda2",
                "  fix: Turn it off with swapoff."
            ]),
        )
    };
    answered(
        Kind::KexecSwapCheck,
        json!({"schema_version": 2, "command": "kexec_swap_check", "ok": passed,
            "data": {"lines": lines, "code": code}}),
    )
}

/// Confirm the copy: the swap check runs again, and the copy goes only
/// when it passed.
fn confirmed(model: &mut Model) -> Option<Ask> {
    model.action();
    assert_eq!(model.answer(true), Some(Ask::KexecSwapCheck));
    model.apply(swap(true)).into_iter().next()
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
    typed(
        &mut model,
        "",
        &fixture_password("first"),
        &fixture_password("second"),
    );
    let page = model.page();
    assert!(page.action_locked);
    assert_eq!(page.more_fields[1].hint, text::KEXEC_PASSWORDS_DIFFER);
    assert_eq!(model.action(), None);
    assert!(model.page().question.is_none());
    typed(
        &mut model,
        "/etc",
        &fixture_password("short"),
        &fixture_password("short"),
    );
    assert!(model.page().action_locked, "a folder --with does not take");
    typed(
        &mut model,
        "/opt /var/lib/sss",
        &fixture_password("short"),
        &fixture_password("short"),
    );
    assert!(!model.page().action_locked);
}

/// While the question is up, neither the page's action nor Escape goes
/// behind it: the question stays as it was asked.
#[test]
fn an_open_question_takes_neither_the_action_nor_escape() {
    let mut model = opened();
    let secret = fixture_password("copy");
    typed(&mut model, "/opt", &secret, &secret);
    assert_eq!(model.action(), None);
    let asked = model.page().question;
    assert!(asked.is_some(), "the copy asked nothing");
    model.edited("/srv");
    assert_eq!(model.action(), None);
    assert_eq!(model.page().question, asked);
    assert_eq!(model.escape(), None);
    assert_eq!(model.page().question, asked);
    assert_eq!(model.page().view, View::Tool(ToolKind::KexecClone));
}

#[test]
fn the_copy_asks_first_and_sends_what_its_question_showed_once() {
    let mut model = opened();
    let secret = fixture_password("copy");
    typed(&mut model, "/opt", &secret, &secret);
    assert_eq!(model.action(), None, "the action only asks");
    let question = model.page().question.expect("its question");
    assert!(question.body.contains("/opt"));
    assert!(!question.body.contains(&secret));
    assert_eq!(model.answer(false), None);
    model.action();
    model.edited("/usr/local");
    assert_eq!(model.answer(true), Some(Ask::KexecSwapCheck));
    // The window forgets the password at once, and asks for no second copy.
    assert_eq!(model.page().action, None);
    assert_eq!(model.tool_action(text::KEXEC_CLONE_ACTION), None);
    assert_eq!(
        model.apply(swap(true)),
        [Ask::KexecClone(KexecCloneArgs {
            with: vec!["/opt".to_string()],
            password: secret.clone(),
        })]
    );
}

#[test]
fn a_refused_copy_shows_its_refusal_with_its_remedy_and_only_zero_copies() {
    let mut model = opened();
    typed(
        &mut model,
        "",
        &fixture_password("short"),
        &fixture_password("short"),
    );
    assert!(matches!(confirmed(&mut model), Some(Ask::KexecClone(_))));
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
    let mut model = opened().in_kexec_session(true);
    typed(
        &mut model,
        "",
        &fixture_password("short"),
        &fixture_password("short"),
    );
    assert_eq!(model.page().action, None);
    assert_eq!(model.tool_action(text::KEXEC_CLONE_ACTION), None);
    let args = KexecCloneArgs {
        with: Vec::new(),
        password: fixture_password("short"),
    };
    assert_eq!(model.kexec_clone_start(args), None);
}

/// While swap is on a disk the page takes no password, as the program asks
/// for none then.
#[test]
fn no_password_field_shows_while_swap_is_on_a_disk() {
    let mut model = Model::new(Some(PathBuf::from("/mnt/data/nails")), false).offering_kexec(true);
    model.apply(Update::Connected(crate::client::ours()));
    let index = model
        .page()
        .links
        .iter()
        .position(|link| link.tool == ToolKind::KexecClone)
        .unwrap();
    model.open(index);
    model.apply(swap(false));
    let page = model.page();
    assert!(page.more_fields.is_empty());
    assert_eq!(page.action, None);
    assert_eq!(page.note, text::KEXEC_SWAP_REFUSED);
    assert_eq!(model.tool_action(text::KEXEC_CLONE_ACTION), None);
}

/// Swap turned on between the confirm and the copy: the copy never goes,
/// and the password is gone from the page.
#[test]
fn a_swap_check_that_fails_at_the_confirm_drops_the_copy() {
    let mut model = opened();
    typed(
        &mut model,
        "",
        &fixture_password("copy"),
        &fixture_password("copy"),
    );
    model.action();
    assert_eq!(model.answer(true), Some(Ask::KexecSwapCheck));
    assert!(
        model.apply(swap(false)).is_empty(),
        "the copy went with swap on"
    );
    assert!(model.page().more_fields.is_empty());
}

/// From the yes to the copy's end Back stays on the page, which shows how the
/// copy went. When the swap check stops the copy, Back works again.
#[test]
fn back_does_not_leave_a_copy_that_was_confirmed() {
    let secret = fixture_password("copy");
    let begun = || {
        let mut model = opened();
        typed(&mut model, "", &secret, &secret);
        model.action();
        assert_eq!(model.answer(true), Some(Ask::KexecSwapCheck));
        model
    };
    let here = |model: &Model| model.page().view == View::Tool(ToolKind::KexecClone);
    let mut model = begun();
    assert_eq!(model.back(), None);
    assert!(here(&model), "left before the swap check answered");
    let sent = model.apply(swap(true));
    assert!(matches!(sent.as_slice(), [Ask::KexecClone(_)]), "{sent:?}");
    model.back();
    assert!(here(&model), "left before the copy ran");
    model.apply(answered(
        Kind::KexecClone,
        json!({"schema_version": 2, "command": "kexec_clone", "ok": true,
            "data": {"lines": ["done"], "code": 0}}),
    ));
    model.back();
    assert!(!here(&model), "the copy is over");
    let mut model = begun();
    model.apply(swap(false));
    model.back();
    assert!(!here(&model), "no copy started");
}

/// Only exit code 0 passes the swap check. An answer with another code, or
/// with none, takes no password even when it says nothing.
#[test]
fn a_swap_check_that_failed_without_a_line_takes_no_password() {
    for code in [json!(1), Value::Null] {
        let mut model = opened();
        let secret = fixture_password("copy");
        typed(&mut model, "", &secret, &secret);
        model.action();
        assert_eq!(model.answer(true), Some(Ask::KexecSwapCheck));
        let silent = answered(
            Kind::KexecSwapCheck,
            json!({"schema_version": 2, "command": "kexec_swap_check", "ok": false,
                "data": {"lines": [], "code": code}}),
        );
        assert!(model.apply(silent).is_empty(), "the copy went: {code}");
        let page = model.page();
        assert!(page.more_fields.is_empty(), "{code}");
        assert_eq!(page.note, text::KEXEC_SWAP_REFUSED, "{code}");
    }
}

/// After a copy the password fields are empty again: the window keeps no
/// password once the copy is asked for.
#[test]
fn the_password_fields_are_empty_after_a_copy() {
    let mut model = opened();
    typed(
        &mut model,
        "",
        &fixture_password("copy"),
        &fixture_password("copy"),
    );
    confirmed(&mut model);
    model.apply(answered(
        Kind::KexecClone,
        json!({"schema_version": 2, "command": "kexec_clone", "ok": false,
            "data": {"lines": ["x (clone-busy)"], "code": 1}}),
    ));
    let page = model.page();
    assert_eq!(page.more_fields.len(), 2);
    assert!(
        page.more_fields.iter().all(|field| field.text.is_empty()),
        "{:?}",
        page.more_fields
    );
}

#[test]
fn wipe_empties_the_text() {
    let mut text = fixture_password("copy");
    kexec_clone::wipe(&mut text);
    assert!(text.is_empty());
}
