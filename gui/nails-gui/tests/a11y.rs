// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! What a screen reader finds on every page: each control and row with a
//! role and a name, the header bar as the window's title bar, the page as
//! the main landmark, and a dialog that names itself and leaves the window
//! behind it disabled.

mod screen;
mod support;

use i_slint_backend_testing::AccessibleRole;
use nails_api::protocol::KexecPlanData;
use nails_gui::client::{Answer, PlanData, ours};
use nails_gui::model::Model;
use nails_gui::text;
use nails_gui::worker::{Failure, Kind, Update};
use screen::Screen;
use serde_json::json;

/// Every role a person reaches by keyboard or a screen reader announces,
/// with the name it must carry.
const NAMED: [AccessibleRole; 5] = [
    AccessibleRole::Button,
    AccessibleRole::ListItem,
    AccessibleRole::ProgressIndicator,
    AccessibleRole::WindowTitleBar,
    AccessibleRole::Groupbox,
];

/// Every element of a named role has a name, and the frame of every page is
/// there: the title bar named "Session", its Close button, and the main
/// landmark.
fn assert_named(screen: &Screen, page: &str) {
    for role in NAMED {
        for element in screen.with_role(role) {
            let label = element.accessible_label().unwrap_or_default();
            assert!(
                !label.trim().is_empty(),
                "{page}: a {role:?} without a name"
            );
        }
    }
    assert_eq!(
        screen.labels(AccessibleRole::WindowTitleBar),
        ["Session"],
        "{page}"
    );
    let close = screen.find_with("Close", AccessibleRole::Button);
    assert_eq!(close.accessible_label().as_deref(), Some("Close"), "{page}");
    assert_eq!(screen.with_role(AccessibleRole::Main).len(), 1, "{page}");
}

fn answered(kind: Kind, envelope: serde_json::Value) -> Update {
    Update::Answered(kind, Answer { exit: 0, envelope })
}

/// The decoy's window, the entry's tools offered.
fn decoy() -> Screen {
    let screen = Screen::with(
        Model::new(Some(std::path::PathBuf::from("/mnt/data/nails")), false).offering_kexec(true),
    );
    screen.tall();
    screen.update(Update::Connected(ours()));
    screen
}

#[test]
fn every_page_names_each_control_and_row() {
    let screen = Screen::new(true);
    assert_named(&screen, "waiting for the password");

    let screen = Screen::new(false);
    screen.tall();
    assert_named(&screen, "starting");

    let screen = decoy();
    assert_named(&screen, "the decoy");
    assert_eq!(
        screen.labels(AccessibleRole::Button),
        [
            "Close",
            text::VERIFY,
            text::KEXEC,
            text::KEXEC_INIT,
            text::KEXEC_CLONE
        ]
    );

    let screen = Screen::in_hidden_session();
    screen.tall();
    screen.update(Update::Connected(ours()));
    screen.update(answered(
        Kind::SessionStatus,
        json!({"schema_version": 2, "command": "session_status", "ok": true,
            "data": {"lines": ["The last entry arrived."], "code": 0}}),
    ));
    assert_named(&screen, "a hidden session");

    for failure in [
        Failure::Lost { in_flight: true },
        Failure::PasswordUnavailable,
        Failure::NotStarted("pkexec could not be started".to_string()),
    ] {
        let screen = Screen::new(false);
        screen.update(Update::Ended(failure.clone()));
        assert_named(&screen, &format!("{failure:?}"));
        // A refusal page has no main action, only the window's Close.
        assert_eq!(
            screen.labels(AccessibleRole::Button),
            ["Close"],
            "{failure:?}"
        );
    }
}

/// The decoy with the entry's question open.
fn entry_asked(screen: &Screen) {
    screen
        .find_with(text::KEXEC, AccessibleRole::Button)
        .invoke_accessible_default_action();
    screen.update(answered(
        Kind::KexecStatus,
        json!({"schema_version": 2, "command": "kexec_status", "ok": true,
            "data": {"lines": ["No start yet.", "No kernel is loaded."], "code": 0}}),
    ));
    screen
        .find_with(text::KEXEC_ENTER, AccessibleRole::Button)
        .invoke_accessible_default_action();
    screen.update(Update::Running(Kind::Plan));
    screen.update(Update::Planned(PlanData::Kexec(KexecPlanData {
        lines: vec!["check: passed".to_string()],
        question: "This system shuts down now. Type yes to go on:".to_string(),
        token: "0".repeat(32),
    })));
}

#[test]
fn a_question_names_itself_and_disables_the_window_behind_it() {
    let screen = decoy();
    entry_asked(&screen);
    assert_named(&screen, "question");
    let dialog = screen.find_with(text::KEXEC_QUESTION, AccessibleRole::Groupbox);
    assert!(
        dialog
            .accessible_description()
            .is_some_and(|said| said.ends_with("Type yes to go on:")),
        "{:?}",
        dialog.accessible_description()
    );
    for label in ["Cancel", text::KEXEC_CONFIRM] {
        let button = screen.find_with(label, AccessibleRole::Button);
        assert_eq!(button.accessible_enabled(), Some(true), "{label}");
    }
    let close = screen.find_with("Close", AccessibleRole::Button);
    assert_eq!(
        close.accessible_enabled(),
        Some(false),
        "Close behind the question"
    );
    // A screen reader's default action does nothing behind it either.
    close.invoke_accessible_default_action();
    assert!(!screen.closed());
}
