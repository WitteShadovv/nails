// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! The window by keyboard alone: Tab reaches every control and row in page
//! order, the Close button included, and a question holds the keyboard until
//! it is answered: Tab and Shift+Tab stay inside it, Escape cancels it from
//! anywhere in it, and Return presses only the focused button.

mod screen;
mod support;

use i_slint_backend_testing::AccessibleRole;
use nails_api::protocol::KexecPlanData;
use nails_gui::client::{Answer, PlanData, ours};
use nails_gui::model::Model;
use nails_gui::text;
use nails_gui::worker::{Ask, Kind, Update};
use screen::Screen;
use serde_json::json;
use slint::platform::Key;

fn answered(kind: Kind, envelope: serde_json::Value) -> Update {
    Update::Answered(kind, Answer { exit: 0, envelope })
}

/// The decoy's main page, the entry's tools offered.
fn decoy() -> Screen {
    let screen = Screen::with(
        Model::new(Some(std::path::PathBuf::from("/mnt/data/nails")), false).offering_kexec(true),
    );
    screen.tall();
    screen.update(Update::Connected(ours()));
    screen
}

/// The Tab stops of the page in order: its rows, and then the window's
/// Close.
const TAB_ORDER: [&str; 5] = [
    text::VERIFY,
    text::KEXEC,
    text::KEXEC_INIT,
    text::KEXEC_CLONE,
    "Close",
];

#[test]
fn the_focus_starts_inside_the_page_on_nothing_that_acts() {
    let screen = decoy();
    assert_eq!(screen.focused(), "");
    for key in [Key::Return, Key::Space, Key::Escape] {
        screen.press(key);
    }
    assert!(screen.asks().is_empty());
    assert!(!screen.closed());
}

#[test]
fn tab_reaches_every_control_and_row_in_page_order_and_wraps() {
    let screen = decoy();
    let walk = screen.walk(Key::Tab, TAB_ORDER.len() + 1);
    let mut expected: Vec<&str> = TAB_ORDER.to_vec();
    expected.push(TAB_ORDER[0]);
    assert_eq!(walk, expected);
}

#[test]
fn shift_tab_walks_the_same_order_backwards() {
    let screen = decoy();
    let walk = screen.walk(Key::Backtab, TAB_ORDER.len());
    let mut expected: Vec<&str> = TAB_ORDER.to_vec();
    expected.reverse();
    assert_eq!(walk, expected);
}

#[test]
fn return_and_space_press_the_focused_button() {
    let screen = decoy();
    while screen.focused() != text::KEXEC {
        screen.press(Key::Tab);
    }
    screen.press(Key::Return);
    assert_eq!(screen.asks(), vec![Ask::KexecStatus]);
    while screen.focused() != "Close" {
        screen.press(Key::Tab);
    }
    screen.press(Key::Space);
    assert!(screen.closed(), "Close closes the window");
}

/// `screen` with the entry's plan holding and its question open.
fn ask_question(screen: &Screen) {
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
    assert!(matches!(
        screen.asks()[..],
        [Ask::KexecStatus, Ask::Plan(_)]
    ));
    screen.update(Update::Running(Kind::Plan));
    screen.update(Update::Planned(PlanData::Kexec(KexecPlanData {
        lines: vec!["check: passed".to_string()],
        question: "Type yes to go on:".to_string(),
        token: "0".repeat(32),
    })));
}

#[test]
fn a_question_starts_on_cancel_and_tab_never_leaves_it() {
    let screen = decoy();
    ask_question(&screen);
    let walk = screen.walk(Key::Tab, 5);
    assert_eq!(
        walk,
        [
            text::KEXEC_CONFIRM,
            "Cancel",
            text::KEXEC_CONFIRM,
            "Cancel",
            text::KEXEC_CONFIRM
        ]
    );
    let walk = screen.walk(Key::Backtab, 3);
    assert_eq!(walk, ["Cancel", text::KEXEC_CONFIRM, "Cancel"]);
    assert!(
        screen.asks().is_empty(),
        "no key pressed a button behind the question"
    );
}

#[test]
fn the_question_takes_the_focus_when_it_opens() {
    let screen = decoy();
    ask_question(&screen);
    // The first key the question gets: Return on Cancel, where the focus
    // starts, cancels; it never confirms by itself.
    screen.press(Key::Return);
    assert_eq!(screen.asks(), vec![Ask::Withdraw]);
}

#[test]
fn escape_cancels_the_question_from_anywhere_in_it() {
    for tabs in 0..4 {
        let screen = decoy();
        ask_question(&screen);
        screen.walk(Key::Tab, tabs);
        screen.press(Key::Escape);
        assert_eq!(screen.asks(), vec![Ask::Withdraw], "after {tabs} Tabs");
        assert!(!screen.window.get_question_open());
        assert!(!screen.closed());
    }
}

#[test]
fn return_on_the_confirming_button_applies_the_plan() {
    let screen = decoy();
    ask_question(&screen);
    assert_eq!(screen.walk(Key::Tab, 1), [text::KEXEC_CONFIRM]);
    screen.press(Key::Return);
    assert!(matches!(screen.asks().as_slice(), [Ask::Apply(_)]));
    assert!(!screen.window.get_question_open());
}

#[test]
fn once_the_question_is_answered_the_page_is_reachable_again() {
    let screen = decoy();
    ask_question(&screen);
    screen.press(Key::Escape);
    screen.update(Update::Withdrawn);
    let walk = screen.walk(Key::Tab, 12);
    for label in [text::BACK, "Close"] {
        assert!(
            walk.iter().any(|seen| seen == label),
            "{label} not reached again: {walk:?}"
        );
    }
}
