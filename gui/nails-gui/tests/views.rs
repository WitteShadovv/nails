// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! The pages as the window draws them: the decoy's, a hidden session's from
//! the shape its status has, and each way the window's session ends.

mod screen;
mod support;

use i_slint_backend_testing::AccessibleRole;
use nails_api::protocol::Hello;
use nails_gui::client::{Answer, ours};
use nails_gui::text;
use nails_gui::worker::{Ask, Failure, Kind, SessionAsk, Update};
use screen::Screen;
use serde_json::json;

fn answered(kind: Kind, envelope: serde_json::Value) -> Update {
    Update::Answered(kind, Answer { exit: 0, envelope })
}

#[test]
fn the_decoys_page_names_where_things_stand_and_offers_its_tools() {
    let screen = Screen::new(false);
    screen.update(Update::Connected(ours()));
    assert!(screen.asks().is_empty(), "the decoy's page reads nothing");
    assert!(screen.shows(text::DECOY_HEADING));
    assert!(screen.shows(text::DECOY_WHAT));
    screen.find_with(text::VERIFY, AccessibleRole::Button);
    assert!(!screen.shows(text::EMERGENCY), "no session runs to end");
}

#[test]
fn a_hidden_session_page_shows_its_status_and_the_ways_out() {
    let screen = Screen::in_hidden_session();
    screen.tall();
    screen.update(Update::Connected(ours()));
    assert_eq!(screen.asks(), [Ask::Session(SessionAsk::Status)]);
    screen.update(answered(
        Kind::SessionStatus,
        json!({"schema_version": 2, "command": "session_status", "ok": true,
            "data": {"lines": ["The last entry arrived."], "code": 0}}),
    ));
    assert!(screen.shows(text::SESSION_HEADING));
    for way_out in [text::SESSION_END, text::SESSION_MEDIA] {
        screen.find_with(way_out, AccessibleRole::Button);
    }
    // The control itself, and the row of its page.
    let named = screen.labels(AccessibleRole::Button);
    assert_eq!(
        named
            .iter()
            .filter(|label| *label == text::EMERGENCY)
            .count(),
        2
    );
    // The ways out are the window's own: no terminal line.
    assert!(!screen.texts().iter().any(|line| line.contains("sudo")));
}

#[test]
fn a_refusal_replaces_the_page_and_is_announced_at_once() {
    let screen = Screen::new(false);
    let theirs = Hello {
        protocol: ours().protocol,
        engine: "0.0.1".to_string(),
    };
    screen.update(Update::Ended(Failure::Mismatch {
        window: ours(),
        engine: theirs,
    }));
    assert!(screen.shows("Different Releases"));
    assert!(screen.shows("Nothing was changed."));
    assert!(screen.shows("Fix: use the window and NAILS from one release."));
    let heading = screen.find_with("Different Releases", AccessibleRole::Text);
    assert_eq!(
        heading.accessible_live_region(),
        Some(i_slint_backend_testing::AccessibleLiveness::Assertive)
    );
    assert!(
        screen
            .with_role(AccessibleRole::ProgressIndicator)
            .is_empty()
    );
}

#[test]
fn the_page_while_pkexec_asks_says_why_it_asks() {
    let screen = Screen::new(true);
    assert!(screen.shows("Waiting for Your Password"));
    assert!(screen.shows(nails_gui::text::WAITING_FOR_PASSWORD_WHY));
    let heading = screen.find_with("Waiting for Your Password", AccessibleRole::Text);
    assert_eq!(
        heading.accessible_live_region(),
        Some(i_slint_backend_testing::AccessibleLiveness::Polite)
    );
    screen.update(Update::Ended(Failure::PasswordUnavailable));
    assert!(screen.shows("Password Needed"));
    assert!(screen.shows("Open a terminal and run: sudo /mnt/data/nails gui"));
    assert!(!screen.closed());
}

#[test]
fn a_dismissed_password_dialog_closes_the_window() {
    let screen = Screen::new(true);
    screen.update(Update::Ended(Failure::PasswordDismissed));
    assert!(screen.closed());
}
