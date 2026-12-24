// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use nails_api::protocol::{ErrorCode, Hello, KexecPlanData, ProtocolError};

fn engine() -> Option<PathBuf> {
    Some(PathBuf::from("/mnt/data/nails"))
}

/// A decoy's window, connected: its main page asks for nothing.
fn connected() -> Model {
    let mut model = Model::new(engine(), false);
    assert!(
        model
            .apply(Update::Connected(crate::client::ours()))
            .is_empty()
    );
    model
}

#[test]
fn the_window_starts_busy_or_waiting_for_the_password() {
    let page = Model::new(engine(), false).page();
    assert_eq!(page.heading, "Starting");
    assert_eq!(page.busy.as_deref(), Some("Starting"));
    let page = Model::new(engine(), true).page();
    assert_eq!(page.heading, "Waiting for Your Password");
    assert_eq!(page.description, text::WAITING_FOR_PASSWORD_WHY);
    assert!(page.busy.is_some());
}

#[test]
fn the_decoys_main_page_offers_its_tools_and_no_emergency() {
    let page = connected().page();
    assert_eq!(page.heading, text::DECOY_HEADING);
    assert_eq!(page.description, text::DECOY_WHAT);
    assert_eq!(page.action, None);
    assert!(!page.emergency, "no session runs to end");
    let mut model = connected();
    assert_eq!(model.emergency(), None);
}

#[test]
fn a_hidden_session_asks_for_its_status_and_shows_the_emergency() {
    let mut model = Model::new(engine(), false).in_kexec_session(true);
    assert_eq!(
        model.apply(Update::Connected(crate::client::ours())),
        [Ask::Session(crate::worker::SessionAsk::Status)]
    );
    assert!(model.page().emergency);
    assert_eq!(
        model.emergency(),
        Some(Effect::Emergency(crate::emergency::Finish::PowerOff))
    );
}

fn ended(failure: Failure) -> Page {
    let mut model = connected();
    model.apply(Update::Ended(failure));
    model.page()
}

#[test]
fn every_end_of_the_session_says_what_happened_and_what_fixes_it() {
    let hello = |engine: &str| Hello {
        protocol: 1,
        engine: engine.to_string(),
    };
    let page = ended(Failure::Mismatch {
        window: hello("0.4.0"),
        engine: hello("0.3.0"),
    });
    assert_eq!(page.heading, "Different Releases");
    assert!(
        page.description.contains("release 0.4.0") && page.description.contains("release 0.3.0")
    );
    assert_eq!(page.note, "Nothing was changed.");
    assert_eq!(page.fix, text::MISMATCH_FIX);

    let page = ended(Failure::Refused(ProtocolError {
        code: ErrorCode::Malformed,
        message: "not a request".to_string(),
    }));
    assert_eq!(
        (page.heading.as_str(), page.description.as_str()),
        ("Request Refused", "Not a request.")
    );

    let page = ended(Failure::Lost { in_flight: true });
    assert_eq!(page.heading, "Connection Lost");
    assert_eq!(page.note, text::LOST_IN_FLIGHT);
    assert_eq!(
        page.fix,
        "Open a terminal and run: sudo /mnt/data/nails gui"
    );
    assert_eq!(
        ended(Failure::Lost { in_flight: false }).note,
        "Nothing was changed."
    );

    let page = ended(Failure::PasswordUnavailable);
    assert_eq!(page.heading, "Password Needed");
    assert_eq!(page.description, text::PASSWORD_NEEDED_WHY);

    let page = ended(Failure::NotStarted(
        "pkexec could not be started".to_string(),
    ));
    assert_eq!(
        page.description,
        "The window could not start its controls: pkexec could not be started."
    );

    assert_eq!(
        ended(Failure::Unreadable("x".to_string())).heading,
        "Unexpected Answer"
    );

    for failure in [
        Failure::Lost { in_flight: false },
        Failure::PasswordUnavailable,
    ] {
        let page = ended(failure);
        assert!(
            page.urgent && page.action.is_none() && page.busy.is_none(),
            "{page:?}"
        );
    }
}

#[test]
fn a_dismissed_password_dialog_closes_the_window_and_nothing_else_does() {
    let mut model = Model::new(engine(), true);
    assert!(!model.quits());
    model.apply(Update::Ended(Failure::PasswordDismissed));
    assert!(model.quits());
    let mut model = Model::new(engine(), true);
    model.apply(Update::Ended(Failure::PasswordUnavailable));
    assert!(!model.quits());
}

fn kexec_plan() -> PlanData {
    PlanData::Kexec(KexecPlanData {
        lines: vec!["check: passed".to_string()],
        question: "Type yes to go on:".to_string(),
        token: "0".repeat(32),
    })
}

#[test]
fn a_plan_no_tool_asked_for_is_dropped_at_once() {
    let mut model = connected();
    assert_eq!(
        model.apply(Update::Planned(kexec_plan())),
        vec![Ask::Withdraw]
    );
    assert_eq!(model.page().question, None);
}

#[test]
fn a_session_that_ends_takes_the_page_with_it() {
    let mut model = connected();
    model.apply(Update::Ended(Failure::Lost { in_flight: false }));
    assert_eq!(model.page().question, None);
    assert_eq!(model.page().heading, "Connection Lost");
}
