// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! The window's tools on Slint's headless platform: the rows of the main
//! page that open them, Back and Escape, the pages of Verify from envelopes
//! recorded from the real CLI (which the helper answers with word for
//! word), and the clone page's password fields.

mod screen;
mod support;

use i_slint_backend_testing::{AccessibleLiveness, AccessibleRole};
use nails_api::protocol::VerifyArgs;
use nails_gui::client::{Answer, ours};
use nails_gui::text;
use nails_gui::worker::{Ask, Kind, Update};
use screen::Screen;
use serde_json::{Value, json};
use slint::platform::Key;
use support::fixture;

fn answered(kind: Kind, exit: u8, envelope: Value) -> Update {
    Update::Answered(kind, Answer { exit, envelope })
}

/// A decoy's window, connected.
fn decoy() -> Screen {
    let screen = Screen::new(false);
    screen.tall();
    screen.update(Update::Connected(ours()));
    assert!(screen.asks().is_empty(), "the decoy's page reads nothing");
    screen
}

/// Press the button labelled `label`.
fn press(screen: &Screen, label: &str) {
    screen
        .find_with(label, AccessibleRole::Button)
        .invoke_accessible_default_action();
}

#[test]
fn a_tools_row_opens_its_page_and_back_returns_to_the_session() {
    let screen = decoy();
    let row = screen.find_with(text::VERIFY, AccessibleRole::Button);
    assert_eq!(
        row.accessible_description().as_deref(),
        Some(text::VERIFY_WHAT)
    );
    row.invoke_accessible_default_action();
    assert!(screen.asks().is_empty(), "Verify waits for the person");
    assert!(screen.shows(text::VERIFY_WHAT));
    assert_eq!(
        screen.labels(AccessibleRole::Button),
        [
            "Close",
            text::BACK,
            text::SCAN_IMAGE_ROW,
            text::VERIFY,
            text::DEEP_SCAN
        ]
    );
    // The focus starts again at the page's start: Back is the first stop.
    assert_eq!(screen.focused(), "");
    assert_eq!(screen.walk(Key::Tab, 1), [text::BACK]);

    screen.press(Key::Return);
    assert!(screen.asks().is_empty());
    assert!(screen.shows(text::DECOY_HEADING), "the main page again");

    // Escape goes back too.
    press(&screen, text::VERIFY);
    screen.press(Key::Escape);
    assert!(screen.asks().is_empty());
    assert!(screen.shows(text::DECOY_HEADING));
}

#[test]
fn verify_runs_and_shows_the_verdict_what_it_found_and_what_it_did_not_check() {
    let screen = decoy();
    press(&screen, text::VERIFY);
    press(&screen, text::VERIFY);
    assert_eq!(screen.asks(), vec![Ask::Verify(VerifyArgs::default())]);
    screen.update(Update::Running(Kind::Verify));
    let busy = screen.with_role(AccessibleRole::ProgressIndicator);
    assert_eq!(
        busy[0].accessible_label().as_deref(),
        Some(text::LOOKING_FOR_TRACES)
    );
    // Nothing acts while it runs but Close.
    assert_eq!(screen.labels(AccessibleRole::Button), ["Close"]);

    screen.update(answered(Kind::Verify, 11, fixture("verify-findings")));
    let heading = screen.find_with(text::TRACES_FOUND, AccessibleRole::Text);
    assert_eq!(
        heading.accessible_live_region(),
        Some(AccessibleLiveness::Assertive)
    );
    assert!(screen.shows(text::GROUP_FOUND));
    assert!(screen.shows(text::GROUP_NOT_CHECKED_RUN));
    let trace = screen.find_with(
        "Critical: Artifact file found: /mnt/nails-pivot.",
        AccessibleRole::ListItem,
    );
    assert_eq!(
        trace.accessible_description().as_deref(),
        Some("Fix: Trace on the decoy filesystem; remove it: rm -rf /mnt/nails-pivot")
    );
    screen.find_with(
        "Not checked: The systemd journal (not searched by verify).",
        AccessibleRole::ListItem,
    );

    press(&screen, text::DEEP_SCAN);
    assert_eq!(
        screen.asks(),
        vec![Ask::Verify(VerifyArgs {
            deep: true,
            ..VerifyArgs::default()
        })]
    );
}

#[test]
fn a_clean_verify_says_it_is_no_proof() {
    let screen = decoy();
    press(&screen, text::VERIFY);
    press(&screen, text::VERIFY);
    screen.update(answered(Kind::Verify, 0, fixture("verify-clean")));
    assert!(screen.shows(text::NO_KNOWN_TRACES));
    assert!(screen.shows(
        "A standard scan of 2 checks found no known trace. This is not proof that there is none."
    ));
    assert!(!screen.shows(text::GROUP_FOUND));
    assert!(screen.shows(text::GROUP_NOT_CHECKED_RUN));
    assert!(screen.shows(text::VERIFY_AGAIN));
}

fn type_into(screen: &Screen, label: &str, typed: &str) {
    while screen.focused() != label {
        screen.press(Key::Tab);
    }
    screen.type_text(typed);
}

/// Scan an Image, from Verify's page: the mounted image's field, the
/// examiner's view as a switch a screen reader reads as one, and the disk's
/// field once that view is on; the scan asks for an offline verify of them.
#[test]
fn scan_an_image_takes_its_paths_and_the_examiners_view() {
    let screen = decoy();
    press(&screen, text::VERIFY);
    press(&screen, text::SCAN_IMAGE_ROW);
    assert!(screen.shows(text::SCAN_IMAGE_WHAT));
    let scan = || screen.find_with(text::SCAN_IMAGE_ACTION, AccessibleRole::Button);
    assert_eq!(
        scan().accessible_enabled(),
        Some(false),
        "a path comes first"
    );
    type_into(&screen, text::FIELD_IMAGE_ROOT, "/mnt/decoy");
    assert!(
        !screen.shows(text::FIELD_DISK),
        "only with the examiner's view"
    );
    let switch = screen.find_with(text::SWITCH_EXAMINER, AccessibleRole::Switch);
    assert_eq!(switch.accessible_checked(), Some(false));
    switch.invoke_accessible_default_action();
    let switch = screen.find_with(text::SWITCH_EXAMINER, AccessibleRole::Switch);
    assert_eq!(switch.accessible_checked(), Some(true));
    type_into(&screen, text::FIELD_DISK, "/mnt/decoy.img");
    assert_eq!(scan().accessible_enabled(), Some(true));
    scan().invoke_accessible_default_action();
    assert_eq!(
        screen.asks(),
        [Ask::Verify(VerifyArgs {
            offline: true,
            root: Some("/mnt/decoy".to_string()),
            examiner: true,
            disk: Some("/mnt/decoy.img".to_string()),
            ..VerifyArgs::default()
        })]
    );
}

/// A tool's own page opened from the keyboard starts its focus again at the
/// page's start, as a new page does: here Scan an Image, from its row.
#[test]
fn a_tools_own_page_opened_from_the_keyboard_starts_its_focus_again() {
    let screen = decoy();
    press(&screen, text::VERIFY);
    while screen.focused() != text::SCAN_IMAGE_ROW {
        screen.press(Key::Tab);
    }
    screen.press(Key::Return);
    assert!(screen.shows(text::SCAN_IMAGE_WHAT));
    assert_eq!(screen.focused(), "");
    assert_eq!(screen.walk(Key::Tab, 1), [text::BACK]);
}

/// The clone page of a decoy whose swap check passed.
fn clone_page() -> Screen {
    let model =
        nails_gui::model::Model::new(Some(std::path::PathBuf::from("/mnt/data/nails")), false)
            .offering_kexec(true);
    let screen = Screen::with(model);
    screen.tall();
    screen.update(Update::Connected(ours()));
    screen.asks();
    press(&screen, text::KEXEC_CLONE);
    screen.update(answered(
        Kind::KexecSwapCheck,
        0,
        json!({"schema_version": 2, "command": "kexec_swap_check", "ok": true,
            "data": {"lines": ["no swap on a disk"], "code": 0}}),
    ));
    screen
}

/// Hold Control and press `key`.
fn chord(screen: &Screen, key: &str) {
    use slint::ComponentHandle;
    use slint::platform::WindowEvent;
    let control: slint::SharedString = Key::Control.into();
    let key: slint::SharedString = key.into();
    let window = screen.window.window();
    window.dispatch_event(WindowEvent::KeyPressed {
        text: control.clone(),
    });
    window.dispatch_event(WindowEvent::KeyPressed { text: key.clone() });
    window.dispatch_event(WindowEvent::KeyReleased { text: key });
    window.dispatch_event(WindowEvent::KeyReleased { text: control });
}

/// What is typed into a password field never reaches the clipboard: select
/// all, copy and cut there, then paste into the folders field, which shows
/// what the clipboard holds.
#[test]
fn a_password_typed_never_reaches_the_clipboard() {
    let screen = clone_page();
    type_into(&screen, text::FIELD_KEXEC_PASSWORD, "s3cret-pw");
    chord(&screen, "a");
    chord(&screen, "c");
    chord(&screen, "x");
    type_into(&screen, text::FIELD_KEXEC_WITH, "");
    chord(&screen, "v");
    let with = screen.find_with(text::FIELD_KEXEC_WITH, AccessibleRole::TextInput);
    let pasted = with.accessible_value().unwrap_or_default();
    assert!(!pasted.contains("s3cret-pw"), "{pasted:?}");
}

/// The window draws the password fields as dots.
#[test]
fn the_password_fields_are_drawn_as_secret() {
    let screen = clone_page();
    assert!(screen.window.get_more_fields_secret());
    screen.find_with(text::FIELD_KEXEC_PASSWORD, AccessibleRole::TextInput);
    screen.find_with(text::FIELD_KEXEC_PASSWORD_AGAIN, AccessibleRole::TextInput);
}
