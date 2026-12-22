// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! Activating from the window, on Slint's headless platform: Activate… on a
//! ready page, the question with the plan's own lines, the steps as they
//! stream, Cancel and Escape before the point of no return, the Logging Out
//! page that takes no input, and a risk allowed only behind its typed word.

mod screen;
mod support;

use i_slint_backend_testing::{AccessibleLiveness, AccessibleRole};
use nails_api::Event;
use nails_api::protocol::{ActivateArgs, ActivatePlanData, CheckArgs};
use nails_gui::client::{Answer, Plan, PlanData, ours};
use nails_gui::text;
use nails_gui::worker::{Ask, Kind, Update};
use screen::Screen;
use serde_json::{Value, json};
use slint::platform::Key;

fn answered(kind: Kind, envelope: Value) -> Update {
    Update::Answered(kind, Answer { exit: 0, envelope })
}

/// A decoy whose check gave `checks`, `failed` of them failed, in a window
/// tall enough for all its rows, however long the fonts at hand make them.
fn decoy(checks: Value, failed: usize) -> Screen {
    let screen = Screen::new(false);
    screen.tall();
    screen.update(Update::Connected(ours()));
    screen.update(answered(
        Kind::Status,
        json!({"schema_version": 2, "command": "status", "ok": true,
            "data": {"place": "decoy", "attention": null, "hidden_root": "/mnt/data"}}),
    ));
    screen.update(Update::Running(Kind::Check));
    screen.update(answered(
        Kind::Check,
        json!({"schema_version": 2, "command": "check", "ok": failed == 0, "data": {
            "ready": failed == 0, "checks": checks,
            "summary": {"passed": 1, "warnings": 0, "failed": failed}}}),
    ));
    screen.asks();
    screen
}

fn ready() -> Screen {
    decoy(
        json!([{"name": "swap", "status": "pass", "message": "swap is off"}]),
        0,
    )
}

/// A decoy that keeps a persistent record, which can be allowed.
fn persistent() -> Screen {
    decoy(
        json!([{"name": "decoy-persistence", "status": "fail",
            "message": "decoy keeps a persistent record of the hidden session: a journal on disk",
            "remediation": "make the decoy amnesic, or pass --allow-persistent-decoy",
            "allowable": "persistent_decoy"}]),
        1,
    )
}

/// `screen` with its activation's question open.
fn asked(screen: &Screen) {
    screen
        .find_with(text::ACTIVATE, AccessibleRole::Button)
        .invoke_accessible_default_action();
    assert_eq!(
        screen.asks(),
        vec![Ask::Plan(Plan::Activate(ActivateArgs::default()))]
    );
    screen.update(Update::Running(Kind::Plan));
    screen.update(Update::Planned(PlanData::Activate(ActivatePlanData {
        warning: None,
        defaults_notice: None,
        builds_hidden_system: true,
        advisories: Vec::new(),
        token: "0".repeat(32),
    })));
}

/// `screen` with its activation confirmed and its apply running.
fn activating(screen: &Screen) {
    asked(screen);
    screen
        .find_with(text::LOG_OUT_AND_ACTIVATE, AccessibleRole::Button)
        .invoke_accessible_default_action();
    assert!(matches!(screen.asks().as_slice(), [Ask::Apply(_)]));
    screen.update(Update::Running(Kind::Apply));
}

fn step(label: &str, index: u32) -> Update {
    Update::Event(Event::Step {
        phase: "x".to_string(),
        label: label.to_string(),
        index,
        total: 6,
    })
}

/// The state each step row shows, by its label.
fn step_state(screen: &Screen, label: &str) -> String {
    screen
        .find_with(label, AccessibleRole::ListItem)
        .accessible_description()
        .unwrap_or_default()
        .to_string()
}

#[test]
fn a_ready_page_activates_through_a_question_that_starts_on_cancel() {
    let screen = ready();
    assert!(screen.shows(text::READY));
    assert_eq!(
        screen.labels(AccessibleRole::Button),
        [
            "Close",
            text::VERIFY,
            text::REHEARSAL,
            text::DISCARD,
            text::SET_UP,
            text::ACTIVATION_OPTIONS,
            text::ACTIVATE
        ]
    );
    asked(&screen);
    let dialog = screen.find_with(text::ACTIVATE_QUESTION, AccessibleRole::Groupbox);
    let body = dialog.accessible_description().unwrap_or_default();
    assert_eq!(
        body.lines().collect::<Vec<_>>(),
        [text::ACTIVATE_CONSEQUENCE, text::BUILDS_HIDDEN_SYSTEM]
    );
    assert_eq!(screen.focused(), "Cancel");
    // Return on Cancel, where the focus starts, withdraws the plan.
    screen.press(Key::Return);
    assert_eq!(screen.asks(), vec![Ask::Withdraw]);
    assert!(!screen.window.get_question_open());
}

#[test]
fn the_steps_show_as_they_stream_and_cancel_hangs_up_on_the_helper() {
    let screen = ready();
    activating(&screen);
    assert!(screen.shows(text::ACTIVATING));
    assert!(screen.shows(text::ACTIVATING_WHERE));
    assert_eq!(step_state(&screen, text::STEP_CHECKING), "Now");
    screen.update(step("Staging the runtime", 1));
    assert_eq!(step_state(&screen, text::STEP_CHECKING), "Done");
    assert_eq!(step_state(&screen, "Staging the runtime"), "Now");
    let busy = screen.with_role(AccessibleRole::ProgressIndicator);
    assert_eq!(
        busy[0].accessible_label().as_deref(),
        Some("Staging the runtime")
    );

    screen
        .find_with(text::CANCEL, AccessibleRole::Button)
        .invoke_accessible_default_action();
    assert_eq!(screen.hang_ups(), 1);
    assert!(screen.asks().is_empty(), "a cancel is no request");
    assert_eq!(screen.labels(AccessibleRole::Button), ["Close"]);
    let busy = screen.with_role(AccessibleRole::ProgressIndicator);
    assert_eq!(
        busy[0].accessible_label().as_deref(),
        Some(text::CANCELLING)
    );

    screen.update(answered(
        Kind::Apply,
        json!({"schema_version": 2, "command": "activate", "ok": false, "error": {
            "code": "cancelled", "message": "Activation cancelled; nothing was changed.", "next": null}}),
    ));
    assert!(screen.shows(text::ACTIVATION_CANCELLED));
    assert!(screen.shows("Activation cancelled; nothing was changed."));
    assert!(screen.shows(&text::open_again(Some(std::path::Path::new(
        "/mnt/data/nails"
    )))));
    assert_eq!(screen.labels(AccessibleRole::Button), ["Close"]);
    assert!(screen.asks().is_empty());
}

#[test]
fn escape_cancels_before_the_point_of_no_return_and_only_once() {
    let screen = ready();
    activating(&screen);
    screen.press(Key::Escape);
    assert_eq!(screen.hang_ups(), 1);
    screen.press(Key::Escape);
    assert_eq!(screen.hang_ups(), 1);
    assert!(!screen.closed(), "Escape never closes the window");
}

#[test]
fn past_the_point_of_no_return_the_window_takes_no_input() {
    let screen = ready();
    activating(&screen);
    screen.update(step("Staging the runtime", 1));
    screen.update(Update::Event(Event::PointOfNoReturn));
    assert!(screen.shows(text::LOGGING_OUT));
    assert!(screen.shows(text::LOG_IN_AGAIN));
    let heading = screen.find_with(text::LOGGING_OUT, AccessibleRole::Text);
    assert_eq!(
        heading.accessible_live_region(),
        Some(AccessibleLiveness::Assertive)
    );
    assert!(screen.with_role(AccessibleRole::ListItem).is_empty());
    // Not even the window's Close acts.
    assert_eq!(screen.labels(AccessibleRole::Button), ["Close"]);
    let close = screen.find_with("Close", AccessibleRole::Button);
    assert_eq!(close.accessible_enabled(), Some(false));
    close.invoke_accessible_default_action();
    for key in [Key::Escape, Key::Tab, Key::Return, Key::Space, Key::Backtab] {
        screen.press(key);
    }
    assert_eq!(screen.hang_ups(), 0);
    assert!(screen.asks().is_empty());
    assert!(!screen.closed());
    // The switch ends the session, and the page stays.
    screen.update(answered(
        Kind::Apply,
        json!({"command": "activate", "ok": true, "data": {"status": "entering"}}),
    ));
    screen.update(Update::Ended(nails_gui::worker::Failure::Lost {
        in_flight: false,
    }));
    assert!(screen.shows(text::LOGGING_OUT));
}

#[test]
fn a_risk_is_allowed_only_once_its_word_is_typed() {
    let screen = persistent();
    assert!(screen.shows(text::NOT_READY));
    screen
        .find_with(text::ALLOW, AccessibleRole::Button)
        .invoke_accessible_default_action();
    let dialog = screen.find_with(text::ALLOW_QUESTION, AccessibleRole::Groupbox);
    assert_eq!(
        dialog.accessible_description().as_deref(),
        Some(
            "Decoy keeps a persistent record of the hidden session: a journal on disk.\n\
             This is allowed for one activation only."
        )
    );
    let prompt = text::type_to_continue(text::ALLOW_WORD);
    screen.find_with(&prompt, AccessibleRole::TextInput);
    assert_eq!(screen.focused(), prompt, "the field takes the focus");
    let allow = || screen.find_with(text::ALLOW_CONFIRM, AccessibleRole::Button);
    assert_eq!(allow().accessible_enabled(), Some(false));
    allow().invoke_accessible_default_action();
    assert!(screen.asks().is_empty(), "no click allows it");

    screen.type_text("Allo");
    assert_eq!(allow().accessible_enabled(), Some(false));
    screen.type_text("w ");
    assert_eq!(allow().accessible_enabled(), Some(true));
    allow().invoke_accessible_default_action();
    assert_eq!(
        screen.asks(),
        vec![Ask::Check(CheckArgs {
            allow_persistent_decoy: true,
            ..CheckArgs::default()
        })]
    );
    assert!(!screen.window.get_question_open());

    // The check with the flag passes, and the page names what was allowed.
    screen.update(Update::Running(Kind::Check));
    screen.update(answered(
        Kind::Check,
        json!({"schema_version": 2, "command": "check", "ok": true, "data": {
            "ready": true,
            "checks": [{"name": "decoy-persistence", "status": "warn", "message": "allowed for this run"}],
            "summary": {"passed": 0, "warnings": 1, "failed": 0}}}),
    ));
    let fact = screen.find_with(text::FACT_ALLOWED, AccessibleRole::ListItem);
    assert_eq!(
        fact.accessible_description().as_deref(),
        Some(text::RISK_PERSISTENT_DECOY)
    );
    screen
        .find_with(text::ACTIVATE, AccessibleRole::Button)
        .invoke_accessible_default_action();
    assert_eq!(
        screen.asks(),
        vec![Ask::Plan(Plan::Activate(ActivateArgs {
            allow_persistent_decoy: true,
            ..ActivateArgs::default()
        }))]
    );
}

#[test]
fn the_field_takes_a_value_from_a_screen_reader_too() {
    let screen = persistent();
    screen
        .find_with(text::ALLOW, AccessibleRole::Button)
        .invoke_accessible_default_action();
    let prompt = text::type_to_continue(text::ALLOW_WORD);
    screen
        .find_with(&prompt, AccessibleRole::TextInput)
        .set_accessible_value("ALLOW");
    let allow = screen.find_with(text::ALLOW_CONFIRM, AccessibleRole::Button);
    assert_eq!(allow.accessible_enabled(), Some(true));
}

#[test]
fn the_typed_question_keeps_the_keyboard_and_escape_cancels_it() {
    let screen = persistent();
    screen
        .find_with(text::ALLOW, AccessibleRole::Button)
        .invoke_accessible_default_action();
    let prompt = text::type_to_continue(text::ALLOW_WORD);
    // Allow waits for the word, so the keyboard skips it.
    let walk = screen.walk(Key::Tab, 3);
    assert_eq!(walk, ["Cancel", prompt.as_str(), "Cancel"]);
    screen.press(Key::Tab);
    screen.type_text("allow");
    let walk = screen.walk(Key::Tab, 3);
    assert_eq!(walk, ["Cancel", text::ALLOW_CONFIRM, prompt.as_str()]);
    // Return in the field does not confirm.
    screen.press(Key::Return);
    assert!(screen.asks().is_empty());
    assert!(screen.window.get_question_open());
    screen.press(Key::Escape);
    assert!(!screen.window.get_question_open());
    assert!(screen.asks().is_empty(), "Escape allows nothing");
    // The row still offers it.
    screen.find_with(text::ALLOW, AccessibleRole::Button);
}

#[test]
fn a_problem_that_can_be_allowed_is_followed_by_its_button_in_the_tab_order() {
    let screen = persistent();
    let row = format!(
        "Failed: {}",
        "Decoy keeps a persistent record of the hidden session: a journal on disk."
    );
    let walk = screen.walk(Key::Tab, 5);
    assert_eq!(
        walk,
        [
            "Hidden volume",
            "This computer",
            row.as_str(),
            text::ALLOW,
            text::VERIFY
        ]
    );
}

/// The risks the entry does not refuse open the question, each with its
/// fix, as the CLI writes them before it asks to log out: here the package
/// drift the helper found on a recorded volume.
#[test]
fn the_question_opens_with_the_advisories_of_the_plan() {
    let screen = ready();
    screen
        .find_with(text::ACTIVATE, AccessibleRole::Button)
        .invoke_accessible_default_action();
    screen.asks();
    let recorded = support::fixture("activate-plan-advisory");
    screen.update(Update::Planned(PlanData::Activate(
        serde_json::from_value(recorded["data"].clone()).unwrap(),
    )));
    let dialog = screen.find_with(text::ACTIVATE_QUESTION, AccessibleRole::Groupbox);
    let body = dialog.accessible_description().unwrap_or_default();
    let lines: Vec<&str> = body.lines().collect();
    assert!(
        lines[0].starts_with("The decoy installed, updated or removed 1 package"),
        "{lines:?}"
    );
    assert!(lines[1].starts_with("In a hidden session, run sudo apt-get update"));
    assert_eq!(lines[2], text::ACTIVATE_CONSEQUENCE);
    assert_eq!(screen.focused(), "Cancel", "the focus starts on Cancel");
}

/// A decoy whose check gave the envelope recorded as `name`, in a window
/// tall enough for all its rows, however long the fonts at hand make them.
fn decoy_recorded(name: &str) -> Screen {
    let screen = Screen::new(false);
    screen.tall();
    screen.update(Update::Connected(ours()));
    screen.update(answered(Kind::Status, support::fixture("status-decoy")));
    screen.update(Update::Running(Kind::Check));
    screen.update(answered(Kind::Check, support::fixture(name)));
    screen.asks();
    screen
}

/// The buttons that allow a refused check for one activation, in the page's
/// order.
fn allow_buttons(screen: &Screen) -> Vec<i_slint_backend_testing::ElementHandle> {
    screen
        .with_role(AccessibleRole::Button)
        .into_iter()
        .filter(|button| button.accessible_label().as_deref() == Some(text::ALLOW))
        .collect()
}

/// A hidden volume that binds a folder of this computer's disk, which the
/// check refuses and names `--allow-decoy-storage` for, as the real helper
/// answered on the build server: its row has the button, as the persistent
/// record the same decoy keeps does and no other refusal; the word comes
/// first; the next check carries the flag and turns the refusal into a
/// warning.
#[test]
fn a_hidden_volume_on_this_computers_disk_is_allowed_with_the_typed_word() {
    let screen = decoy_recorded("check-decoy-storage");
    let buttons = allow_buttons(&screen);
    assert_eq!(buttons.len(), 2, "the hidden volume's and the record's");
    buttons[0].invoke_accessible_default_action();
    let dialog = screen.find_with(text::ALLOW_QUESTION, AccessibleRole::Groupbox);
    let body = dialog.accessible_description().unwrap_or_default();
    assert!(
        body.starts_with(
            "/mnt/data is not a volume of its own: it is a bind mount of a folder of /."
        ),
        "{body}"
    );
    let allow = screen.find_with(text::ALLOW_CONFIRM, AccessibleRole::Button);
    assert_eq!(
        allow.accessible_enabled(),
        Some(false),
        "the word comes first"
    );
    allow.invoke_accessible_default_action();
    assert!(screen.asks().is_empty(), "no click allows it");
    screen
        .find_with(
            &text::type_to_continue(text::ALLOW_WORD),
            AccessibleRole::TextInput,
        )
        .set_accessible_value("allow");
    allow.invoke_accessible_default_action();
    assert_eq!(
        screen.asks(),
        vec![Ask::Check(CheckArgs {
            allow_decoy_storage: true,
            ..CheckArgs::default()
        })]
    );

    screen.update(Update::Running(Kind::Check));
    screen.update(answered(
        Kind::Check,
        support::fixture("check-decoy-storage-allowed"),
    ));
    assert_eq!(
        allow_buttons(&screen).len(),
        1,
        "only the persistent record is left to allow"
    );
    let fact = screen.find_with(text::FACT_ALLOWED, AccessibleRole::ListItem);
    assert_eq!(
        fact.accessible_description().as_deref(),
        Some(text::RISK_DECOY_STORAGE)
    );
    assert!(
        screen
            .labels(AccessibleRole::ListItem)
            .iter()
            .any(|row| row.starts_with("Warning: --allow-decoy-storage: using /mnt/data although")),
        "{:?}",
        screen.labels(AccessibleRole::ListItem)
    );
}

/// The check's words, word for word, for a hidden volume on a disk the attach
/// gate cannot follow.
const OWN_VOLUME: &str = "Use a volume on a disk or partition of its own, or an encrypted volume \
                          opened from one: only such a volume can be told apart from this \
                          computer's own storage.";

/// A hidden volume on a network block device, which the check refuses and
/// names `--allow-decoy-storage` for, gets the button and the typed word as
/// any other storage of this computer's does; one on a ZFS volume, which no
/// flag accepts, gets none.
#[test]
fn a_served_disk_can_be_allowed_and_a_zfs_volume_cannot() {
    let screen = decoy(
        json!([{"name": "hidden-volume", "status": "fail",
            "message": "/mnt/data is not a volume of its own: it is stored on a network block \
                device, which a program can serve from a file on this computer's own disk",
            "remediation": format!("{OWN_VOLUME}\nIf the device keeps its data on storage this \
                computer does not use, read \"Where setup happens\" in the operator guide on \
                another device: opening it here leaves traces such as ~/.lesshst."),
            "allowable": "decoy_storage"}]),
        1,
    );
    let buttons = allow_buttons(&screen);
    assert_eq!(buttons.len(), 1);
    buttons[0].invoke_accessible_default_action();
    screen
        .find_with(
            &text::type_to_continue(text::ALLOW_WORD),
            AccessibleRole::TextInput,
        )
        .set_accessible_value("allow");
    screen
        .find_with(text::ALLOW_CONFIRM, AccessibleRole::Button)
        .invoke_accessible_default_action();
    assert_eq!(
        screen.asks(),
        vec![Ask::Check(CheckArgs {
            allow_decoy_storage: true,
            ..CheckArgs::default()
        })]
    );

    let screen = decoy(
        json!([{"name": "hidden-volume", "status": "fail",
            "message": "/mnt/data is stored on a ZFS volume, which shows no disk it stores its \
                data on, so where it lives cannot be told",
            "remediation": OWN_VOLUME}]),
        1,
    );
    assert!(allow_buttons(&screen).is_empty());
}

/// Discards over the hidden volume, which the check refuses and the CLI's
/// `--allow-discards` accepts for one run, get the same button and the same
/// typed word as a persistent record; the next check carries the flag. The
/// row is the engine's refusal word for word.
#[test]
fn discards_over_the_hidden_volume_are_allowed_with_the_typed_word() {
    let screen = decoy(
        json!([{"name": "backend-detect", "status": "fail",
            "message": "Discards are enabled over the hidden volume. Forwarding TRIM to the \
                physical device leaves a readable map of used and free blocks there, so a volume \
                that should look like uniform random data no longer does, and writing an outer \
                volume with discards on can destroy a hidden volume inside it.",
            "remediation": "Re-open the hidden volume with discards off. A LUKS2 header that \
                stores the flag keeps enabling them: run `cryptsetup refresh --persistent` \
                without `--allow-discards`, then check that `cryptsetup luksDump` reports \
                `(no flags)`. See docs/backends.md.",
            "allowable": "discards"}]),
        1,
    );
    screen
        .find_with(text::ALLOW, AccessibleRole::Button)
        .invoke_accessible_default_action();
    let allow = screen.find_with(text::ALLOW_CONFIRM, AccessibleRole::Button);
    assert_eq!(
        allow.accessible_enabled(),
        Some(false),
        "the word comes first"
    );
    let prompt = text::type_to_continue(text::ALLOW_WORD);
    screen
        .find_with(&prompt, AccessibleRole::TextInput)
        .set_accessible_value("allow");
    assert_eq!(allow.accessible_enabled(), Some(true));
    allow.invoke_accessible_default_action();
    assert_eq!(
        screen.asks(),
        vec![Ask::Check(CheckArgs {
            allow_discards: true,
            ..CheckArgs::default()
        })]
    );
}
