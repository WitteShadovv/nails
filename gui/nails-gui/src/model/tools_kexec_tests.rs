// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! Enter by Restart through the model: Check, the question, the apply, and
//! every way a run refuses.

use std::path::PathBuf;

use nails_api::Event;
use nails_api::protocol::{KexecArgs, KexecPlanData};
use serde_json::{Value, json};

use super::*;
use crate::client::{Answer, Plan, PlanData};
use crate::kexec_lines;
use crate::model::View;
use crate::worker::{Ask, Failure, Kind, Update};

const QUESTION: &str = "This system shuts down now and the volume closes. Save your work first: what is not saved is lost. Type yes to go on:";

fn answered(kind: Kind, envelope: Value) -> Update {
    let exit = u8::from(envelope["ok"] != true);
    Update::Answered(kind, Answer { exit, envelope })
}

fn decoy() -> Model {
    let mut model = Model::new(Some(PathBuf::from("/mnt/data/nails")), false).offering_kexec(true);
    model.apply(Update::Connected(crate::client::ours()));
    model
}

/// The decoy's window with Enter by Restart open.
fn opened() -> Model {
    let mut model = decoy();
    let index = model
        .page()
        .links
        .iter()
        .position(|link| link.tool == ToolKind::Kexec)
        .expect("Enter by Restart is offered on the decoy");
    // The page reads the entry journal first.
    assert_eq!(model.open(index), Some(Ask::KexecStatus));
    assert_eq!(model.page().view, View::Tool(ToolKind::Kexec));
    model
}

fn plan_asked(effect: Option<Effect>) {
    assert_eq!(
        effect,
        Some(Effect::Ask(Ask::Plan(Plan::Kexec(KexecArgs::default()))))
    );
}

fn holds(lines: &[&str]) -> Update {
    Update::Planned(PlanData::Kexec(KexecPlanData {
        lines: lines.iter().map(|line| (*line).to_string()).collect(),
        question: QUESTION.to_string(),
        token: "ab".repeat(16),
    }))
}

fn ended(command: &str, code: Option<i32>, lines: &[&str]) -> Value {
    json!({"schema_version": 2, "command": command, "ok": code == Some(0),
        "data": {"lines": lines, "code": code}})
}

fn rows(model: &Model, title: &str) -> Vec<(String, String, String)> {
    model
        .page()
        .groups
        .iter()
        .filter(|group| group.title == title)
        .flat_map(|group| &group.rows)
        .map(|row| (row.word.clone(), row.message.clone(), row.fix.clone()))
        .collect()
}

#[test]
fn check_withdraws_the_plan_at_the_question_without_asking() {
    let mut model = opened();
    plan_asked(model.secondary());
    model.apply(Update::Running(Kind::Plan));
    assert_eq!(model.page().busy.as_deref(), Some(text::KEXEC_CHECKING));
    let asks = model.apply(holds(&["a note"]));
    assert_eq!(asks, [Ask::Withdraw], "Check answered the question");
    assert!(model.page().question.is_none());
    model.apply(Update::Withdrawn);
    assert_eq!(model.page().heading, text::KEXEC_CHECKED);
}

#[test]
fn enter_asks_the_programs_question_after_its_lines_and_applies_only_on_yes() {
    let mut model = opened();
    plan_asked(model.action());
    assert!(
        model
            .apply(holds(&[
                "The next start does not carry these start settings of this system:",
                "  quiet"
            ]))
            .is_empty()
    );
    let question = model.page().question.expect("the question");
    let body: Vec<&str> = question.body.lines().collect();
    assert_eq!(body.last(), Some(&QUESTION), "the question comes last");
    assert_eq!(
        body.first(),
        Some(&"The next start does not carry these start settings of this system:")
    );
    assert!(question.destructive);
    // Nothing but the answer moves the page while the question waits.
    assert_eq!(model.action(), None);
    assert!(matches!(model.answer(true), Some(Ask::Apply(_))));
}

#[test]
fn no_withdraws_and_says_the_volume_is_still_open() {
    let mut model = opened();
    plan_asked(model.action());
    model.apply(holds(&[]));
    assert_eq!(model.answer(false), Some(Ask::Withdraw));
    model.apply(Update::Withdrawn);
    let page = model.page();
    assert_eq!(page.heading, text::KEXEC_REFUSED);
    assert_eq!(page.note, text::KEXEC_NOT_CONFIRMED);
}

#[test]
fn a_refusal_shows_its_id_text_and_remedy() {
    let mut model = opened();
    plan_asked(model.secondary());
    model.apply(Update::Event(Event::KexecLine {
        text: "no IOMMU (iommu-off)".to_string(),
    }));
    model.apply(answered(
        Kind::Plan,
        ended("kexec_plan", Some(1), &["no IOMMU (iommu-off)"]),
    ));
    let page = model.page();
    assert_eq!(page.heading, text::KEXEC_REFUSED);
    assert!(page.urgent);
    assert_eq!(
        rows(&model, text::GROUP_REFUSALS),
        [(
            text::REFUSED_WORD.to_string(),
            "No IOMMU (iommu-off)".to_string(),
            crate::kexec_lines::remedy("iommu-off").unwrap().to_string()
        )]
    );
}

#[test]
fn an_unknown_refusal_shows_its_raw_line() {
    let mut model = opened();
    plan_asked(model.secondary());
    model.apply(answered(
        Kind::Plan,
        ended("kexec_plan", Some(1), &["a new thing (new-id)"]),
    ));
    assert_eq!(
        rows(&model, text::GROUP_REFUSALS),
        [(
            text::UNKNOWN_REFUSAL.to_string(),
            "a new thing (new-id)".to_string(),
            String::new()
        )]
    );
}

#[test]
fn a_kept_check_shows_as_a_refusal_with_its_remedy() {
    let mut model = opened();
    plan_asked(model.secondary());
    let lines = [
        "swap: refused: swap is on",
        "  fix: Turn swap off.",
        "refused by swap (kept-check)",
    ];
    model.apply(answered(Kind::Plan, ended("kexec_plan", Some(1), &lines)));
    let refusals = rows(&model, text::GROUP_REFUSALS);
    assert_eq!(refusals.len(), 2, "{refusals:?}");
    assert_eq!(refusals[0].2, "Turn swap off.");
}

#[test]
fn only_exit_code_zero_reads_as_entered() {
    for code in [Some(1), None] {
        let mut model = opened();
        plan_asked(model.secondary());
        // Lines that read like success decide nothing.
        model.apply(answered(
            Kind::Plan,
            ended("kexec_plan", code, &["ok", "passed"]),
        ));
        let page = model.page();
        assert_eq!(page.heading, text::KEXEC_REFUSED, "{code:?}");
        assert_eq!(page.note, text::kexec_failed(code));
        assert_eq!(page.action, Some(text::KEXEC_ENTER));
    }
    let mut model = opened();
    plan_asked(model.action());
    model.apply(holds(&[]));
    assert!(matches!(model.answer(true), Some(Ask::Apply(_))));
    model.apply(Update::Running(Kind::Apply));
    assert_eq!(model.page().busy.as_deref(), Some(text::KEXEC_ENTERING));
    model.apply(answered(Kind::Apply, ended("kexec_apply", Some(0), &[])));
    let page = model.page();
    assert_eq!(page.heading, text::KEXEC_HANDED);
    assert_eq!(
        page.action, None,
        "an entry that handed over offers nothing more"
    );
}

#[test]
fn a_helper_that_refused_says_why() {
    let mut model = opened();
    plan_asked(model.secondary());
    model.apply(answered(
        Kind::Plan,
        json!({"schema_version": 2, "command": "kexec_plan", "ok": false,
            "error": {"code": "failed", "message": "nails cannot be opened", "next": null}}),
    ));
    let page = model.page();
    assert_eq!(page.heading, text::KEXEC_REFUSED);
    assert!(page.note.contains("cannot be opened"), "{}", page.note);
}

#[test]
fn lines_show_as_they_come() {
    let mut model = opened();
    plan_asked(model.secondary());
    model.apply(Update::Running(Kind::Plan));
    model.apply(Update::Event(Event::KexecLine {
        text: "the firmware may date this".to_string(),
    }));
    assert_eq!(
        rows(&model, text::GROUP_KEXEC_LINES),
        [(
            text::SEVERITY_NOTE.to_string(),
            "the firmware may date this".to_string(),
            String::new()
        )]
    );
}

/// The renderer panics on a page of more than 32767 pixels, and with the
/// window went the run it showed.
#[test]
fn a_long_run_shows_its_newest_lines_and_every_warning() {
    let mut model = opened();
    plan_asked(model.secondary());
    model.apply(Update::Running(Kind::Plan));
    let mut said = vec![
        "First start with this kernel and firmware. Wait for the screen".to_string(),
        "no IOMMU (iommu-off)".to_string(),
    ];
    said.extend((1..=500).map(|line| format!("line {line}")));
    for text in said {
        model.apply(Update::Event(Event::KexecLine { text }));
    }
    let shown: Vec<String> = rows(&model, text::GROUP_KEXEC_LINES)
        .into_iter()
        .map(|row| row.1)
        .collect();
    let lines = shown.len() - 2;
    assert!((50..=100).contains(&lines), "{lines}");
    assert_eq!(
        shown[0],
        format!("{} earlier lines are not shown.", 500 - lines)
    );
    assert!(shown[1].starts_with("First start"), "{shown:?}");
    assert_eq!(shown[2], format!("line {}", 501 - lines));
    assert_eq!(shown.last().unwrap(), "line 500");
    assert_eq!(rows(&model, text::GROUP_REFUSALS).len(), 1);
}

/// Both ways the window sees its helper go: the pipe closed, or closed inside
/// a line, which leaves half of one.
fn gone() -> [Update; 2] {
    [
        Update::Ended(Failure::Lost { in_flight: true }),
        Update::Ended(Failure::Unreadable("half a line".to_string())),
    ]
}

/// The page asks for nothing and leads nowhere: the person waits.
fn only_waits(model: &mut Model) {
    let page = model.page();
    assert_eq!((page.action, page.secondary), (None, None));
    assert!(!page.back && page.field.is_none() && page.busy.is_none());
    assert_eq!(model.escape(), None);
    assert_eq!(model.page(), page, "Escape changed the page");
}

#[test]
fn a_connection_that_goes_after_the_entry_handed_over_is_the_shutdown() {
    for gone in gone() {
        let mut model = opened();
        plan_asked(model.action());
        model.apply(holds(&[]));
        model.answer(true);
        model.apply(Update::Running(Kind::Apply));
        model.apply(answered(Kind::Apply, ended("kexec_apply", Some(0), &[])));
        only_waits(&mut model);
        model.apply(gone);
        let page = model.page();
        assert_eq!(page.heading, text::KEXEC_HANDED);
        assert_eq!(page.note, text::KEXEC_HANDED_WHAT);
        assert!(!page.urgent && page.fix.is_empty(), "{page:?}");
        only_waits(&mut model);
    }
}

#[test]
fn a_connection_that_goes_after_the_yes_says_both_ways_it_can_have_gone() {
    for gone in gone() {
        let mut model = opened();
        model.apply(status(Some(0), &["No kernel is loaded."]));
        plan_asked(model.action());
        model.apply(holds(&["a note"]));
        model.answer(true);
        model.apply(Update::Running(Kind::Apply));
        model.apply(gone);
        let page = model.page();
        assert_eq!(page.heading, text::KEXEC_CUT_OFF);
        assert_eq!(page.description, text::KEXEC_CUT_OFF_ENTERING);
        assert_eq!(page.fix, text::KEXEC_CUT_OFF_STILL_HERE);
        assert!(!page.urgent, "a shutdown is no failure");
        assert_eq!(rows(&model, text::GROUP_KEXEC_LINES).len(), 1);
        assert!(rows(&model, text::GROUP_KEXEC_STATUS).is_empty());
        only_waits(&mut model);
    }
}

#[test]
fn a_connection_that_goes_during_the_unload_says_both_ways_too() {
    for gone in gone() {
        let mut model = left_loaded();
        model.action();
        assert_eq!(model.answer(true), Some(Ask::KexecCancel));
        model.apply(Update::Running(Kind::KexecCancel));
        model.apply(gone);
        let page = model.page();
        assert_eq!(page.heading, text::KEXEC_CUT_OFF);
        assert_eq!(page.description, text::KEXEC_CUT_OFF_CANCELLING);
        assert_eq!(page.fix, text::POWER_BUTTON_IF_STILL_ON);
        assert!(page.groups.is_empty(), "the lines are of the run before");
        only_waits(&mut model);
    }
}

/// Waiting would be wrong once the program said that nothing shuts down.
#[test]
fn a_connection_that_goes_after_a_failed_power_off_still_says_to_switch_off() {
    let mut model = opened();
    plan_asked(model.action());
    model.apply(holds(&[]));
    model.answer(true);
    model.apply(Update::Running(Kind::Apply));
    model.apply(Update::Event(Event::KexecLine {
        text: format!("{}: busy", kexec_lines::POWER_OFF_FAILED),
    }));
    model.apply(Update::Ended(Failure::Lost { in_flight: true }));
    let page = model.page();
    assert_eq!(page.heading, text::KEXEC_SWITCH_OFF);
    assert!(page.urgent);
}

#[test]
fn a_connection_that_goes_before_the_yes_is_lost() {
    let mut model = opened();
    plan_asked(model.action());
    model.apply(Update::Running(Kind::Plan));
    model.apply(Update::Ended(Failure::Lost { in_flight: true }));
    assert_eq!(model.page().heading, text::LOST);

    // At the question, with nothing answered.
    let mut model = opened();
    plan_asked(model.action());
    model.apply(holds(&[]));
    model.apply(Update::Ended(Failure::Lost { in_flight: false }));
    assert_eq!(model.page().heading, text::LOST);

    // A helper that refused is there, and said so.
    let mut model = opened();
    plan_asked(model.action());
    model.apply(holds(&[]));
    model.answer(true);
    model.apply(Update::Running(Kind::Apply));
    model.apply(Update::Ended(Failure::Refused(
        nails_api::protocol::ProtocolError {
            code: nails_api::protocol::ErrorCode::Malformed,
            message: "not a request".to_string(),
        },
    )));
    assert_eq!(model.page().heading, text::REFUSED);
}

#[test]
fn enter_by_restart_is_offered_only_where_nails_kexec_lies() {
    let mut model = Model::new(Some(PathBuf::from("/mnt/data/nails")), false);
    model.apply(Update::Connected(crate::client::ours()));
    assert!(
        model
            .page()
            .links
            .iter()
            .all(|link| link.tool != ToolKind::Kexec)
    );
    assert!(
        decoy()
            .page()
            .links
            .iter()
            .any(|link| link.tool == ToolKind::Kexec)
    );
}

#[test]
fn a_hidden_session_never_offers_enter_by_restart() {
    let mut model = Model::new(Some(PathBuf::from("/mnt/data/nails")), false)
        .in_kexec_session(true)
        .offering_kexec(true);
    model.apply(Update::Connected(crate::client::ours()));
    assert!(
        model
            .page()
            .links
            .iter()
            .all(|link| link.tool != ToolKind::Kexec)
    );
}

/// A run refused because a kernel an earlier entry left is loaded.
fn left_loaded() -> Model {
    let mut model = opened();
    plan_asked(model.secondary());
    model.apply(answered(
        Kind::Plan,
        ended(
            "kexec_plan",
            Some(1),
            &["a kernel is loaded already; run activate --cancel (kexec-loaded)"],
        ),
    ));
    model
}

#[test]
fn unload_is_offered_only_when_a_kernel_is_left_loaded() {
    // Not before any run, nor after another refusal.
    let mut model = opened();
    assert_eq!(model.page().action, Some(text::KEXEC_ENTER));
    plan_asked(model.secondary());
    model.apply(answered(
        Kind::Plan,
        ended("kexec_plan", Some(1), &["no IOMMU (iommu-off)"]),
    ));
    assert_eq!(model.page().action, Some(text::KEXEC_ENTER));
    // Lines alone never offer it: the run must have refused.
    let mut model = opened();
    plan_asked(model.action());
    model.apply(Update::Event(Event::KexecLine {
        text: "x (kexec-loaded)".to_string(),
    }));
    assert_eq!(model.page().action, Some(text::KEXEC_ENTER));
    // Offered once a kernel is left loaded.
    assert_eq!(left_loaded().page().action, Some(text::KEXEC_CANCEL));
}

#[test]
fn unload_asks_first_and_runs_only_on_yes() {
    let mut model = left_loaded();
    // The action only asks.
    assert_eq!(model.action(), None);
    let question = model.page().question.expect("its question");
    assert_eq!(question.heading, text::KEXEC_CANCEL_QUESTION);
    assert!(question.destructive);
    assert_eq!(model.answer(false), None, "no ran the unload");
    assert!(model.page().question.is_none());
    model.action();
    assert_eq!(model.answer(true), Some(Ask::KexecCancel));
}

#[test]
fn an_unload_that_refused_shows_its_refusal() {
    let mut model = left_loaded();
    model.action();
    assert_eq!(model.answer(true), Some(Ask::KexecCancel));
    model.apply(Update::Running(Kind::KexecCancel));
    assert_eq!(model.page().busy.as_deref(), Some(text::KEXEC_CANCELLING));
    model.apply(answered(
        Kind::KexecCancel,
        ended(
            "kexec_cancel",
            Some(1),
            &["cannot tell whether a kernel is loaded; power off with emergency (cancel)"],
        ),
    ));
    let page = model.page();
    assert_eq!(page.heading, text::KEXEC_REFUSED);
    assert!(page.urgent);
    let refusals = rows(&model, text::GROUP_REFUSALS);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert!(refusals[0].1.ends_with("(cancel)"), "{refusals:?}");
    assert_eq!(refusals[0].2, crate::kexec_lines::remedy("cancel").unwrap());
}

#[test]
fn a_hidden_session_never_unloads() {
    let mut model = left_loaded().in_kexec_session(true);
    assert_eq!(model.page().action, None);
    assert_eq!(model.tool_action(text::KEXEC_CANCEL), None);
    assert!(model.page().question.is_none());
}

#[test]
fn an_unload_that_found_no_kernel_says_nothing_shut_down() {
    let mut model = left_loaded();
    model.action();
    assert_eq!(model.answer(true), Some(Ask::KexecCancel));
    model.apply(answered(
        Kind::KexecCancel,
        ended("kexec_cancel", Some(0), &[]),
    ));
    let page = model.page();
    assert_eq!(page.heading, text::KEXEC_NOTHING_LOADED);
    assert_eq!(page.note, text::KEXEC_NOTHING_LOADED_WHAT);
    assert!(!page.urgent);
    // The decoy's page as before: Enter and Check, no Unload.
    assert_eq!(page.action, Some(text::KEXEC_ENTER));
    assert_eq!(page.secondary, Some(text::KEXEC_CHECK));
}

#[test]
fn when_the_keys_may_be_in_memory_switching_off_is_the_only_instruction() {
    let mut model = opened();
    plan_asked(model.action());
    model.apply(holds(&[]));
    assert!(matches!(model.answer(true), Some(Ask::Apply(_))));
    model.apply(answered(
        Kind::Apply,
        ended(
            "kexec_apply",
            Some(1),
            &[
                "the guard is gone; the running kernel may hold the volume's keys by now (end)",
                "the power-off did not happen: EIO; switch this computer off by hand",
            ],
        ),
    ));
    let page = model.page();
    assert_eq!(page.heading, text::KEXEC_SWITCH_OFF);
    assert!(page.urgent);
    assert_eq!(
        page.action, None,
        "Enter offered while the keys may be in memory"
    );
    assert_eq!(page.secondary, None);
    let refusals = rows(&model, text::GROUP_REFUSALS);
    assert!(
        refusals.iter().any(|row| row.0 == text::SWITCH_OFF_WORD),
        "{refusals:?}"
    );
    assert!(rows(&model, text::GROUP_KEXEC_LINES).is_empty());
}

#[test]
fn a_second_press_before_the_first_answer_asks_for_nothing() {
    let mut model = opened();
    plan_asked(model.action());
    assert_eq!(model.action(), None);
    assert_eq!(model.secondary(), None);
}

#[test]
fn a_hidden_session_never_checks_or_enters() {
    let mut model = opened().in_kexec_session(true);
    assert_eq!(model.tool_action(text::KEXEC_ENTER), None);
    assert_eq!(model.tool_action(text::KEXEC_CHECK), None);
    assert!(model.page().question.is_none());
}

#[test]
fn a_refusal_with_no_line_names_its_exit() {
    assert_eq!(text::kexec_failed(Some(1)), "nails ended with code 1.");
    assert_eq!(text::kexec_failed(None), "nails was ended by a signal.");
}

#[test]
fn an_answer_with_neither_result_nor_reason_claims_nothing() {
    let mut model = opened();
    plan_asked(model.secondary());
    model.apply(answered(
        Kind::Plan,
        json!({"schema_version": 2, "command": "kexec_plan", "ok": false}),
    ));
    assert_eq!(model.page().note, text::NO_RESULT);
}

/// The token of the plan [`holds`] gives.
fn shown() -> String {
    "ab".repeat(16)
}

#[test]
fn the_yes_applies_only_the_plan_whose_question_showed() {
    let mut model = opened();
    plan_asked(model.action());
    model.apply(holds(&[]));
    assert_eq!(model.answer(true), Some(Ask::Apply(shown())));
}

#[test]
fn an_answer_with_nothing_asked_applies_and_withdraws_nothing() {
    let mut model = opened();
    assert_eq!(model.answer(true), None);
    assert_eq!(model.answer(false), None);
}

/// Enter, then Back, a row and Enter again before the worker's first
/// report: nothing but the first plan goes out.
#[test]
fn a_kexec_request_in_flight_holds_the_whole_page() {
    let mut model = opened();
    plan_asked(model.action());
    assert_eq!(model.back(), None);
    assert_eq!(model.escape(), None);
    assert_eq!(model.action(), None);
    assert_eq!(model.secondary(), None);
    assert_eq!(model.open(0), None);
    assert_eq!(model.tool_action(text::KEXEC_ENTER), None);
    // The plan's answer frees the page again.
    model.apply(holds(&[]));
    assert!(model.page().question.is_some());
}

/// A withdrawal that found no plan still frees Enter and Check.
#[test]
fn a_withdrawal_that_found_no_plan_frees_the_page() {
    let mut model = opened();
    plan_asked(model.action());
    model.apply(holds(&[]));
    assert_eq!(model.answer(false), Some(Ask::Withdraw));
    assert_eq!(model.action(), None, "the withdrawal is in flight");
    model.apply(Update::Withdrawn);
    assert_eq!(model.page().action, Some(text::KEXEC_ENTER));
    plan_asked(model.action());
}

/// A second Unload cannot follow the first before its answer, so it can
/// never replace the page the first one leaves.
#[test]
fn a_second_unload_waits_for_the_first() {
    let mut model = left_loaded();
    model.action();
    assert_eq!(model.answer(true), Some(Ask::KexecCancel));
    assert_eq!(model.action(), None);
    assert!(model.page().question.is_none());
    assert_eq!(model.tool_action(text::KEXEC_CANCEL), None);
}

fn status(code: Option<i32>, lines: &[&str]) -> Update {
    answered(Kind::KexecStatus, ended("kexec_status", code, lines))
}

#[test]
fn the_last_entry_shows_as_status_says_it() {
    let mut model = opened();
    model.apply(Update::Running(Kind::KexecStatus));
    assert_eq!(
        model.page().busy.as_deref(),
        Some(text::KEXEC_READING_STATUS)
    );
    model.apply(status(
        Some(0),
        &[
            "The last start did not finish. Kernel 6.12.1 worked before.",
            "No kernel is loaded.",
        ],
    ));
    let rows = rows(&model, text::GROUP_KEXEC_STATUS);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0].0, text::SEVERITY_WARN);
    assert_eq!(rows[0].2, text::KEXEC_STATUS_NO_ARRIVAL_FIX);
    assert_eq!(rows[1].1, "No kernel is loaded.");
    assert_eq!(model.page().action, Some(text::KEXEC_ENTER));
}

#[test]
fn a_kernel_status_says_is_loaded_offers_the_unload() {
    let mut model = opened();
    model.apply(status(
        Some(0),
        &[
            "No start yet.",
            "A kernel is loaded: activate --cancel unloads it and turns the computer off.",
        ],
    ));
    assert_eq!(model.page().action, Some(text::KEXEC_CANCEL));
    let rows = rows(&model, text::GROUP_KEXEC_STATUS);
    assert_eq!(rows[1].2, text::KEXEC_STATUS_LOADED_FIX);
}

#[test]
fn a_status_that_could_not_be_read_says_so_and_offers_nothing_more() {
    let mut model = opened();
    model.apply(status(
        Some(1),
        &["cannot read the entry journal: the entry journal is not a regular file (unreadable)"],
    ));
    let rows = rows(&model, text::GROUP_KEXEC_STATUS);
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0].1.starts_with("The entry journal could not be read"),
        "{rows:?}"
    );
    // An unread status offers no unload: only a refusal or status does.
    assert_eq!(model.page().action, Some(text::KEXEC_ENTER));
}

#[test]
fn each_run_reads_the_status_again_unless_the_computer_goes_down() {
    let mut model = opened();
    plan_asked(model.secondary());
    let asks = model.apply(answered(
        Kind::Plan,
        ended("kexec_plan", Some(1), &["no IOMMU (iommu-off)"]),
    ));
    assert_eq!(asks, [Ask::KexecStatus]);

    let mut model = opened();
    plan_asked(model.action());
    model.apply(holds(&[]));
    assert!(matches!(model.answer(true), Some(Ask::Apply(_))));
    let asks = model.apply(answered(Kind::Apply, ended("kexec_apply", Some(0), &[])));
    assert!(asks.is_empty(), "{asks:?}");
}

#[test]
fn a_kernel_release_typed_goes_with_the_plan_in_the_shape_the_helper_takes() {
    let mut model = opened();
    model.edited("6.12.1");
    assert_eq!(
        model.action(),
        Some(Effect::Ask(Ask::Plan(Plan::Kexec(KexecArgs {
            kernel: Some("6.12.1".to_string())
        }))))
    );
    let mut model = opened();
    for refused in ["-x", "6.12/1", "6 12"] {
        model.edited(refused);
        let page = model.page();
        assert!(page.action_locked, "{refused}");
        assert_eq!(page.field.unwrap().hint, text::KEXEC_KERNEL_NOT_TAKEN);
        assert_eq!(model.action(), None, "{refused}");
    }
}

#[test]
fn a_trial_entry_shows_as_a_warning_with_its_advice() {
    let mut model = opened();
    plan_asked(model.secondary());
    model.apply(answered(
        Kind::Plan,
        ended(
            "kexec_plan",
            Some(1),
            &[
                "First start with this kernel and firmware. If the screen stays dark, wait",
                "no IOMMU (iommu-off)",
            ],
        ),
    ));
    // A warning among the other lines, not a refusal.
    let others = rows(&model, text::GROUP_KEXEC_LINES);
    assert!(
        others.iter().any(|row| row.2 == text::KEXEC_TRIAL_FIX),
        "{others:?}"
    );
    assert!(
        rows(&model, text::GROUP_REFUSALS)
            .iter()
            .all(|row| row.2 != text::KEXEC_TRIAL_FIX)
    );
}

/// the helper streams each line of `status` as an
/// event before its answer, as it does for every run; the page shows the
/// status once, in its own group.
#[test]
fn the_status_lines_show_once() {
    let mut model = opened();
    model.apply(Update::Running(Kind::KexecStatus));
    for line in ["No start yet.", "No kernel is loaded."] {
        model.apply(Update::Event(Event::KexecLine {
            text: line.to_string(),
        }));
    }
    model.apply(status(Some(0), &["No start yet.", "No kernel is loaded."]));
    assert_eq!(rows(&model, text::GROUP_KEXEC_STATUS).len(), 2);
    let lines = rows(&model, text::GROUP_KEXEC_LINES);
    assert!(
        lines.is_empty(),
        "the status shows a second time: {lines:?}"
    );
}

/// a kernel left loaded can be unloaded whatever is
/// typed into the kernel field.
#[test]
fn a_release_not_taken_does_not_lock_the_unload() {
    let mut model = opened();
    model.apply(status(
        Some(0),
        &[
            "No start yet.",
            "A kernel is loaded: activate --cancel unloads it and turns the computer off.",
        ],
    ));
    model.edited("6.12/1");
    let page = model.page();
    assert_eq!(page.action, Some(text::KEXEC_CANCEL));
    assert!(
        !page.action_locked,
        "Unload and Power Off is locked by the kernel field"
    );
}

/// after a run that says to switch off, no status
/// is read.
#[test]
fn no_status_is_read_once_the_page_says_switch_off() {
    let mut model = opened();
    plan_asked(model.action());
    model.apply(holds(&[]));
    assert!(matches!(model.answer(true), Some(Ask::Apply(_))));
    let asks = model.apply(answered(
        Kind::Apply,
        ended("kexec_apply", Some(1), &["the power-off did not happen"]),
    ));
    assert!(asks.is_empty(), "{asks:?}");
}

/// Back is held after a yes, and after the withdrawal a Check sends by
/// itself, until the worker answers: a late Withdrawn can then never end a
/// plan the person asked for after it.
#[test]
fn back_is_held_while_an_apply_or_a_checks_withdrawal_runs() {
    let mut model = opened();
    plan_asked(model.action());
    model.apply(holds(&[]));
    assert_eq!(model.answer(true), Some(Ask::Apply(shown())));
    assert_eq!(model.back(), None);

    let mut model = opened();
    plan_asked(model.secondary());
    assert_eq!(model.apply(holds(&[])), [Ask::Withdraw]);
    assert_eq!(model.back(), None);
    assert_eq!(model.action(), None);
    model.apply(Update::Withdrawn);
    assert_eq!(model.page().heading, text::KEXEC_CHECKED);
    plan_asked(model.action());
}

#[test]
fn the_check_waits_for_the_answer_to_the_unload_question() {
    let mut model = left_loaded();
    assert_eq!(model.action(), None);
    assert!(model.page().question.is_some());
    assert_eq!(model.secondary(), None);
    assert!(model.page().question.is_some());
}
