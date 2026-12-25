// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! A hidden session that `nails` entered, through the model: its
//! status, End Session, Emergency and Removable Media, and every way an end
//! fails closed.

use std::path::PathBuf;

use serde_json::{Value, json};

use super::session::{DiskState, disk};
use super::*;
use crate::client::Answer;
use crate::model::View;
use crate::worker::{Ask, Failure, Kind, SessionAsk, Update};

fn answered(kind: Kind, envelope: Value) -> Update {
    let exit = u8::from(envelope["ok"] != true);
    Update::Answered(kind, Answer { exit, envelope })
}

fn ended(command: &str, code: Option<i32>, lines: &[&str]) -> Value {
    json!({"schema_version": 2, "command": command, "ok": code == Some(0),
        "data": {"lines": lines, "code": code}})
}

fn failed(command: &str, message: &str) -> Value {
    json!({"schema_version": 2, "command": command, "ok": false,
        "error": {"code": command, "message": message}})
}

/// The window of a session `nails` entered, connected, its status in.
fn session() -> Model {
    let mut model = Model::new(Some(PathBuf::from("/engine/nails")), false).in_kexec_session(true);
    assert_eq!(
        model.apply(Update::Connected(crate::client::ours())),
        [Ask::Session(SessionAsk::Status)],
        "the session's status, never the engine's"
    );
    model.apply(Update::Running(Kind::SessionStatus));
    model.apply(answered(
        Kind::SessionStatus,
        ended("session_status", Some(0), &["the last entry arrived"]),
    ));
    model
}

/// `model` with the page `tool` open, and what it asked first.
fn open(model: &mut Model, tool: ToolKind) -> Option<Ask> {
    let index = model
        .page()
        .links
        .iter()
        .position(|link| link.tool == tool)
        .expect("the session offers the page");
    let first = model.open(index);
    assert_eq!(model.page().view, View::Tool(tool));
    first
}

fn messages(model: &Model, title: &str) -> Vec<(String, String)> {
    model
        .page()
        .groups
        .iter()
        .filter(|group| group.title == title)
        .flat_map(|group| &group.rows)
        .map(|row| (row.message.clone(), row.fix.clone()))
        .collect()
}

#[test]
fn the_session_page_is_its_status_with_the_sessions_pages_and_the_control() {
    let model = session();
    let page = model.page();
    assert_eq!(page.heading, text::SESSION_HEADING);
    let tools: Vec<ToolKind> = page.links.iter().map(|link| link.tool).collect();
    assert_eq!(tools, ToolKind::SESSION);
    assert!(page.emergency, "the control shows from the start");
    let mut fired = model.clone();
    assert_eq!(
        fired.emergency(),
        Some(crate::model::Effect::Emergency),
        "it powers off"
    );
    assert_eq!(
        messages(&model, text::GROUP_KEXEC_LINES)[0].0,
        "the last entry arrived"
    );
}

#[test]
fn a_status_refusal_shows_its_identifier_text_and_remedy() {
    let mut model = session();
    let (id, remedy) = crate::kexec_lines::REMEDIES[0];
    let line = format!("cannot read the entry journal ({id})");
    model.apply(answered(
        Kind::SessionStatus,
        ended("session_status", Some(1), &[&line]),
    ));
    let page = model.page();
    assert_eq!(page.heading, text::SESSION_STATUS_UNREAD);
    assert!(page.urgent);
    assert_eq!(
        messages(&model, text::GROUP_REFUSALS),
        [(
            format!("Cannot read the entry journal ({id})"),
            remedy.to_string()
        )]
    );
    assert_eq!(page.links.len(), 3, "the ways out stay");
}

#[test]
fn back_reads_the_sessions_status_again() {
    let mut model = session();
    assert_eq!(model.page().heading, text::SESSION_HEADING);
    // Back from a page reads the session's status again.
    open(&mut model, ToolKind::SessionEmergency);
    assert_eq!(model.back(), Some(Ask::Session(SessionAsk::Status)));
}

#[test]
fn end_asks_first_and_powers_off_only_on_yes() {
    let mut model = session();
    assert_eq!(open(&mut model, ToolKind::SessionEnd), None);
    assert_eq!(model.page().action, Some(text::SESSION_POWER_OFF));
    assert_eq!(model.action(), None, "the question comes first");
    let question = model.page().question.expect("its question");
    assert!(question.destructive);
    assert_eq!(model.answer(false), None, "no is nothing");
    assert!(model.page().question.is_none());
    model.action();
    assert_eq!(model.answer(true), Some(Ask::Session(SessionAsk::End)));
    assert!(model.kexec_in_flight, "nothing else acts until it answers");
    model.apply(Update::Running(Kind::SessionEnd));
    model.apply(answered(
        Kind::SessionEnd,
        ended("session_end", Some(0), &[]),
    ));
    let page = model.page();
    assert_eq!(page.heading, text::SESSION_ENDED);
    assert!(page.no_input && !page.back && page.action.is_none());
    assert!(!model.take_fail_closed());
    assert_eq!(model.back(), None, "a power-off that began never goes back");
}

#[test]
fn an_end_that_fails_in_any_way_fires_the_emergency() {
    for answer in [
        ended(
            "session_end",
            Some(1),
            &["the power-off did not start (deactivate)"],
        ),
        ended("session_end", None, &[]),
        failed(
            "session_end",
            "this runs only in a hidden session that Enter by Restart started",
        ),
        json!({"not": "an envelope"}),
    ] {
        let mut model = session();
        open(&mut model, ToolKind::SessionEnd);
        model.action();
        assert_eq!(model.answer(true), Some(Ask::Session(SessionAsk::End)));
        model.apply(Update::Running(Kind::SessionEnd));
        model.apply(answered(Kind::SessionEnd, answer.clone()));
        assert!(model.take_fail_closed(), "{answer}");
        assert!(!model.take_fail_closed(), "once");
        assert_eq!(model.page().heading, text::ENDING, "{answer}");
    }
}

#[test]
fn a_helper_that_goes_during_the_end_fires_the_emergency() {
    let mut model = session();
    open(&mut model, ToolKind::SessionEnd);
    model.action();
    model.answer(true);
    model.apply(Update::Running(Kind::SessionEnd));
    model.apply(Update::Ended(Failure::Lost { in_flight: true }));
    assert!(model.take_fail_closed());
}

#[test]
fn a_helper_that_goes_once_the_end_began_is_the_power_off() {
    let mut model = session();
    open(&mut model, ToolKind::SessionEnd);
    model.action();
    model.answer(true);
    model.apply(Update::Running(Kind::SessionEnd));
    model.apply(answered(
        Kind::SessionEnd,
        ended("session_end", Some(0), &[]),
    ));
    model.apply(Update::Ended(Failure::Lost { in_flight: false }));
    let page = model.page();
    assert_eq!(page.heading, text::SESSION_ENDED);
    assert_eq!(page.note, text::SESSION_ENDED_WHAT);
    assert!(page.emergency && !page.back && page.action.is_none());
    assert!(!model.take_fail_closed());
}

#[test]
fn the_emergency_page_powers_off_at_once_without_a_question() {
    let mut model = session();
    open(&mut model, ToolKind::SessionEmergency);
    assert_eq!(model.page().action, Some(text::SESSION_EMERGENCY_NOW));
    assert_eq!(model.action(), Some(Effect::Emergency));
    assert_eq!(model.page().heading, text::ENDING);
}

const MEDIA: [&str; 5] = [
    "media 259:0:1 entry 512110190592 Samsung SSD 990",
    "media 8:0:7 fixed 2000398934016 ATA WDC WD20EZRZ",
    "media 8:16:9 fenced 32010928128 SanDisk Ultra",
    "media 8:32:11 unfenced 1000204886016 WD Elements",
    "the volume's own disk is not listed",
];

#[test]
fn media_lists_the_disks_and_offers_only_those_plugged_in_since() {
    let mut model = session();
    assert_eq!(
        open(&mut model, ToolKind::Media),
        Some(Ask::Session(SessionAsk::Media))
    );
    model.apply(Update::Running(Kind::SessionMedia));
    assert_eq!(
        model.page().busy.as_deref(),
        Some(text::SESSION_MEDIA_READING)
    );
    model.apply(answered(
        Kind::SessionMedia,
        ended("session_media", Some(0), &MEDIA),
    ));
    let page = model.page();
    assert_eq!(page.choices.len(), 1);
    assert!(page.choices[0].title.contains("SanDisk Ultra"));
    // A disk found later that is no USB disk or SD card is shown, never offered.
    assert!(
        messages(&model, text::GROUP_MEDIA_FIXED)[0]
            .0
            .contains("WDC WD20EZRZ")
    );
    assert!(
        messages(&model, text::GROUP_MEDIA_ENTRY)[0]
            .0
            .contains("Samsung")
    );
    assert!(
        messages(&model, text::GROUP_MEDIA_OPEN)[0]
            .0
            .contains("WD Elements")
    );
    assert_eq!(
        messages(&model, text::GROUP_KEXEC_LINES),
        [(
            "the volume's own disk is not listed".to_string(),
            String::new()
        )]
    );
    // Opening asks first, says to open only a disk plugged in during the
    // session, and says the data leaves the session.
    assert_eq!(model.choose(0), None);
    let question = model.page().question.expect("its question");
    assert!(
        question.body.contains("leaves the session"),
        "{}",
        question.body
    );
    assert!(
        question
            .body
            .contains("only if you plugged it in during this session"),
        "{}",
        question.body
    );
    assert_eq!(model.answer(false), None);
    model.choose(0);
    assert_eq!(
        model.answer(true),
        Some(Ask::Session(SessionAsk::Unfence("8:16:9".to_string())))
    );
    model.apply(Update::Running(Kind::SessionUnfence));
    let asks = model.apply(answered(
        Kind::SessionUnfence,
        ended(
            "session_unfence",
            Some(0),
            &["data written there leaves the session"],
        ),
    ));
    assert_eq!(asks, [Ask::Session(SessionAsk::Media)], "the list again");
    assert_eq!(model.page().heading, text::SESSION_UNFENCED);
}

#[test]
fn an_open_that_is_refused_shows_its_refusal_and_lists_again() {
    let mut model = session();
    open(&mut model, ToolKind::Media);
    model.apply(answered(
        Kind::SessionMedia,
        ended("session_media", Some(0), &MEDIA),
    ));
    model.choose(0);
    model.answer(true);
    model.apply(answered(
        Kind::SessionUnfence,
        ended(
            "session_unfence",
            Some(1),
            &["another disk took its number (identity)"],
        ),
    ));
    let page = model.page();
    assert_eq!(page.heading, text::SESSION_NOT_UNFENCED);
    assert!(page.urgent);
    assert!(
        messages(&model, text::GROUP_REFUSALS)
            .iter()
            .any(|(message, _)| message.ends_with("(identity)"))
    );
}

#[test]
fn a_list_that_failed_offers_no_disk() {
    let mut model = session();
    open(&mut model, ToolKind::Media);
    model.apply(answered(
        Kind::SessionMedia,
        ended("session_media", Some(1), &MEDIA),
    ));
    assert!(model.page().choices.is_empty(), "exit code alone decides");
    assert_eq!(model.choose(0), None);
    assert!(model.page().question.is_none());
}

#[test]
fn a_media_line_has_one_shape() {
    let disk_of =
        |line: &str| disk(line).map(|disk| (disk.identity, disk.state, disk.bytes, disk.name));
    assert_eq!(
        disk_of("media 8:16:9 fenced 32010928128 SanDisk Ultra"),
        Some((
            "8:16:9".into(),
            DiskState::Fenced,
            32_010_928_128,
            "SanDisk Ultra".into()
        ))
    );
    assert_eq!(
        disk_of("media 8:16:9 entry 1"),
        Some(("8:16:9".into(), DiskState::Entry, 1, "-".into()))
    );
    for wrong in [
        "media",
        "media 8:16 fenced 1 x",
        "media 8:16:9 open 1 x",
        "media 8:16:9 fenced many x",
        "media --all fenced 1 x",
        "medias 8:16:9 fenced 1 x",
        " media 8:16:9 fenced 1 x",
    ] {
        assert_eq!(disk_of(wrong), None, "{wrong}");
    }
}

#[test]
fn outside_such_a_session_its_pages_are_never_offered_or_opened() {
    let mut model = Model::new(Some(PathBuf::from("/mnt/data/nails")), false).offering_kexec(true);
    model.apply(Update::Connected(crate::client::ours()));
    let tools: Vec<ToolKind> = model.page().links.iter().map(|link| link.tool).collect();
    assert!(
        tools.iter().all(|tool| !ToolKind::SESSION.contains(tool)),
        "{tools:?}"
    );
}

#[test]
fn the_media_page_reads_the_disks_again_on_its_action() {
    let mut model = session();
    open(&mut model, ToolKind::Media);
    model.apply(answered(
        Kind::SessionMedia,
        ended("session_media", Some(0), &MEDIA),
    ));
    assert_eq!(model.page().action, Some(text::SESSION_MEDIA_AGAIN));
    assert_eq!(
        model.action(),
        Some(Effect::Ask(Ask::Session(SessionAsk::Media)))
    );
}
