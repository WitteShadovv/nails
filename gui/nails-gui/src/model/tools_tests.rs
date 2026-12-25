// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! The tools through the model: the rows that open them, Verify's asks and
//! pages from envelopes recorded from the real CLI (which the helper answers
//! with word for word), and Back and Escape.

use std::path::PathBuf;

use nails_api::CheckOutcome;
use nails_api::protocol::VerifyArgs;
use serde_json::{Value, json};

use super::*;
use crate::client::Answer;
use crate::model::{Group, View};
use crate::worker::{Ask, Kind, Update};

fn fixture(name: &str) -> Value {
    let text = match name {
        "verify-findings" => include_str!("../../tests/fixtures/verify-findings.json"),
        "verify-clean" => include_str!("../../tests/fixtures/verify-clean.json"),
        "verify-live" => include_str!("../../tests/fixtures/verify-live.json"),
        "verify-image-examiner" => include_str!("../../tests/fixtures/verify-image-examiner.json"),
        "verify-image-nothing-to-scan" => {
            include_str!("../../tests/fixtures/verify-image-nothing-to-scan.json")
        }
        other => panic!("no fixture {other}"),
    };
    serde_json::from_str(text).unwrap()
}

fn answered(kind: Kind, exit: u8, envelope: Value) -> Update {
    Update::Answered(kind, Answer { exit, envelope })
}

/// A decoy's window, connected.
fn decoy() -> Model {
    let mut model = Model::new(Some(PathBuf::from("/mnt/data/nails")), false);
    assert!(
        model
            .apply(Update::Connected(crate::client::ours()))
            .is_empty()
    );
    model
}

/// Open `tool` from the session page's rows: what it asks for first.
fn open(model: &mut Model, tool: ToolKind) -> Option<Ask> {
    let index = model
        .page()
        .links
        .iter()
        .position(|link| link.tool == tool)
        .unwrap_or_else(|| panic!("{tool:?} is offered"));
    let first = model.open(index);
    assert_eq!(model.page().view, View::Tool(tool));
    first
}

fn titles(groups: &[Group]) -> Vec<&str> {
    groups.iter().map(|group| group.title.as_str()).collect()
}

fn words(group: &Group) -> Vec<&str> {
    group.rows.iter().map(|row| row.word.as_str()).collect()
}

#[test]
fn the_main_page_offers_the_tools_of_its_side() {
    let tools = |model: &Model| -> Vec<ToolKind> {
        model.page().links.iter().map(|link| link.tool).collect()
    };
    let model = decoy();
    assert_eq!(tools(&model), [ToolKind::Verify]);
    assert_eq!(model.page().links[0].title, text::VERIFY);
    assert_eq!(model.page().links[0].subtitle, text::VERIFY_WHAT);
    // The entry's tools only where the entry lies beside the engine.
    let mut model = Model::new(Some(PathBuf::from("/mnt/data/nails")), false).offering_kexec(true);
    model.apply(Update::Connected(crate::client::ours()));
    assert_eq!(tools(&model), ToolKind::DECOY);
    // A hidden session's are its own, once its status came in.
    let mut model = Model::new(None, false)
        .offering_kexec(true)
        .in_kexec_session(true);
    model.apply(Update::Connected(crate::client::ours()));
    model.apply(answered(
        Kind::SessionStatus,
        0,
        json!({"schema_version": 2, "command": "session_status", "ok": true,
            "data": {"lines": ["The last entry arrived."], "code": 0}}),
    ));
    assert_eq!(tools(&model), ToolKind::SESSION);
    // None while anything runs.
    let mut model = decoy();
    model.apply(Update::Running(Kind::Verify));
    assert!(model.page().links.is_empty());
}

#[test]
fn verify_runs_standard_or_deep_and_shows_what_it_found_and_did_not_check() {
    let mut model = decoy();
    assert_eq!(
        open(&mut model, ToolKind::Verify),
        None,
        "it waits for the person"
    );
    let page = model.page();
    assert_eq!(page.heading, text::VERIFY);
    assert_eq!(page.description, text::VERIFY_WHAT);
    assert!(page.back);
    assert!(!page.emergency, "no session runs on the decoy to end");
    assert_eq!(
        (page.action, page.secondary),
        (Some(text::VERIFY), Some(text::DEEP_SCAN))
    );

    assert_eq!(
        model.action(),
        Some(Effect::Ask(Ask::Verify(VerifyArgs::default())))
    );
    model.apply(Update::Running(Kind::Verify));
    let page = model.page();
    assert_eq!(page.heading, text::VERIFYING);
    assert_eq!(page.busy.as_deref(), Some(text::LOOKING_FOR_TRACES));
    assert_eq!(
        (page.action, page.secondary, page.back),
        (None, None, false)
    );
    assert_eq!(model.back(), None, "Back waits for the answer");

    model.apply(answered(Kind::Verify, 11, fixture("verify-findings")));
    let page = model.page();
    assert_eq!(page.heading, text::TRACES_FOUND);
    assert!(page.urgent);
    assert_eq!(page.description, text::traces_found(2));
    assert_eq!(
        titles(&page.groups),
        [text::GROUP_FOUND, text::GROUP_NOT_CHECKED_RUN]
    );
    // The trace first, then what may be one, each with the engine's fix.
    assert_eq!(
        words(&page.groups[0]),
        [text::SEVERITY_CRITICAL, text::SEVERITY_WARN]
    );
    assert_eq!(page.groups[0].rows[0].outcome, CheckOutcome::Fail);
    assert_eq!(
        page.groups[0].rows[0].message,
        "Artifact file found: /mnt/nails-pivot."
    );
    assert_eq!(
        page.groups[0].rows[0].fix,
        "Fix: Trace on the decoy filesystem; remove it: rm -rf /mnt/nails-pivot"
    );
    // Every area the run did not check, as the engine lists it.
    assert_eq!(page.groups[1].rows.len(), 20);
    assert_eq!(
        page.groups[1].rows[0].message,
        "The systemd journal (not searched by verify)."
    );
    assert_eq!(page.action, Some(text::VERIFY_AGAIN));

    assert_eq!(
        model.secondary(),
        Some(Effect::Ask(Ask::Verify(VerifyArgs {
            deep: true,
            ..VerifyArgs::default()
        })))
    );
    model.apply(Update::Running(Kind::Verify));
    assert_eq!(model.page().note, text::DEEP_SCAN_WHAT);
}

#[test]
fn a_clean_verify_is_no_proof_and_still_lists_what_it_did_not_check() {
    let mut model = decoy();
    open(&mut model, ToolKind::Verify);
    model.action();
    model.apply(answered(Kind::Verify, 0, fixture("verify-clean")));
    let page = model.page();
    assert_eq!(page.heading, text::NO_KNOWN_TRACES);
    assert!(!page.urgent);
    assert_eq!(
        page.description,
        "A standard scan of 2 checks found no known trace. This is not proof that there is none."
    );
    assert_eq!(titles(&page.groups), [text::GROUP_NOT_CHECKED_RUN]);
    assert!(
        page.groups[0]
            .rows
            .iter()
            .all(|row| row.word == text::NOT_CHECKED)
    );

    // Possible traces count what is no note.
    model.apply(answered(Kind::Verify, 10, fixture("verify-live")));
    let page = model.page();
    assert_eq!(page.heading, text::POSSIBLE_TRACES);
    assert_eq!(page.description, text::possible_traces(1));
    assert_eq!(page.groups[0].rows[0].word, text::SEVERITY_WARN);
    assert_eq!(
        page.groups[0].rows.last().unwrap().word,
        text::SEVERITY_NOTE
    );
}

/// The scan of `/mnt/decoy` with the examiner's view and the disk behind
/// it, answered as the real helper did.
fn image_scanned() -> Model {
    let mut model = decoy();
    open(&mut model, ToolKind::Verify);
    model.choose(0);
    model.edited("/mnt/decoy");
    model.toggled(true);
    model.edited_more(0, "/mnt/decoy.img");
    assert!(model.action().is_some());
    model.apply(Update::Running(Kind::Verify));
    model.apply(answered(Kind::Verify, 10, fixture("verify-image-examiner")));
    assert_eq!(model.page().heading, text::POSSIBLE_TRACES);
    assert_eq!(model.page().description, text::possible_traces(1));
    model
}

/// An image's result reads as Verify's, the examiner's view after it, each
/// conclusion with its traces, where each lies first; it names the image it
/// is of, and the form stays for a scan of another.
#[test]
fn an_image_scans_result_shows_the_examiners_view_and_names_the_image() {
    let model = image_scanned();
    let page = model.page();
    let examiner: Vec<&str> = page
        .groups
        .iter()
        .map(|group| group.title.as_str())
        .filter(|title| title.starts_with("An examiner would conclude: "))
        .collect();
    assert_eq!(examiner.len(), 1, "{:?}", titles(&page.groups));
    let traces = &page
        .groups
        .iter()
        .find(|group| group.title == examiner[0])
        .unwrap()
        .rows;
    assert!(
        traces.iter().any(|row| row.message
            == "/etc/lvm/archive/vg_00001.vg: Volume group vg: Created *before* executing \
                    'vgcreate vg /dev/sdb'."),
        "{traces:?}"
    );
    assert!(page.facts.contains(&(
        text::FACT_SCANNED_IMAGE.to_string(),
        "/mnt/decoy".to_string()
    )));
    assert_eq!(page.field.unwrap().text, "/mnt/decoy");
    assert_eq!(page.action, Some(text::SCAN_IMAGE_ACTION));
}

/// The envelope of `name` with `count` findings of each weight, the lightest
/// first.
fn many_findings(name: &str, count: usize) -> Value {
    let mut envelope = fixture(name);
    envelope["data"]["findings"] = ["info", "warn", "critical"]
        .iter()
        .flat_map(|severity| {
            (1..=count).map(move |n| {
                json!({"severity": severity, "category": "file",
                    "message": format!("a {severity} finding, number {n}"),
                    "fix_guidance": "Delete the file"})
            })
        })
        .collect();
    envelope
}

/// What the page says of the rows it leaves out, group by group.
fn left_out(model: &Model) -> Vec<(String, String)> {
    let page = model.page();
    let rows = page.groups.iter().filter_map(|group| group.rows.last());
    rows.filter(|row| row.message.ends_with("not shown."))
        .map(|row| (row.message.clone(), row.fix.clone()))
        .collect()
}

#[test]
fn more_findings_than_fit_are_counted_with_the_command_that_lists_them() {
    let line = |command: &str| {
        format!("To list them all, open a terminal and run: sudo /mnt/data/nails {command}")
    };
    let mut model = decoy();
    open(&mut model, ToolKind::Verify);
    model.action();
    model.apply(answered(
        Kind::Verify,
        11,
        many_findings("verify-findings", 400),
    ));
    let page = model.page();
    assert_eq!(
        page.description,
        text::traces_found(800),
        "the count is whole"
    );
    let found = &page.groups[0].rows;
    assert_eq!(found[0].message, "A critical finding, number 1.");
    let shown = found.len() - 1;
    assert!((20..400).contains(&shown), "{shown}");
    assert!(
        found[..shown]
            .iter()
            .all(|row| row.outcome == CheckOutcome::Fail),
        "nothing lighter in place of a trace"
    );
    assert_eq!(
        left_out(&model),
        [
            (
                format!("{} more are not shown.", 1_200 - shown),
                line("verify")
            ),
            ("20 more are not shown.".to_string(), line("verify"))
        ]
    );

    // A deep scan's are listed by a deep scan.
    model.secondary();
    model.apply(answered(
        Kind::Verify,
        11,
        many_findings("verify-findings", 400),
    ));
    assert_eq!(left_out(&model)[0].1, line("verify --deep"));

    // An image's by the scan of that image, quoted for the shell.
    let mut model = decoy();
    open(&mut model, ToolKind::Verify);
    model.choose(0);
    model.edited("/mnt/my decoy");
    model.toggled(true);
    model.edited_more(0, "/dev/sdb");
    model.action();
    let mut envelope = many_findings("verify-image-examiner", 400);
    envelope["data"]["examiner"]["not_checked"] = vec!["an area"; 400].into();
    model.apply(answered(Kind::Verify, 11, envelope));
    let command = line("verify --offline --root '/mnt/my decoy' --examiner --disk /dev/sdb");
    let left_out = left_out(&model);
    assert!(
        left_out.contains(&("400 more are not shown.".to_string(), command.clone())),
        "what the examiner's view did not check: {left_out:?}"
    );
    assert!(
        left_out.iter().all(|(_, fix)| *fix == command),
        "{left_out:?}"
    );
}

/// A result holds only for what it scanned: typing the same again keeps
/// it, and any change of the image, the disk behind it or the examiner's
/// view drops it, so no result reads as another image's.
#[test]
fn an_image_scans_result_goes_once_what_it_scanned_changes() {
    let mut model = image_scanned();
    model.edited("/mnt/decoy");
    assert_eq!(model.page().heading, text::POSSIBLE_TRACES);
    model.edited("/mnt/other");
    let page = model.page();
    assert_eq!(page.heading, text::SCAN_IMAGE);
    assert!(page.groups.is_empty() && page.facts.is_empty());

    let mut model = image_scanned();
    model.edited_more(0, "/mnt/other.img");
    assert_eq!(model.page().heading, text::SCAN_IMAGE);

    let mut model = image_scanned();
    model.toggled(false);
    assert_eq!(model.page().heading, text::SCAN_IMAGE);
}

/// A folder the engine refuses as holding nothing to scan, here an empty
/// mount point, as the real helper of the engine that refuses it answered:
/// the page says why and names no scanned image, and its fix is the engine's
/// advice on mounting the image so that nothing writes to it, but the line
/// that runs the CLI's scan, which in the window is Scan Image again.
#[test]
fn a_folder_with_nothing_to_scan_says_why_and_how_to_mount_the_image() {
    let mut model = decoy();
    open(&mut model, ToolKind::Verify);
    model.choose(0);
    model.edited("/mnt/decoy");
    assert!(model.action().is_some());
    model.apply(Update::Running(Kind::Verify));
    model.apply(answered(
        Kind::Verify,
        1,
        fixture("verify-image-nothing-to-scan"),
    ));
    let page = model.page();
    assert_eq!(page.heading, text::VERIFY_FAILED);
    assert_eq!(
        page.note,
        "/mnt/decoy is empty, so there is nothing to scan."
    );
    assert!(page.facts.is_empty(), "{:?}", page.facts);
    assert_eq!(
        page.fix,
        format!(
            "{}\nIn a hidden session, where the decoy root is mounted already, mount its device \
             again and make that mount read-only: sudo mount <device> <mount> && sudo mount -o \
             remount,bind,ro <mount>.\nElsewhere make the device read-only first (sudo blockdev \
             --setro <device>, and --setrw after the scan), then mount it with -o ro,noload for \
             ext4, -o ro,rescue=nologreplay for btrfs or -o ro,norecovery for XFS and f2fs: a \
             plain -o ro can replay a journal onto the disk.",
            text::MOUNT_THEN_SCAN_AGAIN
        )
    );
    assert_eq!(page.field.unwrap().text, "/mnt/decoy");
    assert_eq!(page.action, Some(text::SCAN_IMAGE_ACTION));
    assert!(!page.action_locked, "the next step is Scan Image again");
}

/// Scan an Image opens from Verify's page and asks for `verify --offline
/// --root` with the mounted image's path; the examiner's view adds
/// `--examiner`, and the disk behind the image `--disk`, which counts only
/// with that view. Back returns to Verify's page.
#[test]
fn scan_an_image_asks_for_an_offline_verify_of_the_mounted_image() {
    let mut model = decoy();
    open(&mut model, ToolKind::Verify);
    let page = model.page();
    assert_eq!(page.choices.len(), 1);
    assert_eq!(page.choices[0].title, text::SCAN_IMAGE_ROW);
    assert_eq!(model.choose(0), None, "opening the page asks nothing");
    let page = model.page();
    assert_eq!(page.heading, text::SCAN_IMAGE);
    assert_eq!(page.description, text::SCAN_IMAGE_WHAT);
    assert!(page.choices.is_empty());
    assert_eq!(page.field.as_ref().unwrap().label, text::FIELD_IMAGE_ROOT);
    let switch = page.switch.clone().unwrap();
    assert_eq!(
        (switch.title.as_str(), switch.on),
        (text::SWITCH_EXAMINER, false)
    );
    assert!(
        page.more_fields.is_empty(),
        "the disk belongs to the examiner's view"
    );
    assert_eq!(page.action, Some(text::SCAN_IMAGE_ACTION));
    assert!(page.action_locked, "the scan waits for the image's path");

    model.edited("mnt/decoy");
    let page = model.page();
    assert!(page.action_locked);
    assert_eq!(page.field.unwrap().hint, text::IMAGE_ROOT_NOT_ABSOLUTE);
    assert_eq!(model.action(), None);

    model.edited(" /mnt/decoy ");
    // A disk typed without the examiner's view is not sent.
    model.toggled(true);
    model.edited_more(0, "/mnt/decoy.img");
    model.toggled(false);
    assert_eq!(
        model.action(),
        Some(Effect::Ask(Ask::Verify(VerifyArgs {
            offline: true,
            root: Some("/mnt/decoy".to_string()),
            ..VerifyArgs::default()
        })))
    );

    let mut model = decoy();
    open(&mut model, ToolKind::Verify);
    model.choose(0);
    model.edited("/mnt/decoy");
    model.toggled(true);
    let page = model.page();
    assert!(page.switch.unwrap().on);
    assert_eq!(page.more_fields.len(), 1);
    assert_eq!(page.more_fields[0].label, text::FIELD_DISK);
    model.edited_more(0, "decoy.img");
    let page = model.page();
    assert!(page.action_locked, "a disk is a full path or nothing");
    assert_eq!(page.more_fields[0].hint, text::DISK_NOT_ABSOLUTE);
    model.edited_more(0, "/mnt/decoy.img");
    assert_eq!(
        model.action(),
        Some(Effect::Ask(Ask::Verify(VerifyArgs {
            offline: true,
            root: Some("/mnt/decoy".to_string()),
            examiner: true,
            disk: Some("/mnt/decoy.img".to_string()),
            ..VerifyArgs::default()
        })))
    );
    model.apply(Update::Running(Kind::Verify));
    assert_eq!(model.page().heading, text::SCANNING_IMAGE);
    model.apply(answered(Kind::Verify, 10, fixture("verify-image-examiner")));
    assert_eq!(model.page().heading, text::POSSIBLE_TRACES);
    assert_eq!(model.back(), None, "Back returns to Verify's page");
    let page = model.page();
    assert_eq!(page.heading, ToolKind::Verify.title());
    assert_eq!(
        page.action,
        Some(text::VERIFY),
        "its own result is untouched"
    );
    assert_eq!(model.back(), None);
    assert_eq!(model.open_tool(), None);
}

#[test]
fn a_verify_that_could_not_run_says_why() {
    let mut model = decoy();
    open(&mut model, ToolKind::Verify);
    model.action();
    model.apply(answered(
        Kind::Verify,
        1,
        json!({"schema_version": 2, "command": "verify", "ok": false, "error": {
            "code": "verify_error", "message": "Error running verification: no /proc",
            "next": null}}),
    ));
    let page = model.page();
    assert_eq!(page.heading, text::VERIFY_FAILED);
    assert_eq!(page.note, "Error running verification: no /proc.");
    assert_eq!(page.action, Some(text::VERIFY_AGAIN));
    // An answer the window cannot read is said as such.
    model.apply(answered(Kind::Verify, 0, json!({"command": "verify"})));
    assert_eq!(model.page().heading, text::VERIFY_FAILED);
}

#[test]
fn back_and_escape_leave_a_tool_for_the_main_page() {
    let mut model = decoy();
    open(&mut model, ToolKind::Verify);
    assert_eq!(model.escape(), None, "the decoy's page asks for nothing");
    assert_eq!(model.page().view, View::Session);
    assert_eq!(model.open_tool(), None);

    open(&mut model, ToolKind::Verify);
    assert_eq!(model.back(), None);
    assert_eq!(model.open_tool(), None);
    assert_eq!(model.back(), None, "nothing is open any more");
}

/// The traces found are the scan's own and the examiner's together.
#[test]
fn traces_found_count_the_examiners_with_the_scans_own() {
    let mut envelope = fixture("verify-image-examiner");
    envelope["data"]["status"] = "critical".into();
    let own = fixture("verify-findings")["data"]["findings"][0].clone();
    assert_ne!(own["severity"], "info");
    envelope["data"]["findings"] = vec![own].into();
    let mut model = decoy();
    open(&mut model, ToolKind::Verify);
    model.action();
    model.apply(answered(Kind::Verify, 11, envelope));
    assert_eq!(model.page().description, text::traces_found(2));
}
