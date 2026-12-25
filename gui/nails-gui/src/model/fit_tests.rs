// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! What a page shows of more than it has room for, and what it says of the
//! rest.

use std::path::Path;

use nails_api::CheckOutcome;

use super::*;
use crate::model::{Choice, Question};

fn rows(outcome: CheckOutcome, word: &str, count: usize) -> Vec<CheckView> {
    (1..=count)
        .map(|n| CheckView {
            outcome,
            word: word.to_string(),
            message: format!("{word} {n}"),
            fix: String::new(),
        })
        .collect()
}

fn group(rows: Vec<CheckView>, rest: Rest) -> Group {
    Group {
        title: "A group".to_string(),
        rows,
        rest,
    }
}

fn fitted(groups: Vec<Group>) -> Vec<Group> {
    let mut page = Page {
        groups,
        ..Page::default()
    };
    fit(&mut page, Some(Path::new("/mnt/data/nails")));
    page.groups
}

fn height(groups: &[Group]) -> usize {
    groups
        .iter()
        .flat_map(|group| &group.rows)
        .map(|row| ROW + lines(&row.message) + lines(&row.fix))
        .sum()
}

#[test]
fn a_page_that_fits_stays_as_it_is() {
    let groups = vec![
        group(rows(CheckOutcome::Warn, "Warning", 20), Rest::More),
        group(rows(CheckOutcome::Skipped, "Note", 60), Rest::Earlier),
    ];
    assert_eq!(fitted(groups.clone()), groups);
}

#[test]
fn the_most_serious_rows_of_every_group_stay_and_the_rest_is_counted() {
    let mut findings = rows(CheckOutcome::Fail, "Trace", 30);
    findings.extend(rows(CheckOutcome::Warn, "Possible trace", 500));
    findings.extend(rows(CheckOutcome::Skipped, "Note", 40));
    let shown = fitted(vec![
        group(rows(CheckOutcome::Skipped, "Not checked", 25), Rest::More),
        group(findings, Rest::Listed("verify --deep".to_string())),
        group(rows(CheckOutcome::Fail, "Late trace", 5), Rest::More),
    ]);
    let count = |group: &Group, word: &str| {
        let all = group.rows.iter().filter(|row| row.word == word);
        all.filter(|row| !row.message.contains("more")).count()
    };
    assert_eq!(count(&shown[1], "Trace"), 30, "every trace stays");
    assert_eq!(count(&shown[2], "Late trace"), 5, "in every group");
    let possible = count(&shown[1], "Possible trace");
    assert!((1..500).contains(&possible), "{possible}");

    // What is left out is told where it is missing, and never less serious
    // than it is.
    let told = shown[1].rows.last().unwrap();
    assert_eq!(
        (told.outcome, told.word.as_str(), told.message.as_str()),
        (
            CheckOutcome::Warn,
            "Possible trace",
            format!("{} more are not shown.", 540 - possible).as_str()
        )
    );
    assert_eq!(
        told.fix,
        "To list them all, open a terminal and run: sudo /mnt/data/nails verify --deep"
    );
    assert_eq!(shown[0].rows.len(), 1);
    assert_eq!(shown[0].rows[0].message, "25 more are not shown.");
    assert_eq!(shown[0].rows[0].fix, "");
}

#[test]
fn a_runs_newest_lines_stay_after_how_many_came_before() {
    let mut said = rows(CheckOutcome::Warn, "Warning", 1);
    said.extend(rows(CheckOutcome::Skipped, "Note", 5_000));
    let shown = &fitted(vec![group(said, Rest::Earlier)])[0].rows;
    let notes = shown.len() - 2;
    assert_eq!(
        shown[0].message,
        format!("{} earlier lines are not shown.", 5_000 - notes)
    );
    assert_eq!(shown[1].message, "Warning 1");
    assert_eq!(shown[2].message, format!("Note {}", 5_001 - notes));
    assert_eq!(shown.last().unwrap().message, "Note 5000");
}

#[test]
fn no_text_makes_a_page_higher_than_its_room() {
    let long = |text: String, count: usize| {
        let row = CheckView {
            outcome: CheckOutcome::Fail,
            word: "Trace".to_string(),
            message: text.clone(),
            fix: text,
        };
        vec![row; count]
    };
    for (text, count) in [
        ("x".repeat(4096), 40),
        ("\n".repeat(200), 40),
        ("one\n".repeat(50), 40),
        ("x".repeat(100_000), 1),
    ] {
        let shown = fitted(vec![group(long(text, count), Rest::More)]);
        assert!(height(&shown) <= ROOM + 4, "{}", height(&shown));
        let told = &shown[0].rows.last().unwrap().message;
        assert!(told.contains("not shown"), "{told}");
    }
}

#[test]
fn a_question_keeps_its_end_and_says_what_came_before() {
    let mut page = Page {
        question: Some(Question {
            body: (1..=2_000)
                .map(|n| format!("line {n}\n"))
                .collect::<String>()
                + "Go on?",
            ..Question::default()
        }),
        ..Page::default()
    };
    fit(&mut page, None);
    let body = page.question.unwrap().body;
    assert!(body.starts_with("1701 earlier lines are not shown.\nline 1702\n"));
    assert!(body.ends_with("line 2000\nGo on?"));
}

#[test]
fn more_disks_than_a_page_offers_are_counted_with_the_command_that_lists_them() {
    let disk = Choice {
        title: "Open a disk".to_string(),
        subtitle: String::new(),
    };
    let mut page = Page {
        choices: vec![disk; 200],
        groups: vec![group(rows(CheckOutcome::Pass, "Closed", 200), Rest::More)],
        note: "A note.".to_string(),
        ..Page::default()
    };
    fit(&mut page, Some(Path::new("/nails")));
    assert_eq!(page.choices.len(), CHOICES);
    assert_eq!(
        page.note,
        "A note.\n170 more are not shown.\n\
         To list them all, open a terminal and run: sudo /nails media"
    );
    assert!(height(&page.groups) + CHOICES * (ROW + 2) <= ROOM + 4);
}
