// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn lines(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|line| (*line).to_string()).collect()
}

/// The identifiers the rules test pins, read from its source.
fn pinned() -> Vec<String> {
    let rules = include_str!("../../../nails-core/tests/core_crate_rules.rs");
    let start = rules.find("const REFUSAL_IDS").expect("the pinned list");
    let list = &rules[start..];
    let list = &list[..list.find("];").expect("the list's end")];
    list.split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_string)
        .collect()
}

#[test]
fn every_pinned_refusal_has_a_remedy_and_no_other_is_known() {
    let mut known: Vec<String> = REMEDIES.iter().map(|(id, _)| (*id).to_string()).collect();
    known.sort();
    let mut pinned = pinned();
    pinned.sort();
    assert!(pinned.len() > 50, "{pinned:?}");
    assert_eq!(known, pinned);
    assert!(REMEDIES.iter().all(|(_, remedy)| !remedy.is_empty()));
}

#[test]
fn a_known_refusal_shows_its_id_text_and_remedy() {
    let read = read(&lines(&[
        "no IOMMU translates the disk's controller (iommu-off)",
    ]));
    assert_eq!(
        read,
        [Line::Refusal {
            id: "iommu-off".to_string(),
            text: "no IOMMU translates the disk's controller".to_string(),
            remedy: remedy("iommu-off").unwrap(),
        }]
    );
}

#[test]
fn an_unknown_id_shows_the_raw_line() {
    let line = "something new refused (brand-new-id)";
    assert_eq!(read(&lines(&[line])), [Line::Unknown(line.to_string())]);
}

#[test]
fn a_kept_check_takes_the_next_line_as_its_remedy() {
    let read = read(&lines(&[
        "swap: refused: swap is on",
        "Turn swap off.",
        "locate-database: warning: updatedb may run",
        "refused by swap (kept-check)",
    ]));
    assert_eq!(read.len(), 3, "{read:?}");
    assert_eq!(
        read[0],
        Line::Check {
            name: "swap".to_string(),
            refused: true,
            message: "swap is on".to_string(),
            remedy: Some("Turn swap off.".to_string()),
        }
    );
    assert!(matches!(
        &read[1],
        Line::Check {
            refused: false,
            remedy: None,
            ..
        }
    ));
    assert!(matches!(&read[2], Line::Refusal { id, .. } if id == "kept-check"));
}

#[test]
fn other_lines_are_notes() {
    let note = "The next start does not carry these start settings of this system:";
    assert_eq!(read(&lines(&[note])), [Line::Note(note.to_string())]);
    for odd in ["a (Upper)", "a ()", "(x", "Name: refused: x"] {
        assert_eq!(read(&lines(&[odd])), [Line::Note(odd.to_string())], "{odd}");
    }
}

#[test]
fn only_exit_code_zero_passes() {
    assert!(passed(Some(0)));
    for code in [Some(1), Some(2), Some(-1), None] {
        assert!(!passed(code), "{code:?}");
    }
}
