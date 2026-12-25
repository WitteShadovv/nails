// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! The most a page shows.
//!
//! The toolkit's renderer counts a page's pixels in 16 bits and panics past
//! them, and with the window goes the run it shows. A build, a copy and a scan
//! have no limit of their own, so [`fit`] cuts every page
//! ([`super::Model::page`]) to a height that even a screen which draws four
//! pixels for one can count. The most serious rows are kept first, and a row
//! in place of the others says how many are missing.

use std::path::Path;

use nails_api::CheckOutcome;

use super::pages::join;
use super::{CheckView, Group, Page, Rest};
use crate::text;

/// The lines of text the rows of a page take together at most.
const ROOM: usize = 300;
/// The bytes of a text that fill a line of the narrowest window.
const LINE: usize = 40;
/// The lines a row takes beside its message and its fix.
const ROW: usize = 2;
/// The most choices a page offers.
const CHOICES: usize = 30;

/// Cut `page` to what the renderer can draw. `engine` is the program its
/// commands name.
pub(super) fn fit(page: &mut Page, engine: Option<&Path>) {
    if let Some(missing) = page.choices.len().checked_sub(CHOICES + 1) {
        // Only the disks of a session can be that many.
        page.choices.truncate(CHOICES);
        let more = join(
            &text::more_rows(missing + 1),
            &text::list_all(engine, "media"),
        );
        page.note = join(&page.note, &more);
    }
    let room = ROOM - page.choices.len() * (ROW + 2);
    let kept = kept(&page.groups, room);
    for (group, kept) in page.groups.iter_mut().zip(kept) {
        cut(group, &kept, engine);
    }
    if let Some(question) = &mut page.question {
        question.body = newest(&question.body);
    }
}

/// The lines `text` takes.
fn lines(text: &str) -> usize {
    text.lines()
        .map(|line| line.len().div_ceil(LINE).max(1))
        .sum()
}

/// How serious a row is, the most serious first.
fn weight(row: &CheckView) -> u8 {
    match row.outcome {
        CheckOutcome::Fail => 0,
        CheckOutcome::Warn => 1,
        CheckOutcome::Pass | CheckOutcome::Skipped => 2,
    }
}

/// Which rows of `groups` stay in `room`. The first that does not fit ends
/// it, so nothing stays in place of something more serious.
fn kept(groups: &[Group], mut room: usize) -> Vec<Vec<bool>> {
    let mut kept: Vec<Vec<bool>> = groups
        .iter()
        .map(|group| vec![false; group.rows.len()])
        .collect();
    for serious in 0..=2 {
        for (index, group) in groups.iter().enumerate() {
            let mut rows: Vec<usize> = (0..group.rows.len())
                .filter(|&row| weight(&group.rows[row]) == serious)
                .collect();
            if group.rest == Rest::Earlier {
                rows.reverse();
            }
            for row in rows {
                let view = &group.rows[row];
                let height = ROW + lines(&view.message) + lines(&view.fix);
                let Some(left) = room.checked_sub(height) else {
                    return kept;
                };
                room = left;
                kept[index][row] = true;
            }
        }
    }
    kept
}

/// Leave only the `kept` rows in `group`, and a row that tells of the others,
/// as serious as the worst of them.
fn cut(group: &mut Group, kept: &[bool], engine: Option<&Path>) {
    let missing = || {
        group
            .rows
            .iter()
            .zip(kept)
            .filter(|(_, kept)| !**kept)
            .map(|(row, _)| row)
    };
    let Some(worst) = missing().min_by_key(|row| weight(row)) else {
        return;
    };
    let count = missing().count();
    let (message, fix) = match &group.rest {
        Rest::Earlier => (text::earlier_lines(count), String::new()),
        Rest::More => (text::more_rows(count), String::new()),
        Rest::Listed(command) => (text::more_rows(count), text::list_all(engine, command)),
    };
    let told = CheckView {
        outcome: worst.outcome,
        word: worst.word.clone(),
        message,
        fix,
    };
    let mut kept = kept.iter();
    group.rows.retain(|_| kept.next() == Some(&true));
    if group.rest == Rest::Earlier {
        group.rows.insert(0, told);
    } else {
        group.rows.push(told);
    }
}

/// The last lines of `body` that fit, after one that says how many came
/// before them.
fn newest(body: &str) -> String {
    let all: Vec<&str> = body.lines().collect();
    let mut room = ROOM;
    let fitting = all
        .iter()
        .rev()
        .take_while(|line| {
            let left = room.checked_sub(lines(line).max(1));
            room = left.unwrap_or(0);
            left.is_some()
        })
        .count();
    if fitting == all.len() {
        return body.to_string();
    }
    let missing = all.len() - fitting;
    join(&text::earlier_lines(missing), &all[missing..].join("\n"))
}

#[cfg(test)]
#[path = "fit_tests.rs"]
mod tests;
