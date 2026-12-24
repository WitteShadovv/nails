// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! The pages of the model's states: the main page, on the decoy and in a
//! hidden session, and each way the window's session can end.

use super::{Model, Page};
use crate::emergency::Finish;
use crate::text;
use crate::worker::Failure;

impl Model {
    pub(super) fn session_page(&self) -> Page {
        if self.in_kexec_session {
            return self.kexec_session_page();
        }
        Page {
            heading: text::DECOY_HEADING.to_string(),
            description: text::DECOY_WHAT.to_string(),
            links: self.links(),
            ..Page::default()
        }
    }

    pub(super) fn unreadable_page(&self, why: &str) -> Page {
        Page {
            heading: text::UNREADABLE.to_string(),
            description: "NAILS answered in a way this window cannot read.".to_string(),
            note: text::sentence(why),
            urgent: true,
            fix: text::MISMATCH_FIX.to_string(),
            ..Page::default()
        }
    }

    pub(super) fn failure_page(&self, failure: &Failure) -> Page {
        let binary = self.engine.as_deref();
        let (heading, description, note, fix) = match failure {
            Failure::Mismatch { window, engine } => (
                text::MISMATCH,
                text::mismatch(window, engine),
                text::NOTHING_CHANGED.to_string(),
                text::MISMATCH_FIX.to_string(),
            ),
            Failure::Refused(error) => (
                text::REFUSED,
                text::sentence(&error.message),
                text::NOTHING_CHANGED.to_string(),
                text::open_from_terminal(binary),
            ),
            Failure::Lost { in_flight } => (
                text::LOST,
                text::LOST_WHY.to_string(),
                if *in_flight {
                    text::LOST_IN_FLIGHT
                } else {
                    text::NOTHING_CHANGED
                }
                .to_string(),
                text::open_from_terminal(binary),
            ),
            Failure::Unreadable(why) => return self.unreadable_page(why),
            Failure::PasswordDismissed | Failure::PasswordUnavailable => (
                text::PASSWORD_NEEDED,
                text::PASSWORD_NEEDED_WHY.to_string(),
                String::new(),
                text::open_from_terminal(binary),
            ),
            Failure::NotStarted(why) => (
                text::NOT_STARTED,
                format!(
                    "The window could not start its controls: {}",
                    text::sentence(why)
                ),
                text::NOTHING_CHANGED.to_string(),
                text::open_from_terminal(binary),
            ),
        };
        Page {
            heading: heading.to_string(),
            description,
            note,
            urgent: true,
            fix,
            ..Page::default()
        }
    }
}

pub(super) fn ending_now_page(finish: Finish) -> Page {
    let (description, fix) = match finish {
        Finish::PowerOff => (text::EMERGENCY_NOW, text::POWER_BUTTON_IF_STILL_ON),
        Finish::Reboot => (
            text::EMERGENCY_RESTARTING_NOW,
            text::POWER_OFF_IF_STILL_HERE,
        ),
    };
    Page {
        heading: text::ENDING.to_string(),
        description: description.to_string(),
        urgent: true,
        fix: fix.to_string(),
        no_input: true,
        ..Page::default()
    }
}

pub(super) fn busy_page(heading: &str, description: &str) -> Page {
    Page {
        heading: heading.to_string(),
        description: description.to_string(),
        busy: Some(heading.to_string()),
        ..Page::default()
    }
}

/// Two lines as one text, either of them possibly empty.
pub(super) fn join(first: &str, second: &str) -> String {
    match (first.is_empty(), second.is_empty()) {
        (true, _) => second.to_string(),
        (_, true) => first.to_string(),
        _ => format!("{first}\n{second}"),
    }
}
