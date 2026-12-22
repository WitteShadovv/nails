// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! Install the Volume's System: `nails-kexec init <flake directory>#<name>`
//! through the helper, the kexec preview's one-time setup before the first
//! entry.
//!
//! The page takes the configuration as `init` does, and the window sends it
//! only in the shape the helper takes: an absolute flake directory and a
//! plain name. The install asks first, since it builds into the volume for a
//! long while. The program's lines show as they come, and its refusals show
//! as Enter by Restart shows them, with id, text and remedy. Only exit code
//! 0 reads as installed. Only on the decoy, by both readings: fail closed.

use nails_api::protocol::{KexecInitArgs, KexecRunData, Op};

use super::kexec::rows;
use super::{Context, ToolKind, error_of, fits, group, tool_page};
use crate::client::Answer;
use crate::envelope;
use crate::kexec_lines;
use crate::model::{Field, Page, Question};
use crate::text;
use crate::worker::{Ask, Kind};

/// How the last install came out.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    /// The program ended, with this code.
    Ended(Option<i32>),
    /// The helper refused or failed, in its words.
    Failed(String),
}

/// What the page knows.
#[derive(Debug, Clone, Default)]
pub(crate) struct KexecInit {
    /// The configuration, as typed.
    source: String,
    /// The program's lines, as they came.
    lines: Vec<String>,
    /// How the last install came out.
    outcome: Option<Outcome>,
    /// An install was asked for and has not answered yet.
    pending: bool,
}

impl KexecInit {
    /// The field changed to `typed`.
    pub(crate) fn edited(&mut self, typed: &str) {
        typed.clone_into(&mut self.source);
    }

    /// A line the program printed.
    pub(crate) fn line(&mut self, line: &str) {
        self.lines.push(line.to_string());
    }

    /// The arguments for what is typed, once the helper would take them.
    pub(crate) fn args(&self) -> Option<KexecInitArgs> {
        let args = KexecInitArgs {
            source: self.source.trim().to_string(),
        };
        fits(&Op::KexecInit(args.clone())).then_some(args)
    }

    /// Whether an install is asked for and not answered yet.
    pub(crate) fn pending(&self) -> bool {
        self.pending
    }

    /// The install the question confirmed, of the source it showed (`args`);
    /// it starts with no lines. One at a time.
    pub(crate) fn start(&mut self, args: KexecInitArgs) -> Option<Ask> {
        if self.pending {
            return None;
        }
        self.pending = true;
        self.lines.clear();
        self.outcome = None;
        Some(Ask::KexecInit(args))
    }

    /// Take in the install's answer.
    pub(crate) fn answered(&mut self, answer: &Answer) {
        self.pending = false;
        self.outcome = Some(
            match envelope::read::<KexecRunData>(&answer.envelope, "kexec_init") {
                Ok(read) => match read.data {
                    Some(data) => {
                        self.lines = data.lines;
                        Outcome::Ended(data.code)
                    }
                    None => Outcome::Failed(
                        error_of(&answer.envelope)
                            .map_or_else(|| text::NO_RESULT.to_string(), |(_, message)| message),
                    ),
                },
                Err(error) => Outcome::Failed(text::sentence(&error.0)),
            },
        );
    }

    /// The page.
    pub(crate) fn page(&self, cx: &Context) -> Page {
        let mut page = tool_page(ToolKind::KexecInit, text::KEXEC_INIT_WHAT);
        let (refusals, others) = rows(&kexec_lines::read_init(&self.lines));
        match &self.outcome {
            Some(Outcome::Ended(code)) if kexec_lines::passed(*code) => {
                page.heading = text::KEXEC_INIT_DONE.to_string();
            }
            Some(Outcome::Ended(code)) => {
                page.heading = text::KEXEC_INIT_FAILED.to_string();
                page.urgent = true;
                if refusals.is_empty() {
                    page.note = text::kexec_failed(*code);
                }
            }
            Some(Outcome::Failed(message)) => {
                page.heading = text::KEXEC_INIT_FAILED.to_string();
                page.urgent = true;
                page.note.clone_from(message);
            }
            None => {}
        }
        page.groups = [
            group(text::GROUP_REFUSALS, refusals),
            group(text::GROUP_KEXEC_LINES, others),
        ]
        .into_iter()
        .flatten()
        .collect();
        page.busy =
            (cx.running == Some(Kind::KexecInit)).then(|| text::KEXEC_INSTALLING.to_string());
        // Never in a hidden session, by either reading: fail closed.
        if !cx.hidden && !self.pending {
            page.action = Some(text::KEXEC_INIT_ACTION);
            page.action_locked = self.args().is_none();
            page.field = Some(Field {
                label: text::FIELD_KEXEC_CONFIGURATION.to_string(),
                text: self.source.clone(),
                hint: if self.source.trim().is_empty() || self.args().is_some() {
                    text::KEXEC_CONFIGURATION_HINT
                } else {
                    text::KEXEC_CONFIGURATION_NOT_TAKEN
                }
                .to_string(),
            });
        }
        page
    }
}

/// The question before the install of `args`.
pub(crate) fn question(args: &KexecInitArgs) -> Question {
    Question {
        heading: text::KEXEC_INIT_QUESTION.to_string(),
        body: text::kexec_init_consequence(&args.source),
        confirm: text::KEXEC_INIT_CONFIRM.to_string(),
        destructive: false,
        prompt: None,
        locked: false,
    }
}
