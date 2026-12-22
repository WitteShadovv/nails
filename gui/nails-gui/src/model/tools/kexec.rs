// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! Enter by Restart: `nails-kexec activate` through the helper, as a plan,
//! its token and its apply (`crate::kexec_lines` reads its lines).
//!
//! - **Check** asks for the plan, the program's checks up to its question.
//!   The program refuses before the question or holds at it. A plan that
//!   holds is withdrawn at once, with no question, so the program reads no
//!   answer and stops with the volume open. The page shows each refusal with
//!   its identifier, its text and its remedy, or that every check passed.
//! - **Enter** asks for the same plan, and a plan that holds asks the
//!   program's own question, after the lines it printed before it. Only the
//!   person's yes sends the apply; anything else withdraws the plan.
//! - Pass or refusal comes from the exit code alone. A refusal with no line
//!   the window can read still shows as refused, with its code.
//! - Only on the decoy, by both readings of where the window runs: fail
//!   closed. The helper refuses a hidden session too.

use nails_api::CheckOutcome;
use nails_api::protocol::{KexecArgs, KexecPlanData, KexecRunData};

use super::{Context, ToolKind, error_of, group, row, tool_page};
use crate::client::{Answer, Plan};
use crate::envelope;
use crate::kexec_lines::{self, Line};
use crate::model::{CheckView, Page, Question};
use crate::text;
use crate::worker::{Ask, Kind};

/// What the person asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// The checks alone.
    Check,
    /// The checks and the question.
    Enter,
}

/// How the last run came out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Every check before the question passed (Check).
    Checked,
    /// The program ended, with this code.
    Ended(Option<i32>),
    /// Not confirmed: the plan was withdrawn.
    NotConfirmed,
    /// An Unload found no kernel loaded: nothing was unloaded, nothing
    /// powered off.
    NothingLoaded,
    /// The helper refused or failed, in its words.
    Failed(String),
}

/// What Enter by Restart knows.
#[derive(Debug, Clone, Default)]
pub(crate) struct KexecEntry {
    /// What runs, if anything.
    mode: Option<Mode>,
    /// The program's lines, as they came.
    lines: Vec<String>,
    /// How the last run came out.
    outcome: Option<Outcome>,
}

impl KexecEntry {
    /// A line the program printed.
    pub(crate) fn line(&mut self, text: &str) {
        self.lines.push(text.to_string());
    }

    /// The ask for `label`, the page's action.
    pub(crate) fn action(&mut self, label: &str) -> Option<Ask> {
        // One run at a time: a second press before the first one's answer
        // asks for nothing, so a yes never meets a plan it did not see.
        if self.mode.is_some() {
            return None;
        }
        let mode = match label {
            text::KEXEC_CHECK => Mode::Check,
            text::KEXEC_ENTER => Mode::Enter,
            _ => return None,
        };
        self.mode = Some(mode);
        self.lines.clear();
        self.outcome = None;
        Some(Ask::Plan(Plan::Kexec(KexecArgs::default())))
    }

    /// Whether the page offers to unload a kernel an entry left loaded
    /// (`activate --cancel`): only when the last run refused because one is
    /// loaded (`kexec-loaded`), and nothing runs.
    pub(crate) fn offers_cancel(&self) -> bool {
        self.mode.is_none()
            && matches!(self.outcome, Some(Outcome::Ended(code)) if !kexec_lines::passed(code))
            && kexec_lines::read(&self.lines)
                .iter()
                .any(|line| matches!(line, Line::Refusal { id, .. } if id == "kexec-loaded"))
    }

    /// The plan holds at the question: its question for Enter, `None` for
    /// Check (the plan is then withdrawn, unanswered).
    pub(crate) fn planned(&mut self, data: &KexecPlanData) -> Option<Question> {
        self.lines.clone_from(&data.lines);
        match self.mode {
            Some(Mode::Enter) => Some(question(data)),
            _ => {
                self.outcome = Some(Outcome::Checked);
                None
            }
        }
    }

    /// The plan was withdrawn: after Enter, the answer was no.
    pub(crate) fn withdrawn(&mut self) {
        if self.mode == Some(Mode::Enter) {
            self.outcome = Some(Outcome::NotConfirmed);
        }
        self.mode = None;
    }

    /// Take in the answer of a plan that ended without a question, or of
    /// the apply.
    pub(crate) fn answered(&mut self, kind: Kind, answer: &Answer) {
        self.mode = None;
        let command = match kind {
            Kind::Apply => "kexec_apply",
            Kind::KexecCancel => "kexec_cancel",
            _ => "kexec_plan",
        };
        self.outcome = Some(
            match envelope::read::<KexecRunData>(&answer.envelope, command) {
                Ok(read) => match read.data {
                    Some(data) => {
                        if kind != Kind::Apply || !data.lines.is_empty() {
                            self.lines = data.lines;
                        }
                        // `--cancel` ends with 0 only when no kernel was
                        // loaded: it unloaded nothing and stays on.
                        if kind == Kind::KexecCancel && kexec_lines::passed(data.code) {
                            Outcome::NothingLoaded
                        } else {
                            Outcome::Ended(data.code)
                        }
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
        let mut page = tool_page(ToolKind::Kexec, text::KEXEC_WHAT);
        let read = kexec_lines::read(&self.lines);
        let (refusals, others) = rows(&read);
        match &self.outcome {
            Some(Outcome::Checked) => {
                page.heading = text::KEXEC_CHECKED.to_string();
                page.note = text::KEXEC_CHECKED_WHAT.to_string();
            }
            Some(Outcome::Ended(code)) if kexec_lines::passed(*code) => {
                page.heading = text::KEXEC_HANDED.to_string();
                page.note = text::KEXEC_HANDED_WHAT.to_string();
            }
            Some(Outcome::Ended(code)) => {
                page.heading = text::KEXEC_REFUSED.to_string();
                page.urgent = true;
                if refusals.is_empty() {
                    page.note = text::kexec_failed(*code);
                }
            }
            Some(Outcome::NothingLoaded) => {
                page.heading = text::KEXEC_NOTHING_LOADED.to_string();
                page.note = text::KEXEC_NOTHING_LOADED_WHAT.to_string();
            }
            Some(Outcome::NotConfirmed) => {
                page.heading = text::KEXEC_REFUSED.to_string();
                page.note = text::KEXEC_NOT_CONFIRMED.to_string();
            }
            Some(Outcome::Failed(message)) => {
                page.heading = text::KEXEC_REFUSED.to_string();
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
        page.busy = match cx.running {
            Some(Kind::Plan) => Some(text::KEXEC_CHECKING.to_string()),
            Some(Kind::Apply) => Some(text::KEXEC_ENTERING.to_string()),
            Some(Kind::KexecCancel) => Some(text::KEXEC_CANCELLING.to_string()),
            _ => None,
        };
        let handed =
            matches!(&self.outcome, Some(Outcome::Ended(code)) if kexec_lines::passed(*code));
        // The keys may be in memory, or a power-off did not happen: switching
        // off by hand is the one instruction, and nothing else is offered.
        let switch_off = kexec_lines::switch_off(&self.lines);
        if switch_off {
            page.heading = text::KEXEC_SWITCH_OFF.to_string();
            page.note = text::KEXEC_SWITCH_OFF_WHAT.to_string();
            page.urgent = true;
        }
        // Never in a hidden session, by either reading: fail closed.
        if !cx.hidden && !handed && !switch_off {
            // A kernel left loaded refuses every entry until it is unloaded.
            page.action = Some(if self.offers_cancel() {
                text::KEXEC_CANCEL
            } else {
                text::KEXEC_ENTER
            });
            page.secondary = Some(text::KEXEC_CHECK);
        }
        page
    }
}

/// The rows of `read`: the refusals, then every other line.
pub(super) fn rows(read: &[Line]) -> (Vec<CheckView>, Vec<CheckView>) {
    let mut refusals = Vec::new();
    let mut others = Vec::new();
    for line in read {
        match line {
            Line::Refusal {
                id,
                text: said,
                remedy,
            } => refusals.push(row(
                CheckOutcome::Fail,
                text::REFUSED_WORD,
                text::kexec_refusal(id, said),
                (*remedy).to_string(),
            )),
            Line::Unknown(raw) => refusals.push(row(
                CheckOutcome::Fail,
                text::UNKNOWN_REFUSAL,
                raw.clone(),
                String::new(),
            )),
            Line::Check {
                name,
                refused: true,
                message,
                remedy,
            } => refusals.push(row(
                CheckOutcome::Fail,
                text::REFUSED_WORD,
                text::kexec_refusal(name, message),
                remedy.clone().unwrap_or_default(),
            )),
            Line::Check {
                name,
                refused: false,
                message,
                remedy,
            } => others.push(row(
                CheckOutcome::Warn,
                text::SEVERITY_WARN,
                text::kexec_refusal(name, message),
                remedy.clone().unwrap_or_default(),
            )),
            Line::SwitchOff(said) => refusals.push(row(
                CheckOutcome::Fail,
                text::SWITCH_OFF_WORD,
                said.clone(),
                text::KEXEC_SWITCH_OFF_WHAT.to_string(),
            )),
            Line::Note(note) => others.push(row(
                CheckOutcome::Skipped,
                text::SEVERITY_NOTE,
                note.clone(),
                String::new(),
            )),
        }
    }
    (refusals, others)
}

/// The question before `activate --cancel`, which powers off at once.
pub(crate) fn cancel_question() -> Question {
    Question {
        heading: text::KEXEC_CANCEL_QUESTION.to_string(),
        body: text::KEXEC_CANCEL_WHAT.to_string(),
        confirm: text::KEXEC_CANCEL_CONFIRM.to_string(),
        destructive: true,
        prompt: None,
        locked: false,
    }
}

/// The question of the plan `data`: the lines before it, then the
/// program's own question.
pub(crate) fn question(data: &KexecPlanData) -> Question {
    let mut body: Vec<String> = data.lines.clone();
    body.push(data.question.clone());
    Question {
        heading: text::KEXEC_QUESTION.to_string(),
        body: body.join("\n"),
        confirm: text::KEXEC_CONFIRM.to_string(),
        destructive: true,
        prompt: None,
        locked: false,
    }
}
