// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! Enter by Restart: `nails activate` through the helper, as a plan,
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

use super::{Context, ToolKind, error_of, group, listed_by, row, said, tool_page};
use crate::client::{Answer, Plan};
use crate::envelope;
use crate::kexec_lines::{self, Line};
use crate::model::{CheckView, Field, Group, Page, Question};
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
    /// What `status` said last: its lines, or why it could not say.
    status: Option<Result<Vec<String>, String>>,
    /// The kernel release typed for `--kernel`; empty for the default.
    kernel: String,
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
        let args = self.args()?;
        self.mode = Some(mode);
        self.lines.clear();
        self.outcome = None;
        Some(Ask::Plan(Plan::Kexec(args)))
    }

    /// The `--kernel` field changed to `typed`.
    pub(crate) fn edited(&mut self, typed: &str) {
        typed.clone_into(&mut self.kernel);
    }

    /// The plan's arguments: `--kernel` with the release typed, when one is,
    /// and only in a shape the helper takes.
    fn args(&self) -> Option<KexecArgs> {
        let release = self.kernel.trim();
        let args = KexecArgs {
            kernel: (!release.is_empty()).then(|| release.to_string()),
        };
        super::fits(&nails_api::protocol::Op::KexecPlan(args.clone())).then_some(args)
    }

    /// Take in what `status` answered.
    pub(crate) fn status_answered(&mut self, answer: &Answer) {
        self.status = Some(
            match envelope::read::<KexecRunData>(&answer.envelope, "kexec_status") {
                Ok(read) => match read.data {
                    Some(data) if kexec_lines::passed(data.code) => Ok(data.lines),
                    Some(data) => Err(data
                        .lines
                        .last()
                        .cloned()
                        .unwrap_or_else(|| text::kexec_failed(data.code))),
                    None => Err(error_of(&answer.envelope)
                        .map_or_else(|| text::NO_RESULT.to_string(), |(_, message)| message)),
                },
                Err(error) => Err(text::sentence(&error.0)),
            },
        );
    }

    /// Whether the status is read again after a run: not once the entry
    /// handed over, nor when the page says to switch off.
    pub(crate) fn reads_status_again(&self) -> bool {
        !self.handed() && !kexec_lines::switch_off(&self.lines)
    }

    /// Whether the entry handed over: this system shuts down.
    pub(crate) fn handed(&self) -> bool {
        matches!(&self.outcome, Some(Outcome::Ended(code)) if kexec_lines::passed(*code))
    }

    /// Whether `status` said a kernel is loaded.
    fn status_says_loaded(&self) -> bool {
        matches!(&self.status, Some(Ok(lines))
            if lines.iter().any(|line| line.starts_with(kexec_lines::STATUS_LOADED)))
    }

    /// Whether the page offers to unload a kernel an entry left loaded
    /// (`activate --cancel`): only when the last run refused because one is
    /// loaded (`kexec-loaded`), and nothing runs.
    pub(crate) fn offers_cancel(&self) -> bool {
        let refused_loaded = matches!(self.outcome, Some(Outcome::Ended(code)) if !kexec_lines::passed(code))
            && kexec_lines::read(&self.lines)
                .iter()
                .any(|line| matches!(line, Line::Refusal { id, .. } if id == "kexec-loaded"));
        self.mode.is_none() && (refused_loaded || self.status_says_loaded())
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
        page.groups = [group(text::GROUP_REFUSALS, refusals), said(others)]
            .into_iter()
            .flatten()
            .collect();
        page.busy = match cx.running {
            Some(Kind::Plan) => Some(text::KEXEC_CHECKING.to_string()),
            Some(Kind::Apply) => Some(text::KEXEC_ENTERING.to_string()),
            Some(Kind::KexecCancel) => Some(text::KEXEC_CANCELLING.to_string()),
            Some(Kind::KexecStatus) => Some(text::KEXEC_READING_STATUS.to_string()),
            _ => None,
        };
        // This system shuts down: there is nothing to go back to.
        page.back = !self.handed();
        // The keys may be in memory, or a power-off did not happen: switching
        // off by hand is the one instruction, and nothing else is offered.
        let switch_off = kexec_lines::switch_off(&self.lines);
        if switch_off {
            page.heading = text::KEXEC_SWITCH_OFF.to_string();
            page.note = text::KEXEC_SWITCH_OFF_WHAT.to_string();
            page.urgent = true;
        }
        // Never in a hidden session, by either reading: fail closed.
        if !cx.hidden && !self.handed() && !switch_off {
            // A kernel left loaded refuses every entry until it is unloaded.
            page.action = Some(if self.offers_cancel() {
                text::KEXEC_CANCEL
            } else {
                text::KEXEC_ENTER
            });
            page.secondary = Some(text::KEXEC_CHECK);
            page.field = Some(Field {
                label: text::FIELD_KEXEC_KERNEL.to_string(),
                text: self.kernel.clone(),
                hint: if self.args().is_some() {
                    text::KEXEC_KERNEL_HINT
                } else {
                    text::KEXEC_KERNEL_NOT_TAKEN
                }
                .to_string(),
            });
            // The kernel field matters for Enter only: a kernel left loaded
            // can be unloaded whatever the field holds.
            page.action_locked = !self.offers_cancel() && self.args().is_none();
        }
        if let Some(group) = self.status_group() {
            page.groups.insert(0, group);
        }
        page
    }

    /// The page once the helper went while `ran` ran: this computer goes down
    /// as asked, or nobody can say whether it does. `None` where nothing was
    /// answered with yes.
    pub(crate) fn cut_off_page(&self, ran: Option<Kind>, cx: &Context) -> Option<Page> {
        let mut page = self.page(cx);
        if self.handed() || kexec_lines::switch_off(&self.lines) {
            return Some(page);
        }
        // What `status` said is of the entry before this one.
        page.groups
            .retain(|group| group.title != text::GROUP_KEXEC_STATUS);
        let (what, then, groups) = match ran {
            Some(Kind::Apply) => (
                text::KEXEC_CUT_OFF_ENTERING,
                text::KEXEC_CUT_OFF_STILL_HERE,
                page.groups,
            ),
            // The lines are those of the run before it.
            Some(Kind::KexecCancel) => (
                text::KEXEC_CUT_OFF_CANCELLING,
                text::POWER_BUTTON_IF_STILL_ON,
                Vec::new(),
            ),
            _ => return None,
        };
        Some(Page {
            heading: text::KEXEC_CUT_OFF.to_string(),
            fix: then.to_string(),
            groups,
            ..tool_page(ToolKind::Kexec, what)
        })
    }

    /// The last entry and what is loaded, as `status` said it.
    fn status_group(&self) -> Option<Group> {
        let rows = match self.status.as_ref()? {
            Ok(lines) => lines.iter().map(|line| status_row(line)).collect(),
            Err(why) => vec![row(
                CheckOutcome::Skipped,
                text::SEVERITY_NOTE,
                text::kexec_status_unread(why),
                String::new(),
            )],
        };
        listed_by(text::GROUP_KEXEC_STATUS, rows, "status")
    }
}

/// One line of `status`, as a row: the kernel loaded or not, and the last
/// entry, a warning when it did not arrive or left no record.
fn status_row(line: &str) -> CheckView {
    if line.starts_with(kexec_lines::STATUS_LOADED) {
        return row(
            CheckOutcome::Fail,
            text::SEVERITY_WARN,
            line.to_string(),
            text::KEXEC_STATUS_LOADED_FIX.to_string(),
        );
    }
    if line == kexec_lines::STATUS_NOT_LOADED {
        return row(
            CheckOutcome::Pass,
            text::SEVERITY_NOTE,
            line.to_string(),
            String::new(),
        );
    }
    if kexec_lines::STATUS_NO_ARRIVAL
        .iter()
        .any(|said| line.starts_with(said))
    {
        return row(
            CheckOutcome::Warn,
            text::SEVERITY_WARN,
            line.to_string(),
            text::KEXEC_STATUS_NO_ARRIVAL_FIX.to_string(),
        );
    }
    row(
        CheckOutcome::Skipped,
        text::SEVERITY_NOTE,
        line.to_string(),
        String::new(),
    )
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
            Line::Note(note) if note.starts_with(kexec_lines::TRIAL) => others.push(row(
                CheckOutcome::Warn,
                text::SEVERITY_WARN,
                note.clone(),
                text::KEXEC_TRIAL_FIX.to_string(),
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
