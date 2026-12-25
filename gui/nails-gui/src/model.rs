// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! The page the window shows, worked out from what the worker reports.
//!
//! The [`Model`] keeps nothing of its own over a session: everything it
//! shows comes from the engine's answers and the events of the request that
//! runs. It takes each [`Update`] and returns the asks that follow from it,
//! and [`Model::page`] says what to draw.
//!
//! In a hidden session that `nails` entered, the main page is that session's
//! status (`status`, read once the handshake passed), with rows that end the
//! session, power off at once and list the disks ([`kexec_session`]). On the
//! decoy the main page has the rows of the decoy's tools ([`tools`]): enter,
//! set up the volume from a NixOS configuration or a copy of this system,
//! and Verify. A tool's page has a Back of its own ([`Model::back`]), and
//! Escape goes back too. Anything that ends the window's session gets a page
//! of its own that says what happened, what was not changed and what fixes
//! it.
//!
//! The entry is confirmed first through a plan: the engine runs `activate`
//! up to its question, and [`Model::answer`] turns the person's answer into
//! the apply or the withdrawal.

use std::path::PathBuf;

use nails_api::CheckOutcome;
use nails_api::Event;

use crate::client::PlanData;
use crate::text;
use crate::worker::{Ask, Failure, Kind, Update};

mod fit;
mod kexec_session;
mod pages;
pub mod tools;

use pages::{busy_page, join};
use tools::{Link, Tool, ToolKind};

/// One row of a check list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckView {
    /// How the check came out.
    pub outcome: CheckOutcome,
    /// The word for that outcome.
    pub word: String,
    /// What the check found, as a sentence.
    pub message: String,
    /// What fixes it, when it did not pass.
    pub fix: String,
}

/// One step of a running operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepView {
    /// What the step does.
    pub label: String,
    /// `pending`, `running`, `done` or `failed`.
    pub state: &'static str,
}

/// A question the window asks before it goes on.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Question {
    /// The question.
    pub heading: String,
    /// What answering yes does.
    pub body: String,
    /// The label of the button that answers yes.
    pub confirm: String,
    /// Whether yes destroys something.
    pub destructive: bool,
    /// A word to type before yes is offered, when one is asked for.
    pub prompt: Option<String>,
    /// Whether yes is held until that word is typed.
    pub locked: bool,
}

/// How the main action looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActionKind {
    /// The suggested action.
    #[default]
    Suggested,
    /// A plain one.
    Plain,
    /// One that destroys something.
    Destructive,
}

/// A titled group of check rows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Group {
    /// The group's title.
    pub title: String,
    /// Its rows.
    pub rows: Vec<CheckView>,
    /// What tells of the rows a page has no room for.
    pub rest: Rest,
}

/// How a group tells of the rows a page has no room for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Rest {
    /// How many more there are.
    #[default]
    More,
    /// The rows are a run's lines: the newest stay, after how many came
    /// before them.
    Earlier,
    /// How many more there are, and this command of the engine lists all.
    Listed(String),
}

/// A text field of a tool.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Field {
    /// Its label.
    pub label: String,
    /// What it holds.
    pub text: String,
    /// The hint under it.
    pub hint: String,
}

/// A switch of a tool.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Switch {
    /// Its title.
    pub title: String,
    /// The line under it.
    pub subtitle: String,
    /// Whether it is on.
    pub on: bool,
}

/// One choice of a list a tool offers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Choice {
    /// Its title.
    pub title: String,
    /// The line under it.
    pub subtitle: String,
}

/// Which page is up: the main page, or a tool's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum View {
    /// The main page.
    #[default]
    Session,
    /// The page of this tool.
    Tool(ToolKind),
}

/// What the window draws.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Page {
    pub heading: String,
    pub description: String,
    pub note: String,
    pub urgent: bool,
    pub busy: Option<String>,
    pub facts: Vec<(String, String)>,
    pub steps: Vec<StepView>,
    pub checks: Vec<CheckView>,
    pub fix: String,
    pub action: Option<&'static str>,
    pub action_kind: ActionKind,
    pub no_input: bool,
    pub question: Option<Question>,
    pub emergency: bool,
    pub emergency_how: String,
    pub view: View,
    pub subpage: Option<String>,
    pub links: Vec<Link>,
    pub groups: Vec<Group>,
    pub choices: Vec<Choice>,
    pub field: Option<Field>,
    pub switch: Option<Switch>,
    pub switch_first: bool,
    pub more_fields: Vec<Field>,
    pub more_fields_secret: bool,
    pub back: bool,
    pub secondary: Option<&'static str>,
    pub action_locked: bool,
}

/// What the controller does for the model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Ask the worker.
    Ask(Ask),
    /// Hang up on the helper.
    HangUp,
    /// The Emergency: end the session now, so.
    Emergency,
}

#[derive(Debug, Clone, PartialEq)]
enum Stage {
    Starting,
    WaitingForPassword,
    Connected,
    Ended(Failure),
}

/// What a question waits on.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Asking {
    /// The entry's own question, whose yes applies its plan.
    Plan,
    KexecCancel,
    KexecClone(nails_api::protocol::KexecCloneArgs),
    SessionEnd,
    Unfence(String),
}

/// The window's state.
#[derive(Debug, Clone)]
pub struct Model {
    engine: Option<PathBuf>,
    stage: Stage,
    running: Option<Kind>,
    /// Whether a plan a tool asked for is out.
    planning: bool,
    asking: Option<Asking>,
    question: Option<Question>,
    notice: Option<String>,
    tool: Option<Tool>,
    shown_token: Option<String>,
    pub(crate) kexec_in_flight: bool,
    pub(crate) kexec_offered: bool,
    emergency_fired: bool,
    helper_gone: bool,
    /// What ran when the helper went.
    cut_off: Option<Kind>,
    in_kexec_session: bool,
    session_status: Option<tools::session::Ran>,
    fail_closed: bool,
}

impl Model {
    /// The model of a window for `engine`, waiting for pkexec's password
    /// first when `waits_for_password`.
    #[must_use]
    pub fn new(engine: Option<PathBuf>, waits_for_password: bool) -> Self {
        Self {
            engine,
            stage: if waits_for_password {
                Stage::WaitingForPassword
            } else {
                Stage::Starting
            },
            running: None,
            planning: false,
            asking: None,
            question: None,
            notice: None,
            tool: None,
            shown_token: None,
            kexec_in_flight: false,
            kexec_offered: false,
            emergency_fired: false,
            helper_gone: false,
            cut_off: None,
            in_kexec_session: false,
            session_status: None,
            fail_closed: false,
        }
    }

    /// Whether the decoy offers the entry's tools: where the entry lies
    /// beside the engine.
    #[must_use]
    pub fn offering_kexec(mut self, offered: bool) -> Self {
        self.kexec_offered = offered;
        self
    }

    /// The Emergency, where the page shows it: end the session now.
    pub fn emergency(&mut self) -> Option<Effect> {
        if !self.shows_emergency() {
            return None;
        }
        self.emergency_fired = true;
        self.close_question();
        Some(Effect::Emergency)
    }

    fn shows_emergency(&self) -> bool {
        !self.emergency_fired && self.in_kexec_session
    }

    /// Take `update`, and return what to ask next.
    pub fn apply(&mut self, update: Update) -> Vec<Ask> {
        if self.emergency_fired {
            return Vec::new();
        }
        match update {
            Update::Connected(_) => {
                self.stage = Stage::Connected;
                self.status_ask().into_iter().collect()
            }
            Update::Running(kind) => {
                self.running = Some(kind);
                Vec::new()
            }
            Update::Event(Event::KexecLine { text }) => {
                self.kexec_line(&text);
                Vec::new()
            }
            Update::Event(_) => Vec::new(),
            Update::Answered(kind, answer) => {
                self.running = None;
                if matches!(
                    kind,
                    Kind::Plan
                        | Kind::Apply
                        | Kind::KexecCancel
                        | Kind::KexecClone
                        | Kind::SessionStatus
                        | Kind::SessionEnd
                        | Kind::SessionMedia
                        | Kind::SessionUnfence
                ) {
                    self.kexec_in_flight = false;
                }
                self.end_answered(kind, &answer);
                if self.answers_tool(kind) {
                    return self.tool_answered(kind, &answer);
                }
                self.answered(kind, &answer.envelope)
            }
            Update::Planned(data) => {
                self.running = None;
                self.kexec_in_flight = false;
                self.planned(&data)
            }
            Update::Withdrawn => {
                self.running = None;
                self.kexec_in_flight = false;
                self.shown_token = None;
                self.close_question();
                self.tool_withdrawn();
                self.planning = false;
                Vec::new()
            }
            Update::Ended(failure) => {
                if self.running == Some(Kind::SessionEnd) {
                    self.fail_closed = true;
                }
                self.cut_off = self.running.take();
                self.kexec_in_flight = false;
                self.helper_gone = true;
                self.close_question();
                self.stage = Stage::Ended(failure);
                Vec::new()
            }
        }
    }

    /// The answer to the question shown: yes when `confirmed`.
    pub fn answer(&mut self, confirmed: bool) -> Option<Ask> {
        if self.emergency_fired {
            return None;
        }
        let ask = self.answer_asked(confirmed);
        self.track_kexec(ask)
    }

    /// Note an ask of the entry's tools as in flight, which holds the page.
    pub(crate) fn track_kexec(&mut self, ask: Option<Ask>) -> Option<Ask> {
        let kexec_tool = self.open_tool() == Some(tools::ToolKind::Kexec);
        if let Some(ask) = &ask
            && (matches!(
                ask,
                Ask::Plan(_) | Ask::KexecCancel | Ask::KexecClone(_) | Ask::Session(_)
            ) || (kexec_tool && matches!(ask, Ask::Apply(_) | Ask::Withdraw)))
        {
            self.kexec_in_flight = true;
        }
        ask
    }

    fn answer_asked(&mut self, confirmed: bool) -> Option<Ask> {
        self.question = None;
        match self.asking.take() {
            Some(Asking::KexecCancel) => confirmed.then_some(Ask::KexecCancel),
            Some(Asking::KexecClone(args)) => {
                if !confirmed {
                    return None;
                }
                self.kexec_clone_start(args)
            }
            Some(Asking::SessionEnd) => self.session_end(confirmed),
            Some(Asking::Unfence(identity)) => self.session_unfence(confirmed, identity),
            Some(Asking::Plan) => self.answer_plan(confirmed),
            None => None,
        }
    }

    fn answer_plan(&mut self, confirmed: bool) -> Option<Ask> {
        if !confirmed {
            self.shown_token = None;
            return Some(Ask::Withdraw);
        }
        let token = self.shown_token.take()?;
        Some(Ask::Apply(token))
    }

    /// The page's main action.
    pub fn action(&mut self) -> Option<Effect> {
        if self.kexec_in_flight {
            return None;
        }
        let page = self.page();
        if page.action_locked {
            return None;
        }
        let label = page.action?;
        if self.tool.is_none() || self.question.is_some() {
            return None;
        }
        self.tool_action(label)
    }

    /// Escape: back from a tool.
    pub fn escape(&mut self) -> Option<Effect> {
        if self.question.is_some() || self.tool.is_none() {
            return None;
        }
        self.back().map(Effect::Ask)
    }

    /// Whether the window closes: the password was dismissed.
    #[must_use]
    pub fn quits(&self) -> bool {
        self.stage == Stage::Ended(Failure::PasswordDismissed)
    }

    fn close_question(&mut self) {
        self.question = None;
        self.asking = None;
    }

    fn planned(&mut self, data: &PlanData) -> Vec<Ask> {
        self.shown_token = Some(data.token().to_string());
        let PlanData::Kexec(plan) = data;
        if self.planning
            && let Some(question) = self.kexec_planned(plan)
        {
            self.asking = Some(Asking::Plan);
            self.question = Some(question);
            return Vec::new();
        }
        self.planning = false;
        self.kexec_in_flight = true;
        vec![Ask::Withdraw]
    }

    fn answered(&mut self, kind: Kind, value: &serde_json::Value) -> Vec<Ask> {
        match kind {
            Kind::SessionStatus => {
                self.session_status_answered(value);
                Vec::new()
            }
            Kind::Plan | Kind::Apply => {
                self.planning = false;
                self.close_question();
                self.notice = value["error"]["message"].as_str().map(text::sentence);
                self.status_ask().into_iter().collect()
            }
            Kind::Verify
            | Kind::KexecCancel
            | Kind::KexecStatus
            | Kind::KexecClone
            | Kind::KexecSwapCheck
            | Kind::SessionEnd
            | Kind::SessionMedia
            | Kind::SessionUnfence => Vec::new(),
        }
    }

    /// What to draw.
    #[must_use]
    pub fn page(&self) -> Page {
        if self.emergency_fired {
            return pages::ending_now_page();
        }
        let mut page = match &self.stage {
            Stage::Starting => busy_page(text::STARTING, ""),
            Stage::WaitingForPassword => {
                busy_page(text::WAITING_FOR_PASSWORD, text::WAITING_FOR_PASSWORD_WHY)
            }
            Stage::Ended(failure) => self
                .going_down_page(failure)
                .unwrap_or_else(|| self.failure_page(failure)),
            Stage::Connected => self.tool_page().unwrap_or_else(|| self.session_page()),
        };
        if let Some(notice) = &self.notice {
            page.note = join(notice, &page.note);
        }
        if self.running.is_some() {
            page.action = None;
            page.secondary = None;
            page.links.clear();
            page.choices.clear();
            page.back = false;
        }
        page.question.clone_from(&self.question);
        page.emergency = self.shows_emergency();
        if page.emergency {
            page.emergency_how = text::EMERGENCY_HOW.to_string();
        }
        fit::fit(&mut page, self.engine.as_deref());
        page
    }
}

#[cfg(test)]
#[path = "model_tests.rs"]
mod tests;
