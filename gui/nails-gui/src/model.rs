// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! The page the window shows, worked out from what the worker reports.
//!
//! The [`Model`] keeps nothing of its own over a session: everything it
//! shows comes from the engine's answers (`status`, `check`) and the events
//! of the request that runs. It takes each [`Update`] and returns the asks
//! that follow from it (a status once the handshake passed, a check once a
//! decoy's status came in), and [`Model::page`] says what to draw.
//!
//! The decoy's page is the check, which runs when the window opens and on
//! Check Again; once it passed, its action activates ([`activation`]). An
//! interrupted activation and a record that cannot be read come first, each
//! with the one action that deals with it, Clean Up and Reset Record (both
//! `nails recover`), after which the status and the check run again. A
//! hidden session's page is its status, whose action deactivates
//! ([`deactivation`]). Anything that ends the session gets a page of its own
//! that says what happened, what was not changed and what fixes it.
//!
//! An operation the engine confirms first goes through a plan: the screen
//! that asks for it gives the [`Asker`] that words the question once the plan
//! holds ([`Model::plan`]), and [`Model::answer`] turns the person's answer
//! into the apply or the withdrawal. An activation and a deactivation are
//! such operations too, whose questions the model words itself.
//!
//! The main page, once it settled, has rows that open the window's tools
//! ([`tools`]): Verify and Rehearsal on both sides, Discard Hidden Changes
//! and Set Up Hidden Volume on the decoy. A tool's page has a Back of its
//! own ([`Model::back`]), and Escape goes back too.
//!
//! In a hidden session the window also reads the settings once its first
//! status came in, for how the Emergency control ends the session
//! ([`emergency_setting`]).

use std::collections::BTreeSet;
use std::path::PathBuf;

use nails_api::CheckOutcome;
use nails_api::Event;

use crate::client::{Plan, PlanData};
use crate::emergency::Finish;
use crate::envelope::{self, Attention, ErrorBody, Place, Readiness, StatusData};
use crate::text;
use crate::worker::{Ask, Failure, Kind, Update};

pub mod activation;
pub mod deactivation;
mod emergency_setting;
mod kexec_session;
mod pages;
pub mod tools;

use activation::{Activation, Outcome, Risk};
use deactivation::{Applied, Deactivation};
use pages::{busy_page, join, recovered};
use tools::{Link, Tool, ToolKind};

/// How long a switch may take once the engine asked for it, before its page
/// offers a way out: the logout of an activation, and the end of a
/// deactivated hidden session. Once systemd runs the switch, it stops the
/// session's programs, this window's with them, within seconds (a delay
/// inhibitor holds logind back 5 s at most by default); the engine says
/// nothing more after it asked.
pub const SWITCH_OVERDUE: std::time::Duration = std::time::Duration::from_secs(60);

/// One check as a page shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckView {
    /// How it came out.
    pub outcome: CheckOutcome,
    /// That outcome as a word.
    pub word: String,
    /// The check's sentence.
    pub message: String,
    /// What fixes it, when it failed and the engine says.
    pub fix: String,
    /// The risk the person can allow for one activation instead, when the
    /// check refused one.
    pub allow: Option<Risk>,
}

/// One step of an activation as its page shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepView {
    /// What the step does.
    pub label: String,
    /// Done, or now.
    pub state: &'static str,
}

/// The question a plan, or a risk to allow, asks first.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Question {
    /// Its title.
    pub heading: String,
    /// What it asks about.
    pub body: String,
    /// The label of the button that confirms it.
    pub confirm: String,
    /// Whether that button destroys something or takes a risk.
    pub destructive: bool,
    /// The prompt of a word to type before the button acts, when the
    /// question asks for one.
    pub prompt: Option<String>,
    /// Whether the button waits for that word still.
    pub locked: bool,
}

/// What a screen that asks for a plan says once the plan holds.
pub type Asker = fn(&PlanData) -> Question;

/// How the main action looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActionKind {
    /// The page's suggested next step.
    #[default]
    Suggested,
    /// A plain button (Cancel).
    Plain,
    /// A button that leads to deleting something (Discard…).
    Destructive,
}

/// A titled group of rows on a tool's page: what an operation found, read
/// or did not check.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Group {
    /// What the rows are.
    pub title: String,
    /// The rows, each with its word and its sentence.
    pub rows: Vec<CheckView>,
}

/// A field on a page, for what an operation needs typed (the folder of a
/// discard).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Field {
    /// What it takes, which also names it for a screen reader.
    pub label: String,
    /// What is in it.
    pub text: String,
    /// The line under it.
    pub hint: String,
}

/// An option of a tool's page that is on or off, shown as a switch.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Switch {
    /// What it turns on, which also names it for a screen reader.
    pub title: String,
    /// The line under it.
    pub subtitle: String,
    /// Whether it is on.
    pub on: bool,
}

/// A row of a tool's page to pick: a setting on Settings, or one of its
/// states or options on its own page.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Choice {
    /// Its title.
    pub title: String,
    /// The line under it.
    pub subtitle: String,
}

/// Which page shows: the session's own, or a tool's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum View {
    /// The session's page: the decoy's check or the hidden session.
    #[default]
    Session,
    /// The page of a tool.
    Tool(ToolKind),
}

/// The page the window draws.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Page {
    /// The verdict.
    pub heading: String,
    /// Where things stand.
    pub description: String,
    /// A line more under it, when there is one.
    pub note: String,
    /// The heading is announced at once: an error, or the logout.
    pub urgent: bool,
    /// What runs, while something does.
    pub busy: Option<String>,
    /// Facts, a title and a value each.
    pub facts: Vec<(String, String)>,
    /// The steps of an activation.
    pub steps: Vec<StepView>,
    /// Checks.
    pub checks: Vec<CheckView>,
    /// The line that names the fix or the next step.
    pub fix: String,
    /// The label of the main action, when there is one.
    pub action: Option<&'static str>,
    /// How the main action looks.
    pub action_kind: ActionKind,
    /// The page takes no input at all, not even the window's Close: none
    /// but the Emergency control, when it shows.
    pub no_input: bool,
    /// The question that waits for an answer.
    pub question: Option<Question>,
    /// The Emergency control shows and acts: on every page of a hidden
    /// session until it fires.
    pub emergency: bool,
    /// What the Emergency control's description says while it shows: how to
    /// use it, and how it ends the session.
    pub emergency_how: String,
    /// Which page this is.
    pub view: View,
    /// Which page of a tool this is, when the tool has more than one (a
    /// setting's own page, the scan of an image or of other disks): like a
    /// new page, another one starts its focus again at its start.
    pub subpage: Option<String>,
    /// Rows that open the window's tools, on the session's page once it
    /// settled.
    pub links: Vec<Link>,
    /// Titled groups of rows, on a tool's page.
    pub groups: Vec<Group>,
    /// Rows to pick, on a tool's page.
    pub choices: Vec<Choice>,
    /// A field to type into, on a tool's page that needs one.
    pub field: Option<Field>,
    /// The switch that follows the field, if the page has one.
    pub switch: Option<Switch>,
    /// The switch comes before the field instead: it says what the fields
    /// take.
    pub switch_first: bool,
    /// The fields that follow the switch, two at most.
    pub more_fields: Vec<Field>,
    /// The fields of `more_fields` hold a password: shown as dots.
    pub more_fields_secret: bool,
    /// The page has Back, to the session's page.
    pub back: bool,
    /// A second action beside the main one, as a plain button.
    pub secondary: Option<&'static str>,
    /// The main action waits for something the page asks for first.
    pub action_locked: bool,
}

/// What the window does for a control the person used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Hand the worker this ask.
    Ask(Ask),
    /// Shut the window's writing half of the pipe: the helper reads the
    /// window as gone, which cancels an activation before its point of no
    /// return. The session ends with the answer that follows.
    HangUp,
    /// Fire the emergency ([`crate::emergency`]) to end the session with
    /// this finish; it goes its own way.
    Emergency(Finish),
}

#[derive(Debug, Clone, PartialEq)]
enum Stage {
    Starting,
    WaitingForPassword,
    Connected,
    Unreadable(String),
    Ended(Failure),
    /// The window hung up and the helper gave its last answer.
    Over(Box<Page>),
}

#[derive(Debug, Clone, PartialEq)]
enum Check {
    NotRun,
    Running(Vec<CheckView>),
    Done(Readiness),
    Failed(ErrorBody),
}

/// What a plan was asked for.
#[derive(Debug, Clone, Copy)]
enum PlanFor {
    /// A screen, which words its question.
    Screen(Asker),
    /// The activation.
    Activation,
    /// A deactivation, which powers off.
    Deactivation,
    /// The open tool (a discard or a set up), which words its question
    /// and reads its answers.
    Tool,
}

/// What the open question asks.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Asking {
    /// Whether to apply the plan that holds; once `word`, when the question
    /// asks for one, is `typed`.
    Plan { word: Option<String>, typed: String },
    /// Whether to allow `risk` for one activation; `typed` so far.
    Allow { risk: Risk, typed: String },
    /// Whether to scan in the session that planted the test words
    /// (`--allow-same-boot`); `typed` so far.
    SameBoot { typed: String },
    /// Whether to plan the set up or the discard again with the hidden
    /// volume on this computer's storage allowed (`--allow-decoy-storage`);
    /// `typed` so far.
    AllowStorage { typed: String },
    /// Whether to unload the kernel an entry left loaded, and power off.
    KexecCancel,
    /// Whether to install the volume's system from this configuration, the
    /// one the question showed.
    KexecInit(nails_api::protocol::KexecInitArgs),
    /// Whether to copy this system with these arguments, the ones the
    /// question showed.
    KexecClone(nails_api::protocol::KexecCloneArgs),
    /// Whether to end a session `nails-kexec` entered: the power-off.
    SessionEnd,
    /// Whether to open the disk of this identity to such a session.
    Unfence(String),
}

/// What the window knows of the session.
#[derive(Debug, Clone)]
pub struct Model {
    engine: Option<PathBuf>,
    stage: Stage,
    status: Option<StatusData>,
    status_error: Option<ErrorBody>,
    check: Check,
    running: Option<Kind>,
    plan_for: Option<PlanFor>,
    asking: Option<Asking>,
    question: Option<Question>,
    notice: Option<String>,
    allowed: BTreeSet<Risk>,
    activation: Option<Activation>,
    deactivation: Option<Deactivation>,
    /// The options the checks and the activation take, from Activation
    /// Options.
    options: tools::options::Options,
    /// The tool whose page shows, over the session's.
    tool: Option<Tool>,
    /// The rehearsal's test words were planted in this hidden session, as
    /// far as the window learnt it on a Rehearsal page: it planted them, or
    /// the engine refused a scan for that reason. The window lives in one
    /// session only, which the switch ends.
    planted_here: bool,
    hung_up: bool,
    /// Whether the window runs in a hidden session, by its own reading of
    /// the mount table: the Emergency control shows from the start then.
    in_hidden_session: bool,
    /// The token of the plan whose question shows: the only plan a yes
    /// applies.
    shown_token: Option<String>,
    /// A kexec request (a plan, its apply or withdrawal, an unload, an
    /// install) went to the worker and has not been answered: nothing else
    /// of the page acts until it is, however long the window's thread
    /// stalled before the worker's first report.
    pub(crate) kexec_in_flight: bool,
    /// Whether `nails-kexec` lies beside the engine, so the decoy's page
    /// offers Enter by Restart (the kexec preview).
    pub(crate) kexec_offered: bool,
    /// The finish the emergency fired with, once it fired.
    emergency_fired: Option<Finish>,
    /// How the Emergency control ends the session, as far as the window read
    /// it.
    emergency_setting: emergency_setting::Chosen,
    /// Whether the window asked for the settings for the Emergency control.
    settings_asked: bool,
    /// The helper ended the session, whatever the page shows since.
    helper_gone: bool,
    /// The switch whose page shows did not come within [`SWITCH_OVERDUE`].
    switch_overdue: bool,
    /// Whether the window runs in a hidden session that `nails-kexec`
    /// entered, by its own reading: its pages are that session's.
    in_kexec_session: bool,
    /// That session's status, as `nails-kexec status` last gave it.
    session_status: Option<tools::session::Ran>,
    /// An end of that session failed: the window fires its own Emergency
    /// at once ([`Model::take_fail_closed`]).
    fail_closed: bool,
}

impl Model {
    /// A window for `engine` (when known: the pages name it in the lines
    /// they give), which `waits_for_password` while pkexec asks for it.
    #[must_use]
    pub fn new(engine: Option<PathBuf>, waits_for_password: bool) -> Self {
        Self {
            engine,
            stage: if waits_for_password {
                Stage::WaitingForPassword
            } else {
                Stage::Starting
            },
            status: None,
            status_error: None,
            check: Check::NotRun,
            running: None,
            plan_for: None,
            asking: None,
            question: None,
            notice: None,
            allowed: BTreeSet::new(),
            activation: None,
            deactivation: None,
            options: tools::options::Options::default(),
            tool: None,
            planted_here: false,
            hung_up: false,
            in_hidden_session: false,
            kexec_offered: false,
            shown_token: None,
            kexec_in_flight: false,
            emergency_fired: None,
            emergency_setting: emergency_setting::Chosen::NotRead,
            settings_asked: false,
            helper_gone: false,
            switch_overdue: false,
            in_kexec_session: false,
            session_status: None,
            fail_closed: false,
        }
    }

    /// Whether the page is that of a switch the window waits for: an
    /// activation past its point of no return, or a deactivation that ends.
    /// The window times it ([`SWITCH_OVERDUE`]).
    #[must_use]
    pub fn switch_pending(&self) -> bool {
        self.emergency_fired.is_none()
            && self.stage == Stage::Connected
            && (matches!(self.activation, Some(Activation::PastThePoint))
                || self.deactivation.is_some())
    }

    /// The switch that is pending did not come in time (`true`), or a new
    /// one began (`false`). An overdue switch's page gives a way out.
    pub fn set_switch_overdue(&mut self, overdue: bool) {
        self.switch_overdue = overdue;
    }

    /// The window runs in a hidden session (`/` is its overlay), or could not
    /// read the mount table to tell, by its own reading: the Emergency control
    /// shows on every page, also before the helper answered and after it is
    /// gone, and the session page offers at most a hidden session's tools.
    #[must_use]
    pub fn in_hidden_session(mut self, hidden: bool) -> Self {
        self.in_hidden_session = hidden;
        self
    }

    /// The window found `nails-kexec` beside the engine (`offered`): the
    /// decoy's page offers Enter by Restart. The helper judges the file
    /// again before it runs it.
    #[must_use]
    pub fn offering_kexec(mut self, offered: bool) -> Self {
        self.kexec_offered = offered;
        self
    }

    /// The person completed the Emergency control's gesture: the window
    /// fires the emergency with the finish it knows now, closes any question
    /// and shows the session ending, and from then on takes in nothing more.
    /// `None` where the control does not show, and once it fired.
    pub fn emergency(&mut self) -> Option<Effect> {
        if !self.shows_emergency() {
            return None;
        }
        let finish = self.emergency_finish().0;
        self.emergency_fired = Some(finish);
        self.close_question();
        Some(Effect::Emergency(finish))
    }

    /// Whether the Emergency control shows: in a hidden session, by the
    /// window's own reading or the engine's status, until it fired.
    fn shows_emergency(&self) -> bool {
        self.emergency_fired.is_none()
            && (self.in_hidden_session
                || self
                    .status
                    .as_ref()
                    .is_some_and(|status| status.place == Place::Hidden))
    }

    /// Take in `update` and return the asks that follow from it.
    pub fn apply(&mut self, update: Update) -> Vec<Ask> {
        let asks = self.apply_update(update);
        self.in_session_terms(asks)
    }

    /// [`Model::apply`] before a session's asks are put in its terms.
    fn apply_update(&mut self, update: Update) -> Vec<Ask> {
        if matches!(self.stage, Stage::Over(_)) || self.emergency_fired.is_some() {
            // The window hung up and has its answer, or the emergency fired:
            // nothing comes after it.
            return Vec::new();
        }
        match update {
            Update::Connected(_) => {
                self.stage = Stage::Connected;
                vec![self.status_ask()]
            }
            Update::Running(kind) => {
                self.running = Some(kind);
                if kind == Kind::Check {
                    self.check = Check::Running(Vec::new());
                }
                Vec::new()
            }
            Update::Event(event) => {
                self.event(&event);
                Vec::new()
            }
            Update::Answered(kind, answer) => {
                self.running = None;
                if matches!(
                    kind,
                    Kind::Plan
                        | Kind::Apply
                        | Kind::KexecCancel
                        | Kind::KexecInit
                        | Kind::KexecClone
                        | Kind::SessionStatus
                        | Kind::SessionEnd
                        | Kind::SessionMedia
                        | Kind::SessionUnfence
                ) {
                    self.kexec_in_flight = false;
                }
                self.end_answered(kind, &answer);
                if kind == Kind::Config {
                    // Every read of the settings says how the Emergency
                    // control ends the session, a tool's read included.
                    self.emergency_setting = emergency_setting::read(&answer.envelope);
                }
                if self.answers_tool(kind) {
                    return self.tool_answered(kind, &answer);
                }
                self.answered(kind, &answer.envelope)
            }
            Update::Planned(data) => {
                self.running = None;
                if matches!(data, PlanData::Kexec(_)) {
                    self.kexec_in_flight = false;
                }
                self.planned(&data)
            }
            Update::Withdrawn => {
                self.running = None;
                self.kexec_in_flight = false;
                self.shown_token = None;
                self.close_question();
                self.tool_withdrawn();
                let activation = matches!(self.plan_for, Some(PlanFor::Activation));
                self.plan_for = None;
                // An activation or a deactivation whose plan was gone never
                // started, and what was allowed for an activation goes with
                // it: the check that ran with it runs again from the status.
                if matches!(self.activation, Some(Activation::Running { .. })) {
                    self.activation = None;
                }
                self.deactivation = None;
                if activation && self.forget_allowed() {
                    return vec![Ask::Status];
                }
                Vec::new()
            }
            Update::Ended(failure) => {
                if self.running == Some(Kind::SessionEnd) {
                    // The helper went before it answered the end: the
                    // window powers off its own way too.
                    self.fail_closed = true;
                }
                self.running = None;
                self.kexec_in_flight = false;
                self.helper_gone = true;
                if matches!(self.activation, Some(Activation::PastThePoint))
                    || self.deactivation.is_some()
                {
                    // The switch ends the session with the decoy's, or the
                    // power-off with the hidden one: the page stays as it is.
                    return Vec::new();
                }
                self.close_question();
                self.stage = Stage::Ended(failure);
                Vec::new()
            }
        }
    }

    /// Ask for `plan`, whose question `asker` words once the plan holds.
    pub fn plan(&mut self, plan: Plan, asker: Asker) -> Ask {
        self.plan_for = Some(PlanFor::Screen(asker));
        self.notice = None;
        Ask::Plan(plan)
    }

    /// The person's answer to the question that waits: the apply or the
    /// withdrawal of a plan, or the check that follows a risk allowed.
    pub fn answer(&mut self, confirmed: bool) -> Option<Ask> {
        if self.emergency_fired.is_some() {
            return None;
        }
        let ask = self.answer_asked(confirmed);
        self.track_kexec(ask)
    }

    /// Mark `ask` as a kexec request in flight when it is one.
    pub(crate) fn track_kexec(&mut self, ask: Option<Ask>) -> Option<Ask> {
        let kexec_tool = self.open_tool() == Some(tools::ToolKind::Kexec);
        if let Some(ask) = &ask
            && (matches!(
                ask,
                Ask::Plan(Plan::Kexec(_))
                    | Ask::KexecCancel
                    | Ask::KexecInit(_)
                    | Ask::KexecClone(_)
                    | Ask::Session(_)
            ) || (kexec_tool && matches!(ask, Ask::Apply(_) | Ask::Withdraw)))
        {
            self.kexec_in_flight = true;
        }
        ask
    }

    /// [`Model::answer`] before it is tracked.
    fn answer_asked(&mut self, confirmed: bool) -> Option<Ask> {
        self.question = None;
        match self.asking.take() {
            Some(Asking::Allow { risk, typed }) => {
                if !(confirmed && activation::is_the_word(&typed)) {
                    return None;
                }
                self.allowed.insert(risk);
                Some(Ask::Check(activation::check_args(
                    &self.allowed,
                    &self.options,
                )))
            }
            Some(Asking::SameBoot { typed }) => {
                if !(confirmed && activation::is_the_word(&typed)) {
                    return None;
                }
                self.scan_same_boot()
            }
            Some(Asking::KexecCancel) => confirmed.then_some(Ask::KexecCancel),
            Some(Asking::KexecClone(args)) => {
                if !confirmed {
                    return None;
                }
                self.kexec_clone_start(args)
            }
            Some(Asking::SessionEnd) => self.session_end(confirmed),
            Some(Asking::Unfence(identity)) => self.session_unfence(confirmed, identity),
            Some(Asking::KexecInit(args)) => {
                if !confirmed {
                    return None;
                }
                self.kexec_init_start(args)
            }
            Some(Asking::AllowStorage { typed }) => {
                if !(confirmed && activation::is_the_word(&typed)) {
                    return None;
                }
                self.plan_storage_allowed()
            }
            Some(Asking::Plan { word, typed }) => {
                let typed_it = word.is_none_or(|word| tools::is_the_folder(&word, &typed));
                self.answer_plan(confirmed && typed_it)
            }
            // Nothing was asked: no answer applies or withdraws anything.
            None => None,
        }
    }

    /// The answer to the question of the plan that holds.
    fn answer_plan(&mut self, confirmed: bool) -> Option<Ask> {
        let activation = matches!(self.plan_for, Some(PlanFor::Activation));
        if !confirmed {
            // The status that follows a withdrawal runs the check again,
            // without what was allowed for this activation.
            if activation {
                self.forget_allowed();
            }
            self.shown_token = None;
            return Some(Ask::Withdraw);
        }
        // Only the plan whose question showed: with no such plan, nothing.
        let token = self.shown_token.take()?;
        if activation {
            self.activation = Some(Activation::started());
        }
        if matches!(self.plan_for, Some(PlanFor::Deactivation)) {
            self.deactivation = Some(Deactivation::default());
        }
        Some(Ask::Apply(token))
    }

    /// What the page's main action does, while the page has one.
    pub fn action(&mut self) -> Option<Effect> {
        if self.kexec_in_flight {
            return None;
        }
        let page = self.page();
        if page.action_locked {
            return None;
        }
        let label = page.action?;
        if self.tool.is_some() {
            // A question that waits holds the page.
            if self.question.is_some() {
                return None;
            }
            return self.tool_action(label);
        }
        match label {
            text::CHECK_AGAIN => Some(Effect::Ask(Ask::Check(activation::check_args(
                &self.allowed,
                &self.options,
            )))),
            text::ACTIVATE => {
                self.plan_for = Some(PlanFor::Activation);
                self.notice = None;
                Some(Effect::Ask(Ask::Plan(Plan::Activate(
                    activation::activate_args(&self.allowed, &self.options),
                ))))
            }
            text::DEACTIVATE => {
                // The plan of the power-off, which ends every hidden
                // session: its question says so.
                self.plan_for = Some(PlanFor::Deactivation);
                self.notice = None;
                Some(Effect::Ask(Ask::Plan(Plan::Deactivate(
                    deactivation::args(),
                ))))
            }
            text::CANCEL => self.cancel(),
            text::CLEAN_UP | text::RESET_RECORD => {
                self.notice = None;
                Some(Effect::Ask(Ask::Recover))
            }
            _ => None,
        }
    }

    /// What Escape does on the page: it cancels an activation before its
    /// point of no return, and nothing else.
    pub fn escape(&mut self) -> Option<Effect> {
        if self.question.is_some() {
            return None;
        }
        if self.tool.is_some() {
            return self.back().map(Effect::Ask);
        }
        self.cancel()
    }

    /// Ask whether to allow, for one activation, the risk the check of row
    /// `index` refused.
    pub fn allow(&mut self, index: usize) {
        if self.question.is_some() {
            return;
        }
        let page = self.page();
        let Some(check) = page.checks.get(index) else {
            return;
        };
        let Some(risk) = check.allow else {
            return;
        };
        self.asking = Some(Asking::Allow {
            risk,
            typed: String::new(),
        });
        self.question = Some(activation::allow_question(&check.message, true));
    }

    /// What the person typed so far into the open question's field.
    pub fn typed(&mut self, typed: &str) {
        let locked = match &mut self.asking {
            Some(
                Asking::Allow { typed: so_far, .. }
                | Asking::SameBoot { typed: so_far }
                | Asking::AllowStorage { typed: so_far },
            ) => {
                typed.clone_into(so_far);
                !activation::is_the_word(typed)
            }
            Some(Asking::Plan {
                word: Some(word),
                typed: so_far,
            }) => {
                typed.clone_into(so_far);
                !tools::is_the_folder(word, typed)
            }
            _ => return,
        };
        if let Some(question) = &mut self.question {
            question.locked = locked;
        }
    }

    /// Whether the window should close by itself: the person dismissed the
    /// password dialog, which is a cancel.
    #[must_use]
    pub fn quits(&self) -> bool {
        self.stage == Stage::Ended(Failure::PasswordDismissed)
    }

    fn cancel(&mut self) -> Option<Effect> {
        let activation = self.activation.as_mut()?;
        if !activation.cancel() {
            return None;
        }
        self.hung_up = true;
        Some(Effect::HangUp)
    }

    fn close_question(&mut self) {
        self.question = None;
        self.asking = None;
    }

    /// Forget the risks allowed, which hold for one activation: it was
    /// answered or withdrawn, or a recovery ran. A check that ran with them
    /// no longer stands, so it runs again once a status is in. Whether
    /// anything was allowed.
    fn forget_allowed(&mut self) -> bool {
        if self.allowed.is_empty() {
            return false;
        }
        self.allowed.clear();
        self.check = Check::NotRun;
        true
    }

    fn event(&mut self, event: &Event) {
        if let Event::KexecLine { text } = event {
            self.kexec_line(text);
            return;
        }
        if let Some(activation) = &mut self.activation {
            activation.event(event);
            return;
        }
        if let (
            Check::Running(rows),
            Event::Check {
                outcome, message, ..
            },
        ) = (&mut self.check, event)
        {
            rows.push(CheckView {
                outcome: *outcome,
                word: text::outcome_word(*outcome).to_string(),
                message: text::sentence(message),
                fix: String::new(),
                allow: None,
            });
        }
    }

    fn planned(&mut self, data: &PlanData) -> Vec<Ask> {
        self.shown_token = Some(data.token().to_string());
        let question = match (self.plan_for, data) {
            (Some(PlanFor::Activation), PlanData::Activate(plan)) => {
                let in_decoy_home = match &self.check {
                    Check::Done(report) => report.in_decoy_home(),
                    _ => false,
                };
                activation::activate_question(
                    plan,
                    &self.allowed,
                    self.options.summary(),
                    in_decoy_home,
                )
            }
            (Some(PlanFor::Deactivation), PlanData::Deactivate(plan)) => {
                if self.deactivation.is_some() || !plan.poweroff {
                    // Not the plan the window asked for: drop it.
                    self.deactivation = None;
                    self.plan_for = None;
                    return vec![Ask::Withdraw];
                }
                deactivation::question(plan)
            }
            (Some(PlanFor::Screen(asker)), data) => asker(data),
            (Some(PlanFor::Tool), PlanData::Kexec(plan)) => {
                if let Some(question) = self.kexec_planned(plan) {
                    self.asking = Some(Asking::Plan {
                        word: None,
                        typed: String::new(),
                    });
                    self.question = Some(question);
                    return Vec::new();
                }
                // Check: every check before the question passed; the plan
                // goes unanswered, so the program stops with the volume open.
                // The withdrawal is in flight like any other until the
                // worker says it is done.
                self.plan_for = None;
                self.kexec_in_flight = true;
                return vec![Ask::Withdraw];
            }
            (Some(PlanFor::Tool), data) => {
                if let Some((question, word)) = self.tool_question(data) {
                    self.asking = Some(Asking::Plan {
                        word,
                        typed: String::new(),
                    });
                    self.question = Some(question);
                    return Vec::new();
                }
                // Not the plan the tool asked for: drop it.
                self.plan_for = None;
                return vec![Ask::Withdraw];
            }
            // No screen waits for this plan: drop it at once.
            _ => {
                self.plan_for = None;
                return vec![Ask::Withdraw];
            }
        };
        self.asking = Some(Asking::Plan {
            word: None,
            typed: String::new(),
        });
        self.question = Some(question);
        Vec::new()
    }

    fn answered(&mut self, kind: Kind, value: &serde_json::Value) -> Vec<Ask> {
        match kind {
            // A tool's answer with no tool open to show it: nothing follows.
            Kind::Verify
            | Kind::Rehearse
            | Kind::Config
            | Kind::KexecCancel
            | Kind::KexecInit
            | Kind::KexecStatus
            | Kind::KexecClone
            | Kind::KexecSwapCheck
            | Kind::SessionEnd
            | Kind::SessionMedia
            | Kind::SessionUnfence => Vec::new(),
            Kind::SessionStatus => {
                self.session_status_answered(value);
                Vec::new()
            }
            // The engine's status says nothing of a session `nails-kexec`
            // entered.
            Kind::Status if self.in_kexec_session => Vec::new(),
            Kind::Status => match envelope::read::<StatusData>(value, "status") {
                Ok(envelope) => {
                    self.status = envelope.data;
                    self.status_error = envelope.error;
                    let check = self.check == Check::NotRun
                        && self.status.as_ref().is_some_and(checks_on_open);
                    let mut asks = Vec::new();
                    if check {
                        asks.push(Ask::Check(activation::check_args(
                            &self.allowed,
                            &self.options,
                        )));
                    }
                    // How the Emergency control ends the session, read once,
                    // in advance: firing asks nobody.
                    if self.shows_emergency() && !self.settings_asked {
                        self.settings_asked = true;
                        asks.push(Ask::ConfigShow);
                    }
                    asks
                }
                Err(error) => {
                    self.stage = Stage::Unreadable(error.0);
                    Vec::new()
                }
            },
            Kind::Check => {
                match envelope::read::<Readiness>(value, "check") {
                    Ok(envelope) => {
                        self.check = match (envelope.data, envelope.error) {
                            (Some(report), _) => Check::Done(report),
                            (None, error) => Check::Failed(error.unwrap_or_else(|| ErrorBody {
                                code: "check".to_string(),
                                message: "the check gave no result".to_string(),
                                next: None,
                                allowable: None,
                            })),
                        };
                    }
                    Err(error) => self.stage = Stage::Unreadable(error.0),
                }
                Vec::new()
            }
            Kind::Recover => {
                self.notice = Some(recovered(value));
                // What it left is the status's to say, and then the check's,
                // which runs without anything allowed before.
                self.forget_allowed();
                self.check = Check::NotRun;
                vec![Ask::Status]
            }
            Kind::Apply if matches!(self.plan_for, Some(PlanFor::Activation)) => {
                self.plan_for = None;
                self.close_question();
                self.activation_answered(value)
            }
            Kind::Apply if matches!(self.plan_for, Some(PlanFor::Deactivation)) => {
                self.plan_for = None;
                self.close_question();
                match deactivation::applied(value) {
                    Applied::Enqueued(enqueued) => {
                        self.deactivation = Some(enqueued);
                        Vec::new()
                    }
                    Applied::Failed(message) => {
                        self.deactivation = None;
                        self.notice = (!message.is_empty()).then_some(message);
                        vec![Ask::Status]
                    }
                }
            }
            Kind::Plan | Kind::Apply => {
                // What was allowed held for that one plan, refused too.
                if matches!(self.plan_for, Some(PlanFor::Activation)) {
                    self.forget_allowed();
                }
                self.plan_for = None;
                self.close_question();
                // A plan that settled instead of holding switches nothing.
                self.deactivation = None;
                self.notice = value["error"]["message"].as_str().map(text::sentence);
                vec![Ask::Status]
            }
        }
    }

    /// The way out of the page of a switch that did not come: the window's
    /// Close works again, and the page says what is left to do.
    fn overdue(&self, page: &mut Page) {
        page.no_input = false;
        if self.activation.is_some() {
            page.note = text::LOGOUT_LATE.to_string();
            page.fix = text::see_where_things_stand(self.engine.as_deref());
        } else {
            // It did not end in the few seconds the page announced.
            text::ENDING_LATE.clone_into(&mut page.description);
            page.fix = text::END_ANOTHER_WAY.to_string();
        }
    }

    /// The helper's answer to an activation's apply.
    fn activation_answered(&mut self, value: &serde_json::Value) -> Vec<Ask> {
        // Whatever it says, what was allowed held for this activation only.
        self.forget_allowed();
        let outcome = activation::outcome(value);
        if outcome == Outcome::Entering {
            // The switch is under way: Logging Out, whether the point of no
            // return was heard or not.
            self.activation = Some(Activation::PastThePoint);
            return Vec::new();
        }
        self.activation = None;
        if self.hung_up {
            self.stage = Stage::Over(Box::new(activation::over_page(
                &outcome,
                self.engine.as_deref(),
            )));
            return Vec::new();
        }
        self.notice = match outcome {
            Outcome::Failed(message) | Outcome::Cancelled(message) if !message.is_empty() => {
                Some(message)
            }
            _ => None,
        };
        // Whatever stopped it, the page checks again from the status.
        self.check = Check::NotRun;
        vec![Ask::Status]
    }

    /// The page to draw now.
    #[must_use]
    pub fn page(&self) -> Page {
        if let Some(finish) = self.emergency_fired {
            return pages::ending_now_page(finish);
        }
        let mut page = match &self.stage {
            Stage::Over(page) => return (**page).clone(),
            Stage::Starting => busy_page(text::STARTING, ""),
            Stage::WaitingForPassword => {
                busy_page(text::WAITING_FOR_PASSWORD, text::WAITING_FOR_PASSWORD_WHY)
            }
            Stage::Unreadable(why) => self.unreadable_page(why),
            Stage::Ended(failure) => self.failure_page(failure),
            Stage::Connected => match (&self.activation, &self.deactivation) {
                (Some(activation), _) => activation.page(),
                (None, Some(deactivation)) => deactivation.page(),
                (None, None) => self.tool_page().unwrap_or_else(|| self.session_page()),
            },
        };
        if self.switch_overdue && self.switch_pending() {
            self.overdue(&mut page);
        }
        if let Some(notice) = &self.notice {
            page.note = join(notice, &page.note);
        }
        // Nothing to press while a request runs, but the Cancel of the
        // activation that runs: the helper serves one request at a time.
        if self.running.is_some() && page.action != Some(text::CANCEL) {
            page.action = None;
            page.secondary = None;
            page.links.clear();
            page.choices.clear();
            page.back = false;
        }
        page.question.clone_from(&self.question);
        page.emergency = self.shows_emergency();
        if page.emergency {
            let (finish, instead) = self.emergency_finish();
            page.emergency_how = text::emergency_how(finish).to_string();
            // The page of a hidden session's status names what the control
            // does; any other page names it where it powers off instead of
            // ending as the setting says. But the page of a switch stays as
            // it is when the switch takes the helper with the session, as it
            // does, until the switch is overdue and the page names the
            // control as a way out.
            let named = page
                .facts
                .iter()
                .any(|(title, _)| title == text::FACT_EMERGENCY);
            let switching = instead == Some(emergency_setting::Instead::NoHelper)
                && self.switch_pending()
                && !self.switch_overdue;
            if instead.is_some() && !named && !switching {
                page.facts.push(self.emergency_fact());
            }
        }
        page
    }
}

/// Whether the decoy's page is its check: not while an interrupted
/// activation or an unreadable record waits to be dealt with first.
fn checks_on_open(status: &StatusData) -> bool {
    status.place == Place::Decoy
        && !matches!(
            status.attention,
            Some(Attention::Interrupted | Attention::RecordUnreadable)
        )
}

#[cfg(test)]
#[path = "model_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "model_activation_tests.rs"]
mod activation_tests;

#[cfg(test)]
#[path = "model_recover_tests.rs"]
mod recover_tests;

#[cfg(test)]
#[path = "model_deactivation_tests.rs"]
mod deactivation_tests;

#[cfg(test)]
#[path = "model_emergency_tests.rs"]
mod emergency_tests;

#[cfg(test)]
#[path = "model_switch_tests.rs"]
mod switch_tests;
