// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The operations a window can run through the helper, each answered with the
//! exit code and the envelope the CLI gives for the same command under
//! `--json`.
//!
//! Each operation goes through the code its CLI command goes through: the
//! engine facade and the CLI's own envelope builders, or the CLI's command
//! handler itself under `--json`, whose envelope the helper captures instead
//! of printing ([`captured`]). So the two front ends cannot describe one
//! outcome differently.
//!
//! An operation the CLI confirms runs in two requests: the kexec entry (its
//! question) and a change of the configuration. The plan keeps what the
//! apply needs behind a single-use token drawn from the kernel's random
//! source; the apply carrying that token runs exactly that plan. Any other
//! request withdraws the plan, so a plan never outlives the next request. A
//! configuration plan holds no lock: its apply writes only while the file is
//! still what the plan read.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use nails_api::protocol::{
    ConfigChange, ConfigEditArgs, ConfigEditPlanData, ConfigShowArgs, ErrorCode, Op, ProtocolError,
    SettingValue, TOKEN_HEX_DIGITS,
};
use nails_core::RuntimeEnv;
use nails_core::app::config_edit;
use nails_core::cancel::CancelToken;

use super::session::{Answer, Dispatch, EventOut};
use super::{kexec, kexec_session, maintain};
use crate::cli::args::ConfigCommand;
use crate::cli::commands;
use crate::cli::output::envelope::{Envelope, ErrorBody, error_envelope};
use crate::cli::output::{ExitStatus, OutputMode, OutputSettings};

/// What a plan keeps for its apply.
pub(crate) enum Planned {
    /// A configuration change, checked against the file as it was read.
    ConfigEdit(Box<config_edit::Plan>),
    /// `nails-kexec activate`, waiting on its question.
    Kexec(Box<kexec::Asked>),
}

/// A plan waiting for its apply.
struct Pending {
    token: String,
    planned: Planned,
}

/// The engine behind a session.
pub(crate) struct Engine<'a> {
    pub(super) env: &'a RuntimeEnv,
    config: Option<PathBuf>,
    pending: Option<Pending>,
    /// The helper's end of the window's pipe, watched for a hangup while an
    /// activation runs. `None` where no pipe is watched (the unit tests).
    pub(super) pipe: Option<OwnedFd>,
    /// What a hidden session that `nails-kexec` entered needs of the system.
    pub(super) session: std::sync::Arc<dyn kexec_session::Seam>,
}

impl<'a> Engine<'a> {
    /// The engine for `env`, reading the configuration `config` names (the
    /// helper's own `--config`, never a path a window sends).
    pub(crate) fn new(env: &'a RuntimeEnv, config: Option<PathBuf>) -> Self {
        Self {
            env,
            config,
            pending: None,
            pipe: None,
            session: std::sync::Arc::new(kexec_session::Real),
        }
    }

    /// The engine, watching `pipe` (the helper's end of the window's pipe) for
    /// a hangup while an activation runs.
    pub(crate) fn watching(mut self, pipe: OwnedFd) -> Self {
        self.pipe = Some(pipe);
        self
    }

    /// Whether a plan waits for its apply.
    #[cfg(test)]
    pub(super) fn has_plan(&self) -> bool {
        self.pending.is_some()
    }

    pub(super) fn config(&self) -> Option<&Path> {
        self.config.as_deref()
    }

    /// Keep `planned` behind a fresh token and answer the plan of `command`
    /// with the data `data` makes of that token.
    pub(super) fn hold<T: serde::Serialize>(
        &mut self,
        command: &'static str,
        planned: Planned,
        data: impl FnOnce(String) -> T,
    ) -> Answer {
        let token = match random_token() {
            Ok(token) => token,
            Err(error) => {
                let body = ErrorBody::new(command, format!("could not draw a plan token: {error}"));
                return Answer::result(ExitStatus::Failed, &error_envelope(command, body));
            }
        };
        let answer = Answer::result(
            ExitStatus::Ok,
            &Envelope::success(command, data(token.clone())),
        );
        self.pending = Some(Pending { token, planned });
        answer
    }
}

impl Dispatch for Engine<'_> {
    fn run(&mut self, op: Op, mut events: EventOut) -> Answer {
        // A plan lives until the next request: its apply, or anything else,
        // which withdraws it and releases its lock before that request runs.
        let planned = match op.apply_token() {
            Some(token) => redeem(self.pending.take(), token),
            None => {
                self.pending = None;
                None
            }
        };
        match op {
            Op::ConfigPath => config(self.config(), &ConfigCommand::Path),
            Op::ConfigShow(ConfigShowArgs { nixos_flake }) => config(
                self.config(),
                &ConfigCommand::Show {
                    example: false,
                    nixos_flake,
                },
            ),
            Op::ConfigValidate => config(self.config(), &ConfigCommand::Validate { path: None }),
            // In a session `nails` entered, its own emergency, and the
            // helper's power-off after it. Refused anywhere else: no other
            // hidden session exists.
            Op::Emergency(_) => kexec_session::emergency(self.session.as_ref(), &mut events),
            Op::Verify(args) => maintain::verify(self.env, &args, self.config()),
            Op::ConfigEditPlan(args) => self.config_edit_plan(&args),
            Op::ConfigEditApply(_) => match planned {
                Some(Planned::ConfigEdit(plan)) => config_edit_apply(&plan),
                _ => bad_token(),
            },
            // The session answers the hello itself and never passes one on.
            Op::KexecPlan(args) => self.kexec_plan(&args, events),
            Op::KexecApply(_) => match planned {
                Some(Planned::Kexec(asked)) => kexec_answer(KEXEC_APPLY, asked.apply(&mut events)),
                _ => bad_token(),
            },
            Op::KexecCancel => self.kexec_cancel(events),
            Op::KexecInit(args) => self.kexec_init(&args, events),
            Op::KexecStatus => self.kexec_status(events),
            Op::KexecClone(args) => self.kexec_clone(args, events),
            Op::KexecSwapCheck => self.kexec_swap_check(),
            Op::SessionStatus => kexec_session::status(self.session.as_ref(), &mut events),
            Op::SessionEnd => kexec_session::end(&self.session, &mut events),
            Op::SessionMedia => kexec_session::media(self.session.as_ref(), &mut events),
            Op::SessionUnfence(args) => {
                kexec_session::unfence(self.session.as_ref(), &args, &mut events)
            }
            Op::Hello(_) => Answer::Refused(ProtocolError {
                code: ErrorCode::Handshake,
                message: "the hello was already given".to_string(),
            }),
        }
    }
}

/// The envelope names of the kexec operations.
const KEXEC_PLAN: &str = "kexec_plan";
const KEXEC_APPLY: &str = "kexec_apply";
const KEXEC_CANCEL: &str = "kexec_cancel";
const KEXEC_INIT: &str = "kexec_init";
const KEXEC_STATUS: &str = "kexec_status";
const KEXEC_CLONE: &str = "kexec_clone";
const KEXEC_SWAP_CHECK: &str = "kexec_swap_check";

impl Engine<'_> {
    /// The program beside the engine, refused in a helper pkexec started
    /// and in a session `nails-kexec` entered: an entry starts from the
    /// decoy, never from a hidden session.
    fn kexec_program(&self, command: &'static str) -> Result<crate::cli::trust::Trusted, Answer> {
        if self.env.pkexec_uid.is_some() || self.session.in_session() {
            let body = ErrorBody::new(command, "the kexec entry starts only from the decoy");
            return Err(Answer::result(
                ExitStatus::Unsupported,
                &error_envelope(command, body),
            ));
        }
        kexec::beside_engine().map_err(|text| {
            let body = ErrorBody::new(command, text);
            Answer::result(ExitStatus::Failed, &error_envelope(command, body))
        })
    }

    /// The plan half of the kexec entry: `activate` run up to its question.
    fn kexec_plan(
        &mut self,
        args: &nails_api::protocol::KexecArgs,
        mut events: EventOut,
    ) -> Answer {
        let program = match self.kexec_program(KEXEC_PLAN) {
            Ok(program) => program,
            Err(answer) => return answer,
        };
        let token = CancelToken::new();
        let _watch = self
            .pipe
            .as_ref()
            .and_then(|pipe| super::hangup::HangupWatch::start(pipe, token.clone()));
        // The descriptor the command runs from stays open until it started.
        let (command, _running_from) =
            kexec::command(program, &kexec::activate_args(args)).into_parts();
        match kexec::plan(command, &mut events, Some(&token)) {
            Err(text) => {
                let body = ErrorBody::new(KEXEC_PLAN, text);
                Answer::result(ExitStatus::Failed, &error_envelope(KEXEC_PLAN, body))
            }
            Ok(kexec::Planned::Ended(data)) => kexec_answer(KEXEC_PLAN, data),
            Ok(kexec::Planned::Asked(asked)) => {
                let data = asked.data(String::new());
                self.hold(KEXEC_PLAN, Planned::Kexec(asked), move |token| {
                    nails_api::protocol::KexecPlanData { token, ..data }
                })
            }
        }
    }

    /// `nails-kexec activate --cancel`.
    fn kexec_cancel(&self, events: EventOut) -> Answer {
        let program = match self.kexec_program(KEXEC_CANCEL) {
            Ok(program) => program,
            Err(answer) => return answer,
        };
        kexec_run(KEXEC_CANCEL, program, &kexec::cancel_args(), events, None)
    }

    /// `nails-kexec status`.
    fn kexec_status(&self, events: EventOut) -> Answer {
        let program = match self.kexec_program(KEXEC_STATUS) {
            Ok(program) => program,
            Err(answer) => return answer,
        };
        kexec_run(KEXEC_STATUS, program, &kexec::status_args(), events, None)
    }

    /// `nails-kexec init <source>`. A hang-up of the window stops it and
    /// everything it started, as Ctrl+C would. Refused where the init would replace the engine itself
    /// (`<volume>/nails`, which it makes a link to `nails-kexec`).
    fn kexec_init(&self, args: &nails_api::protocol::KexecInitArgs, events: EventOut) -> Answer {
        let program = match self.kexec_program(KEXEC_INIT) {
            Ok(program) => program,
            Err(answer) => return answer,
        };
        if let Err(text) = kexec::engine_survives_init() {
            let body = ErrorBody::new(KEXEC_INIT, text);
            return Answer::result(ExitStatus::Failed, &error_envelope(KEXEC_INIT, body));
        }
        let token = CancelToken::new();
        let _watch = self
            .pipe
            .as_ref()
            .and_then(|pipe| super::hangup::HangupWatch::start(pipe, token.clone()));
        kexec_run(
            KEXEC_INIT,
            program,
            &kexec::init_args(&args.source),
            events,
            Some(&token),
        )
    }
}

impl Engine<'_> {
    /// The swap check `init --clone` makes before it asks for the password,
    /// the same check: the window shows no password field while it fails.
    fn kexec_swap_check(&self) -> Answer {
        use nails_core::preflight::{PreFlightCheck, SwapCheck};
        if self.env.pkexec_uid.is_some() {
            let body = ErrorBody::new(
                KEXEC_SWAP_CHECK,
                "the kexec entry starts only from the decoy",
            );
            return Answer::result(
                ExitStatus::Unsupported,
                &error_envelope(KEXEC_SWAP_CHECK, body),
            );
        }
        let (code, lines) = match SwapCheck.run(&nails_core::RealFilesystem) {
            Ok(result) if !result.is_fail() => (Some(0), vec![result.message().to_string()]),
            Ok(result) => {
                let mut lines = vec![format!("swap: refused: {}", result.message())];
                lines.extend(result.remediation().map(str::to_string));
                (Some(1), lines)
            }
            Err(e) => (
                Some(1),
                vec![format!("swap: refused: the check did not run: {e}")],
            ),
        };
        kexec_answer(
            KEXEC_SWAP_CHECK,
            nails_api::protocol::KexecRunData { lines, code },
        )
    }

    /// `nails-kexec init --clone`, the password on its input. Refused where
    /// it would replace the engine, as `init` is; a hang-up stops it and
    /// everything it started.
    fn kexec_clone(
        &self,
        args: nails_api::protocol::KexecCloneArgs,
        mut events: EventOut,
    ) -> Answer {
        let nails_api::protocol::KexecCloneArgs { with, password } = args;
        // The password goes into the program's input now, and this copy of
        // it is wiped at once, whatever happens next.
        let input = {
            let password = kexec::Wiped(password.into_bytes());
            kexec::Wiped(kexec::clone_input(&password.0))
        };
        let program = match self.kexec_program(KEXEC_CLONE) {
            Ok(program) => program,
            Err(answer) => return answer,
        };
        if let Err(text) = kexec::engine_survives_init() {
            let body = ErrorBody::new(KEXEC_CLONE, text);
            return Answer::result(ExitStatus::Failed, &error_envelope(KEXEC_CLONE, body));
        }
        let token = CancelToken::new();
        let _watch = self
            .pipe
            .as_ref()
            .and_then(|pipe| super::hangup::HangupWatch::start(pipe, token.clone()));
        let (line, _running_from) = kexec::command(program, &kexec::clone_args(&with)).into_parts();
        let text = match kexec::run_with_input(line, input, &mut events, Some(&token)) {
            Ok(kexec::Planned::Ended(data)) => return kexec_answer(KEXEC_CLONE, data),
            Ok(kexec::Planned::Asked(_)) => {
                "the program asked a question it never asks".to_string()
            }
            Err(text) => text,
        };
        let body = ErrorBody::new(KEXEC_CLONE, text);
        Answer::result(ExitStatus::Failed, &error_envelope(KEXEC_CLONE, body))
    }
}

/// Run `program` with `args` to its end, for `command`: a verb that asks
/// nothing, so a question is not its own, and dropping it withdraws it.
fn kexec_run(
    command: &'static str,
    program: crate::cli::trust::Trusted,
    args: &[String],
    mut events: EventOut,
    cancel: Option<&CancelToken>,
) -> Answer {
    let (line, _running_from) = kexec::command(program, args).into_parts();
    let text = match kexec::plan(line, &mut events, cancel) {
        Ok(kexec::Planned::Ended(data)) => return kexec_answer(command, data),
        Ok(kexec::Planned::Asked(_)) => "the program asked a question it never asks".to_string(),
        Err(text) => text,
    };
    let body = ErrorBody::new(command, text);
    Answer::result(ExitStatus::Failed, &error_envelope(command, body))
}

/// The answer of a kexec run that ended: passed only on exit code 0.
fn kexec_answer(command: &'static str, data: nails_api::protocol::KexecRunData) -> Answer {
    let ok = data.code == Some(0);
    let exit = if ok {
        ExitStatus::Ok
    } else {
        ExitStatus::Failed
    };
    Answer::result(exit, &Envelope::outcome(command, ok, data))
}

/// What the plan `pending` keeps, when `token` is its token. Either way the
/// plan is spent.
fn redeem(pending: Option<Pending>, token: &str) -> Option<Planned> {
    pending
        .filter(|pending| pending.token == token)
        .map(|pending| pending.planned)
}

/// The refusal of an apply whose token names no plan of its kind.
fn bad_token() -> Answer {
    Answer::Refused(ProtocolError {
        code: ErrorCode::BadToken,
        message: "the token names no plan: make the plan again".to_string(),
    })
}

/// The output settings of a CLI command run for the window: `--json`, since
/// the helper answers with the envelope.
pub(super) fn json_settings() -> OutputSettings {
    OutputSettings {
        mode: OutputMode::Json,
        ..OutputSettings::default()
    }
}

/// Run `handler`, a CLI command handler under [`json_settings`], and answer
/// with its exit status and the envelope it printed, captured instead of
/// printed. A handler that printed none (none does under `--json`) answers as
/// a failure of `command`.
pub(super) fn captured(command: &'static str, handler: impl FnOnce() -> ExitStatus) -> Answer {
    let (exit, line) = crate::cli::output::envelope::capture(handler);
    answer_from(command, exit, line)
}

/// The answer of `command`, which ended with `exit` and printed `line`.
pub(super) fn answer_from(command: &'static str, exit: ExitStatus, line: Option<String>) -> Answer {
    match line.as_deref().map(serde_json::from_str) {
        Some(Ok(envelope)) => Answer::Result { exit, envelope },
        _ => {
            let body = ErrorBody::new(command, "the operation reported no result");
            Answer::result(ExitStatus::Failed, &error_envelope(command, body))
        }
    }
}

/// A `nails config` subcommand.
fn config(config: Option<&Path>, command: &ConfigCommand) -> Answer {
    let (exit, envelope) = commands::config::json_outcome(config, command);
    Answer::Result { exit, envelope }
}

impl Engine<'_> {
    /// The plan half of `nails config set` and `nails config unset`, on the
    /// helper's own configuration: make the changes and check them as the CLI
    /// does, write nothing, and keep the plan behind a token. A change the
    /// file already holds answers as the CLI does and keeps nothing.
    fn config_edit_plan(&mut self, args: &ConfigEditArgs) -> Answer {
        let plan = match edits(args).and_then(|edits| config_edit::plan(self.config(), &edits)) {
            Ok(plan) => plan,
            Err(failure) => return config_edit_failure(&failure),
        };
        if !plan.writes() {
            return Answer::result(ExitStatus::Ok, &Envelope::success(CONFIG, plan.data()));
        }
        let path = plan.path().display().to_string();
        let changes = plan
            .change_data()
            .into_iter()
            .map(|change| ConfigChange {
                key: change.key.to_string(),
                before: change.before,
                after: change.after,
            })
            .collect();
        self.hold(CONFIG, Planned::ConfigEdit(Box::new(plan)), |token| {
            ConfigEditPlanData {
                path,
                changes,
                token,
            }
        })
    }
}

/// The apply half of a configuration change: write the plan, while the file
/// is still what the plan read.
fn config_edit_apply(plan: &config_edit::Plan) -> Answer {
    match config_edit::apply(plan) {
        Ok(applied) => Answer::result(ExitStatus::Ok, &Envelope::success(CONFIG, applied.data())),
        Err(failure) => config_edit_failure(&failure),
    }
}

/// The engine's edits for the window's changes: each key a setting, each
/// value of the kind it takes, refused as `config set` and `config unset`
/// refuse them before any file is read. An empty list is refused too, in the
/// words `config set` has for no value: it takes one name at least, and
/// `config unset` is the way back to the default.
fn edits(args: &ConfigEditArgs) -> Result<Vec<config_edit::Edit>, config_edit::Failure> {
    let known = |key: &str| {
        config_edit::setting(key)
            .ok_or_else(|| config_edit::Failure::Usage(config_edit::unknown_key(key)))
    };
    let mut edits = Vec::with_capacity(args.set.len() + args.unset.len());
    for setting in &args.set {
        let known = known(&setting.key)?;
        let value = match &setting.value {
            SettingValue::Bool(value) => config_edit::Value::Bool(*value),
            SettingValue::Integer(value) => config_edit::Value::Integer(*value),
            SettingValue::Text(value) => config_edit::Value::Text(value.clone()),
            SettingValue::List(values) if values.is_empty() => {
                let words = known.parse(&[]).err().unwrap_or_default();
                return Err(config_edit::Failure::Usage(words));
            }
            SettingValue::List(values) => config_edit::Value::Names(values.clone()),
        };
        known.check(&value).map_err(config_edit::Failure::Usage)?;
        edits.push(config_edit::Edit::Set(known, value));
    }
    for key in &args.unset {
        edits.push(config_edit::Edit::Unset(known(key)?));
    }
    Ok(edits)
}

/// A configuration change refused or failed, as `nails config set` reports
/// it.
fn config_edit_failure(failure: &config_edit::Failure) -> Answer {
    let body = commands::config_edit::failure_body(failure, "config set");
    Answer::result(failure.exit_status(), &error_envelope(CONFIG, body))
}

const CONFIG: &str = "config";

/// A fresh token: [`TOKEN_HEX_DIGITS`] hexadecimal digits from the kernel's
/// random source.
fn random_token() -> std::io::Result<String> {
    use std::io::Read;
    let mut bytes = [0u8; TOKEN_HEX_DIGITS / 2];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
#[path = "ops_tests.rs"]
mod tests;
