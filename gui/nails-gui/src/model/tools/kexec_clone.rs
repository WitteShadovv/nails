// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! Copy This System onto the Volume: `nails-kexec init --clone` through the
//! helper, the kexec preview's setup from the running system (Debian,
//! Ubuntu, Fedora and Arch), instead of a NixOS flake.
//!
//! The page takes the folders `--with` may add and the copy's new password,
//! typed twice into fields that show dots. The window sends the password
//! only once both match and the helper would take it; the helper gives it
//! to the program on its input, never on its command line. The install asks
//! first, streams the program's lines, shows each refusal with its id, text
//! and remedy, and reads only exit code 0 as copied. Once a copy is asked
//! for, the window forgets the password. Only on the decoy, by both
//! readings: fail closed.

use nails_api::protocol::{KexecCloneArgs, KexecRunData, Op};

use super::kexec::rows;
use super::{Context, ToolKind, error_of, fits, group, tool_page};
use crate::client::Answer;
use crate::envelope;
use crate::kexec_lines;
use crate::model::{Field, Page, Question};
use crate::text;
use crate::worker::{Ask, Kind};

/// How the last copy came out.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    /// The program ended, with this code.
    Ended(Option<i32>),
    /// The helper refused or failed, in its words.
    Failed(String),
}

/// What the page knows.
#[derive(Clone, Default)]
pub(crate) struct KexecClone {
    /// The folders to add, as typed.
    with: String,
    /// The password, and the same again, as typed.
    password: String,
    again: String,
    /// The program's lines, as they came.
    lines: Vec<String>,
    /// How the last copy came out.
    outcome: Option<Outcome>,
    /// A copy was asked for and has not answered yet.
    pending: bool,
    /// The swap check's answer: passed, or its lines.
    swap: Option<Result<(), Vec<String>>>,
    /// The copy confirmed, waiting for the swap check again just before it
    /// goes.
    awaiting: Option<KexecCloneArgs>,
}

/// Overwrite `text`'s bytes with zeros, then empty it.
pub(crate) fn wipe(text: &mut String) {
    let mut bytes = std::mem::take(text).into_bytes();
    bytes.fill(0);
    std::hint::black_box(&bytes);
}

impl std::fmt::Debug for KexecClone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KexecClone")
            .field("with", &self.with)
            .field("lines", &self.lines.len())
            .field("outcome", &self.outcome)
            .field("pending", &self.pending)
            .finish_non_exhaustive()
    }
}

impl KexecClone {
    /// The folders field changed to `typed`.
    pub(crate) fn edited(&mut self, typed: &str) {
        typed.clone_into(&mut self.with);
    }

    /// Password field `index` (0 the password, 1 the same again) changed.
    pub(crate) fn edited_more(&mut self, index: usize, typed: &str) {
        let field = match index {
            0 => &mut self.password,
            1 => &mut self.again,
            _ => return,
        };
        wipe(field);
        field.push_str(typed);
    }

    /// A line the program printed.
    pub(crate) fn line(&mut self, line: &str) {
        self.lines.push(line.to_string());
    }

    /// Whether a copy is asked for and not answered yet.
    pub(crate) fn pending(&self) -> bool {
        self.pending
    }

    /// The arguments for what is typed, once the passwords match and the
    /// helper would take them.
    pub(crate) fn args(&self) -> Option<KexecCloneArgs> {
        if self.swap != Some(Ok(())) || self.password != self.again {
            return None;
        }
        let args = KexecCloneArgs {
            with: self.with.split_whitespace().map(str::to_string).collect(),
            password: self.password.clone(),
        };
        fits(&Op::KexecClone(args.clone())).then_some(args)
    }

    /// The copy the question confirmed, of the arguments it showed; the
    /// window forgets the password then. One at a time.
    pub(crate) fn start(&mut self, args: KexecCloneArgs) -> Option<Ask> {
        if self.pending {
            return None;
        }
        self.pending = true;
        wipe(&mut self.password);
        wipe(&mut self.again);
        self.lines.clear();
        self.outcome = None;
        // The swap check runs again right before the password goes.
        self.awaiting = Some(args);
        Some(Ask::KexecSwapCheck)
    }

    /// Take in the swap check's answer: the copy waiting on it goes when it
    /// passed, and is dropped, its password wiped, when it did not.
    pub(crate) fn swap_answered(&mut self, answer: &Answer) -> Option<Ask> {
        let lines = match envelope::read::<KexecRunData>(&answer.envelope, "kexec_swap_check") {
            Ok(read) => read.data.map_or_else(
                || {
                    vec![
                        error_of(&answer.envelope)
                            .map_or_else(|| text::NO_RESULT.to_string(), |(_, message)| message),
                    ]
                },
                |data| {
                    if kexec_lines::passed(data.code) {
                        Vec::new()
                    } else {
                        data.lines
                    }
                },
            ),
            Err(error) => vec![text::sentence(&error.0)],
        };
        let passed = lines.is_empty();
        self.swap = Some(if passed { Ok(()) } else { Err(lines) });
        let awaiting = self.awaiting.take();
        if passed {
            return awaiting.map(Ask::KexecClone);
        }
        if let Some(mut args) = awaiting {
            wipe(&mut args.password);
            self.pending = false;
        }
        None
    }

    /// Take in the copy's answer.
    pub(crate) fn answered(&mut self, answer: &Answer) {
        self.pending = false;
        self.outcome = Some(
            match envelope::read::<KexecRunData>(&answer.envelope, "kexec_clone") {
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
        let mut page = tool_page(ToolKind::KexecClone, text::KEXEC_CLONE_WHAT);
        let (refusals, others) = rows(&kexec_lines::read_init(&self.lines));
        match &self.outcome {
            Some(Outcome::Ended(code)) if kexec_lines::passed(*code) => {
                page.heading = text::KEXEC_CLONE_DONE.to_string();
            }
            Some(Outcome::Ended(code)) => {
                page.heading = text::KEXEC_CLONE_FAILED.to_string();
                page.urgent = true;
                if refusals.is_empty() {
                    page.note = text::kexec_failed(*code);
                }
            }
            Some(Outcome::Failed(message)) => {
                page.heading = text::KEXEC_CLONE_FAILED.to_string();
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
        page.busy = (cx.running == Some(Kind::KexecClone)).then(|| text::KEXEC_COPYING.to_string());
        match &self.swap {
            None => page.note = text::KEXEC_SWAP_CHECKING.to_string(),
            Some(Err(lines)) => {
                page.urgent = true;
                page.note = text::KEXEC_SWAP_REFUSED.to_string();
                let (refusals, _) = rows(&kexec_lines::read(lines));
                if let Some(swap) = group(text::GROUP_KEXEC_SWAP, refusals) {
                    page.groups.insert(0, swap);
                }
            }
            Some(Ok(())) => {}
        }
        page.busy = page.busy.or_else(|| {
            (cx.running == Some(Kind::KexecSwapCheck))
                .then(|| text::KEXEC_SWAP_CHECKING.to_string())
        });
        // Never in a hidden session, by either reading: fail closed. No
        // password is taken until the swap check passed.
        if !cx.hidden && !self.pending && self.swap == Some(Ok(())) {
            page.action = Some(text::KEXEC_CLONE_ACTION);
            page.action_locked = self.args().is_none();
            page.field = Some(Field {
                label: text::FIELD_KEXEC_WITH.to_string(),
                text: self.with.clone(),
                hint: text::KEXEC_WITH_HINT.to_string(),
            });
            let differ = self.password != self.again;
            page.more_fields = vec![
                Field {
                    label: text::FIELD_KEXEC_PASSWORD.to_string(),
                    text: self.password.clone(),
                    hint: text::KEXEC_PASSWORD_HINT.to_string(),
                },
                Field {
                    label: text::FIELD_KEXEC_PASSWORD_AGAIN.to_string(),
                    text: self.again.clone(),
                    hint: if differ {
                        text::KEXEC_PASSWORDS_DIFFER
                    } else {
                        ""
                    }
                    .to_string(),
                },
            ];
            page.more_fields_secret = true;
        }
        page
    }
}

/// The question before the copy with `args`.
pub(crate) fn question(args: &KexecCloneArgs) -> Question {
    Question {
        heading: text::KEXEC_CLONE_QUESTION.to_string(),
        body: text::kexec_clone_consequence(&args.with),
        confirm: text::KEXEC_CLONE_CONFIRM.to_string(),
        destructive: false,
        prompt: None,
        locked: false,
    }
}
