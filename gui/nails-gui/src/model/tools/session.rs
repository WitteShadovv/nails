// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! The pages of a hidden session that `nails` entered, beside its
//! status (the session's own page, `crate::model::kexec_session`):
//!
//! - **End Session** asks first, then runs `nails deactivate` through
//!   the helper. The helper powers off at once where that fails; the window
//!   fires its own Emergency too where the answer is anything but a pass
//!   (`crate::model::Model::take_fail_closed`).
//! - **Emergency** fires the window's Emergency control, which asks
//!   nothing: the helper runs `nails emergency`.
//! - **Removable Media** lists the disks `nails media` prints and
//!   opens one plugged in since the start, after a question that says its
//!   data leaves the session, with `nails unfence <identity>`.
//!
//! Every refusal shows with its identifier, its text and its remedy
//! (`crate::kexec_lines`); pass or failure comes from the exit code alone.

use nails_api::CheckOutcome;
use nails_api::protocol::KexecRunData;

use super::kexec::rows;
use super::{ToolKind, error_of, group, listed_by, row, said, tool_page};
use crate::client::Answer;
use crate::envelope;
use crate::kexec_lines;
use crate::model::{Choice, Page, Question};
use crate::text;
use crate::worker::{Ask, Kind, SessionAsk};

/// How a run of a session's verb came out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ran {
    /// It ended with this code, after these lines.
    Ended {
        /// Its lines.
        lines: Vec<String>,
        /// Its exit code.
        code: Option<i32>,
    },
    /// The helper refused or failed, in its words.
    Failed(String),
}

impl Ran {
    /// Read the answer of `command`.
    pub(crate) fn read(answer: &Answer, command: &str) -> Self {
        match envelope::read::<KexecRunData>(&answer.envelope, command) {
            Ok(read) => match read.data {
                Some(data) => Ran::Ended {
                    lines: data.lines,
                    code: data.code,
                },
                None => Ran::Failed(
                    error_of(&answer.envelope)
                        .map_or_else(|| text::NO_RESULT.to_string(), |(_, message)| message),
                ),
            },
            Err(error) => Ran::Failed(text::sentence(&error.0)),
        }
    }

    /// Whether it passed: exit code 0, nothing else.
    pub(crate) fn passed(&self) -> bool {
        matches!(self, Ran::Ended { code, .. } if kexec_lines::passed(*code))
    }

    /// Its lines, none where the helper failed.
    pub(crate) fn lines(&self) -> &[String] {
        match self {
            Ran::Ended { lines, .. } => lines,
            Ran::Failed(_) => &[],
        }
    }

    /// The page's note and groups for this run: its refusals with their
    /// identifiers, texts and remedies, and its other lines, skipping those
    /// `skip` takes.
    pub(crate) fn show(&self, page: &mut Page, skip: impl Fn(&str) -> bool) {
        let kept: Vec<String> = self
            .lines()
            .iter()
            .filter(|line| !skip(line.as_str()))
            .cloned()
            .collect();
        let (refusals, others) = rows(&kexec_lines::read(&kept));
        match self {
            Ran::Ended { code, .. } if !kexec_lines::passed(*code) && refusals.is_empty() => {
                page.note = text::kexec_failed(*code);
            }
            Ran::Failed(message) => page.note.clone_from(message),
            Ran::Ended { .. } => {}
        }
        page.groups.extend(
            [group(text::GROUP_REFUSALS, refusals), said(others)]
                .into_iter()
                .flatten(),
        );
    }
}

/// End Session.
#[derive(Debug, Clone, Default)]
pub(crate) struct End {
    /// The power-off was asked for and not answered yet.
    asked: bool,
    /// How it came out.
    ran: Option<Ran>,
}

impl End {
    /// Whether the page offers its action now.
    pub(crate) fn offers(&self) -> bool {
        !self.asked && self.ran.is_none()
    }

    /// Whether the power-off began.
    pub(crate) fn passed(&self) -> bool {
        self.ran.as_ref().is_some_and(Ran::passed)
    }

    /// The question before the power-off.
    pub(crate) fn question() -> Question {
        Question {
            heading: text::SESSION_END_QUESTION.to_string(),
            body: text::SESSION_END_QUESTION_WHAT.to_string(),
            confirm: text::SESSION_END_CONFIRM.to_string(),
            destructive: true,
            prompt: None,
            locked: false,
        }
    }

    /// The power-off, once the question was answered yes.
    pub(crate) fn start(&mut self) -> Option<Ask> {
        if !self.offers() {
            return None;
        }
        self.asked = true;
        Some(Ask::Session(SessionAsk::End))
    }

    /// Take in its answer.
    pub(crate) fn answered(&mut self, answer: &Answer) {
        self.asked = false;
        self.ran = Some(Ran::read(answer, "session_end"));
    }

    /// The page.
    pub(crate) fn page(&self, running: Option<Kind>) -> Page {
        let mut page = tool_page(ToolKind::SessionEnd, text::SESSION_END_WHAT);
        match &self.ran {
            Some(ran) if ran.passed() => {
                page.heading = text::SESSION_ENDED.to_string();
                page.note = text::SESSION_ENDED_WHAT.to_string();
                page.urgent = true;
                page.back = false;
                page.no_input = true;
            }
            Some(ran) => {
                // The helper powered off, or tried to: the window's own
                // Emergency fires too, and the page names the button.
                page.heading = text::KEXEC_SWITCH_OFF.to_string();
                page.urgent = true;
                ran.show(&mut page, |_| false);
                page.note = text::KEXEC_SWITCH_OFF_WHAT.to_string();
                page.back = false;
            }
            None => {}
        }
        page.busy = (running == Some(Kind::SessionEnd)).then(|| text::SESSION_ENDING.to_string());
        if self.offers() {
            page.action = Some(text::SESSION_POWER_OFF);
            page.action_kind = crate::model::ActionKind::Destructive;
        }
        page
    }
}

/// The Emergency page: it holds nothing, the control does the rest.
pub(crate) fn emergency_page() -> Page {
    let mut page = tool_page(ToolKind::SessionEmergency, text::SESSION_EMERGENCY_WHAT);
    page.action = Some(text::SESSION_EMERGENCY_NOW);
    page.action_kind = crate::model::ActionKind::Destructive;
    page
}

/// What `nails media` says of one disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Disk {
    /// `<major>:<minor>:<diskseq>`.
    pub identity: String,
    /// Where it stands.
    pub state: DiskState,
    /// Its size in bytes.
    pub bytes: u64,
    /// Its vendor and model.
    pub name: String,
}

/// Where a disk stands for the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiskState {
    /// Present at the start: never opened.
    Entry,
    /// Found since, and no USB disk or SD card: never opened.
    Fixed,
    /// A USB disk or an SD card plugged in since, closed.
    Fenced,
    /// Opened to the session.
    Unfenced,
}

/// The word that starts a disk's line.
const MEDIA_WORD: &str = "media";

/// A line of `nails media`: `media <identity> <state> <bytes>
/// <name>`. `None` for any other line.
pub(crate) fn disk(line: &str) -> Option<Disk> {
    let rest = line.strip_prefix(MEDIA_WORD)?.strip_prefix(' ')?;
    let mut words = rest.splitn(4, ' ');
    let identity = words.next()?;
    let state = match words.next()? {
        "entry" => DiskState::Entry,
        "fixed" => DiskState::Fixed,
        "fenced" => DiskState::Fenced,
        "unfenced" => DiskState::Unfenced,
        _ => return None,
    };
    let bytes = words.next()?.parse().ok()?;
    let name = words.next().unwrap_or("-").trim();
    let shaped = nails_api::protocol::validate(&nails_api::protocol::Op::SessionUnfence(
        nails_api::protocol::UnfenceArgs {
            identity: identity.to_string(),
        },
    ))
    .is_ok();
    shaped.then(|| Disk {
        identity: identity.to_string(),
        state,
        bytes,
        name: if name.is_empty() { "-" } else { name }.to_string(),
    })
}

/// Removable Media.
#[derive(Debug, Clone, Default)]
pub(crate) struct Media {
    /// The last list.
    listed: Option<Ran>,
    /// The last open, until the list is read again.
    opened: Option<Ran>,
}

impl Media {
    /// The page opened: read the disks.
    pub(crate) fn open() -> (Self, Ask) {
        (Self::default(), Ask::Session(SessionAsk::Media))
    }

    /// The disks of the last list.
    pub(crate) fn disks(&self) -> Vec<Disk> {
        self.listed
            .as_ref()
            .map(|ran| ran.lines().iter().filter_map(|line| disk(line)).collect())
            .unwrap_or_default()
    }

    /// The disks the page offers to open, in their order.
    fn closed(&self) -> Vec<Disk> {
        if !self.listed.as_ref().is_some_and(Ran::passed) {
            return Vec::new();
        }
        self.disks()
            .into_iter()
            .filter(|disk| disk.state == DiskState::Fenced)
            .collect()
    }

    /// The disk of choice `index`, to open after its question.
    pub(crate) fn choose(&self, index: usize) -> Option<(Disk, Question)> {
        let disk = self.closed().into_iter().nth(index)?;
        let question = Question {
            heading: text::SESSION_UNFENCE_QUESTION.to_string(),
            body: text::unfence_consequence(&disk.name, disk.bytes),
            confirm: text::SESSION_UNFENCE_CONFIRM.to_string(),
            destructive: true,
            prompt: None,
            locked: false,
        };
        Some((disk, question))
    }

    /// The ask for the page's action.
    pub(crate) fn action(label: &str) -> Option<Ask> {
        (label == text::SESSION_MEDIA_AGAIN).then_some(Ask::Session(SessionAsk::Media))
    }

    /// Take in the answer of a `kind` request; the list is read again after
    /// an open.
    pub(crate) fn answered(&mut self, kind: Kind, answer: &Answer) -> Vec<Ask> {
        match kind {
            Kind::SessionMedia => {
                self.listed = Some(Ran::read(answer, "session_media"));
                Vec::new()
            }
            Kind::SessionUnfence => {
                self.opened = Some(Ran::read(answer, "session_unfence"));
                vec![Ask::Session(SessionAsk::Media)]
            }
            _ => Vec::new(),
        }
    }

    /// The page.
    pub(crate) fn page(&self, running: Option<Kind>) -> Page {
        let mut page = tool_page(ToolKind::Media, text::SESSION_MEDIA_WHAT);
        if let Some(opened) = &self.opened {
            page.heading = if opened.passed() {
                text::SESSION_UNFENCED
            } else {
                text::SESSION_NOT_UNFENCED
            }
            .to_string();
            page.urgent = !opened.passed();
            opened.show(&mut page, |_| false);
        }
        if let Some(listed) = &self.listed {
            listed.show(&mut page, |line| disk(line).is_some());
            if listed.passed() {
                let disks = self.disks();
                let rows_of = |state: DiskState, outcome: CheckOutcome, word: &str| {
                    disks
                        .iter()
                        .filter(|disk| disk.state == state)
                        .map(|disk| {
                            row(
                                outcome,
                                word,
                                text::media_disk(&disk.name, disk.bytes),
                                String::new(),
                            )
                        })
                        .collect::<Vec<_>>()
                };
                page.groups.extend(
                    [
                        listed_by(
                            text::GROUP_MEDIA_OPEN,
                            rows_of(
                                DiskState::Unfenced,
                                CheckOutcome::Warn,
                                text::MEDIA_OPEN_WORD,
                            ),
                            "media",
                        ),
                        listed_by(
                            text::GROUP_MEDIA_ENTRY,
                            rows_of(DiskState::Entry, CheckOutcome::Pass, text::MEDIA_ENTRY_WORD),
                            "media",
                        ),
                        listed_by(
                            text::GROUP_MEDIA_FIXED,
                            rows_of(DiskState::Fixed, CheckOutcome::Pass, text::MEDIA_ENTRY_WORD),
                            "media",
                        ),
                    ]
                    .into_iter()
                    .flatten(),
                );
                page.choices = self
                    .closed()
                    .iter()
                    .map(|disk| Choice {
                        title: text::media_open(&disk.name, disk.bytes),
                        subtitle: text::GROUP_MEDIA_FENCED.to_string(),
                    })
                    .collect();
                if page.choices.is_empty() && self.opened.is_none() {
                    page.note = text::SESSION_MEDIA_NONE.to_string();
                }
            } else {
                page.urgent = true;
            }
        }
        page.busy = match running {
            Some(Kind::SessionMedia) => Some(text::SESSION_MEDIA_READING.to_string()),
            Some(Kind::SessionUnfence) => Some(text::SESSION_UNFENCING.to_string()),
            _ => None,
        };
        page.action = Some(text::SESSION_MEDIA_AGAIN);
        page.action_kind = crate::model::ActionKind::Plain;
        page
    }
}
