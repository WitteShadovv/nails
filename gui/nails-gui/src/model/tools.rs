// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! The window's tools, each a page of its own over the main page.
//!
//! On the decoy: Verify ([`verify`]), a request of its own as its CLI
//! command asks nothing first, and, where the entry lies beside the engine,
//! the entry ([`kexec`]) and setting up its volume with a copy of this system
//! ([`kexec_clone`]). A NixOS configuration is installed from a terminal, and
//! its page names the command.
//! In a hidden session that `nails` entered: ending it, powering off at once
//! and its disks ([`session`]). Back (or Escape) leaves a tool for the main
//! page, whose status it asks for again in a hidden session.

use nails_api::protocol::{MAX_LINE_BYTES, Op, PROTOCOL_VERSION, Request, validate};

use super::{CheckView, Effect, Group, Model, Page, Rest, Stage, View};
use crate::client::Answer;
use crate::text;
use crate::worker::{Ask, Kind};

mod kexec;
mod kexec_clone;
pub(crate) mod session;
mod verify;

/// A tool the main page offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolKind {
    /// Look for traces.
    Verify,
    /// Enter the hidden system.
    Kexec,
    /// Install a NixOS configuration onto the volume.
    KexecInit,
    /// Copy this system onto the volume.
    KexecClone,
    /// End the hidden session.
    SessionEnd,
    /// Power off at once.
    SessionEmergency,
    /// The session's disks.
    Media,
}

impl ToolKind {
    /// The tools of the decoy's main page.
    pub const DECOY: [ToolKind; 4] = [
        ToolKind::Verify,
        ToolKind::Kexec,
        ToolKind::KexecInit,
        ToolKind::KexecClone,
    ];

    /// The tools of a hidden session's main page.
    pub const SESSION: [ToolKind; 3] = [
        ToolKind::SessionEnd,
        ToolKind::SessionEmergency,
        ToolKind::Media,
    ];

    /// The tool's title, on its row and its page.
    #[must_use]
    pub fn title(self) -> &'static str {
        match self {
            ToolKind::Verify => text::VERIFY,
            ToolKind::Kexec => text::KEXEC,
            ToolKind::KexecInit => text::KEXEC_INIT,
            ToolKind::KexecClone => text::KEXEC_CLONE,
            ToolKind::SessionEnd => text::SESSION_END,
            ToolKind::SessionEmergency => text::SESSION_EMERGENCY,
            ToolKind::Media => text::SESSION_MEDIA,
        }
    }

    /// The line under its row.
    #[must_use]
    pub fn what(self) -> &'static str {
        match self {
            ToolKind::Verify => text::VERIFY_WHAT,
            ToolKind::Kexec => text::KEXEC_ROW,
            ToolKind::KexecInit => text::KEXEC_INIT_ROW,
            ToolKind::KexecClone => text::KEXEC_CLONE_ROW,
            ToolKind::SessionEnd => text::SESSION_END_ROW,
            ToolKind::SessionEmergency => text::SESSION_EMERGENCY_ROW,
            ToolKind::Media => text::SESSION_MEDIA_ROW,
        }
    }
}

/// A row of the main page that opens a tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// The tool it opens.
    pub tool: ToolKind,
    /// Its title.
    pub title: String,
    /// The line under it.
    pub subtitle: String,
}

/// An open tool and what it holds.
#[derive(Debug, Clone)]
pub(super) enum Tool {
    Verify(verify::Verify),
    Kexec(kexec::KexecEntry),
    KexecInit,
    KexecClone(kexec_clone::KexecClone),
    SessionEnd(session::End),
    SessionEmergency,
    Media(session::Media),
}

impl Tool {
    fn kind(&self) -> ToolKind {
        match self {
            Tool::Verify(_) => ToolKind::Verify,
            Tool::Kexec(_) => ToolKind::Kexec,
            Tool::KexecInit => ToolKind::KexecInit,
            Tool::KexecClone(_) => ToolKind::KexecClone,
            Tool::SessionEnd(_) => ToolKind::SessionEnd,
            Tool::SessionEmergency => ToolKind::SessionEmergency,
            Tool::Media(_) => ToolKind::Media,
        }
    }
}

/// What a tool knows of where it runs.
#[derive(Debug, Clone)]
pub(super) struct Context {
    /// The window runs in a hidden session.
    pub hidden: bool,
    /// The request that runs, if any.
    pub running: Option<Kind>,
}

/// A row of a group: `word` and `message`, and `fix` under them.
pub(super) fn row(
    outcome: nails_api::CheckOutcome,
    word: &str,
    message: String,
    fix: String,
) -> CheckView {
    CheckView {
        outcome,
        word: word.to_string(),
        message,
        fix,
    }
}

/// A group titled `title` of `rows`, or none when it has no rows.
pub(super) fn group(title: &str, rows: Vec<CheckView>) -> Option<Group> {
    (!rows.is_empty()).then(|| Group {
        title: title.to_string(),
        rows,
        rest: Rest::More,
    })
}

/// [`group`], whose rows `command` of the engine lists.
pub(super) fn listed_by(title: &str, rows: Vec<CheckView>, command: &str) -> Option<Group> {
    group(title, rows).map(|group| Group {
        rest: Rest::Listed(command.to_string()),
        ..group
    })
}

/// [`group`] of a run's lines, whose newest stay.
pub(super) fn said(rows: Vec<CheckView>) -> Option<Group> {
    group(text::GROUP_KEXEC_LINES, rows).map(|group| Group {
        rest: Rest::Earlier,
        ..group
    })
}

/// Whether the helper takes `op` as the window would send it: its shape, as
/// the helper's decoder checks it, and its line within the helper's limit,
/// with the longest number a request can carry. The helper refuses either
/// unread, and such a refusal ends the window's session, so a tool never
/// sends one.
pub(super) fn fits(op: &Op) -> bool {
    if validate(op).is_err() {
        return false;
    }
    let line = Request {
        v: PROTOCOL_VERSION,
        id: u64::MAX,
        op: op.clone(),
    }
    .to_line();
    line.len() < MAX_LINE_BYTES
}

/// The page every tool's page starts from: its title, Back, and nothing
/// else yet.
pub(super) fn tool_page(kind: ToolKind, description: &str) -> Page {
    Page {
        heading: kind.title().to_string(),
        description: description.to_string(),
        view: View::Tool(kind),
        back: true,
        ..Page::default()
    }
}

/// The engine's error message of `value`, an envelope that failed, as a
/// sentence; `None` for one that did not fail.
pub(super) fn error_of(value: &serde_json::Value) -> Option<(String, String)> {
    let error = value.get("error")?;
    let code = error["code"].as_str().unwrap_or_default().to_string();
    let message = error["message"].as_str().map(text::sentence)?;
    Some((code, message))
}

impl Model {
    /// The rows of the main page: a hidden session's, or the decoy's, the
    /// entry's only where the entry lies beside the engine.
    pub(super) fn links(&self) -> Vec<Link> {
        let tools: &[ToolKind] = if self.in_kexec_session {
            &ToolKind::SESSION
        } else {
            &ToolKind::DECOY
        };
        tools
            .iter()
            .filter(|&&tool| {
                tool == ToolKind::Verify || self.in_kexec_session || self.kexec_offered
            })
            .map(|&tool| Link {
                tool,
                title: tool.title().to_string(),
                subtitle: tool.what().to_string(),
            })
            .collect()
    }

    /// Open the tool of the main page's row `index`, and return its first
    /// ask.
    pub fn open(&mut self, index: usize) -> Option<Ask> {
        if self.question.is_some() || self.running.is_some() || self.kexec_in_flight {
            return None;
        }
        let link = self.page().links.into_iter().nth(index)?;
        self.notice = None;
        let (tool, first) = match link.tool {
            ToolKind::Verify => (Tool::Verify(verify::Verify::default()), None),
            ToolKind::Kexec => (
                Tool::Kexec(kexec::KexecEntry::default()),
                Some(Ask::KexecStatus),
            ),
            ToolKind::KexecInit => (Tool::KexecInit, None),
            ToolKind::KexecClone => (
                Tool::KexecClone(kexec_clone::KexecClone::default()),
                Some(Ask::KexecSwapCheck),
            ),
            ToolKind::SessionEnd | ToolKind::SessionEmergency | ToolKind::Media
                if !self.in_kexec_session =>
            {
                return None;
            }
            ToolKind::SessionEnd => (Tool::SessionEnd(session::End::default()), None),
            ToolKind::SessionEmergency => (Tool::SessionEmergency, None),
            ToolKind::Media => {
                let (media, first) = session::Media::open();
                (Tool::Media(media), Some(first))
            }
        };
        self.tool = Some(tool);
        first
    }

    /// Back from a tool to the main page, whose status a hidden session asks
    /// for again. A copy that was confirmed keeps its page until it ends, also
    /// while the swap is looked at again before it starts.
    pub fn back(&mut self) -> Option<Ask> {
        if matches!(self.stage, Stage::Ended(_))
            || self.question.is_some()
            || self.running.is_some()
            || self.kexec_in_flight
            || matches!(&self.tool, Some(Tool::KexecClone(clone)) if clone.pending())
        {
            return None;
        }
        if let Some(Tool::Verify(verify)) = &mut self.tool
            && verify.back()
        {
            return None;
        }
        // This computer goes down: no other page has anything to ask.
        let goes_down = match &self.tool {
            Some(Tool::SessionEnd(end)) => !end.offers(),
            Some(Tool::Kexec(entry)) => entry.handed(),
            _ => false,
        };
        if goes_down {
            return None;
        }
        self.tool.take()?;
        self.status_ask()
    }

    /// The tool's field was edited to `typed`.
    pub fn edited(&mut self, typed: &str) {
        match &mut self.tool {
            Some(Tool::Verify(verify)) => verify.edited(typed),
            Some(Tool::Kexec(entry)) => entry.edited(typed),
            Some(Tool::KexecClone(clone)) => clone.edited(typed),
            _ => {}
        }
    }

    /// The tool's field `index` after the first was edited to `typed`.
    pub fn edited_more(&mut self, index: usize, typed: &str) {
        match &mut self.tool {
            Some(Tool::Verify(verify)) => verify.edited_more(index, typed),
            Some(Tool::KexecClone(clone)) => clone.edited_more(index, typed),
            _ => {}
        }
    }

    /// The tool's switch was turned `on` or off.
    pub fn toggled(&mut self, on: bool) {
        if let Some(Tool::Verify(verify)) = &mut self.tool {
            verify.toggled(on);
        }
    }

    /// The tool's choice `index` was picked.
    pub fn choose(&mut self, index: usize) -> Option<Ask> {
        if self.question.is_some() || self.running.is_some() {
            return None;
        }
        match &mut self.tool {
            Some(Tool::Media(media)) => {
                if self.kexec_in_flight {
                    return None;
                }
                let (disk, question) = media.choose(index)?;
                self.asking = Some(super::Asking::Unfence(disk.identity));
                self.question = Some(question);
                None
            }
            Some(Tool::Verify(verify)) => {
                verify.choose(index);
                None
            }
            _ => None,
        }
    }

    /// The tool's second action.
    pub fn secondary(&mut self) -> Option<Effect> {
        if self.question.is_some() || self.kexec_in_flight {
            return None;
        }
        let label = self.page().secondary?;
        self.tool_action(label)
    }

    pub(super) fn context(&self) -> Context {
        Context {
            hidden: self.in_kexec_session,
            running: self.running,
        }
    }

    pub(super) fn tool_page(&self) -> Option<Page> {
        let cx = self.context();
        Some(match self.tool.as_ref()? {
            Tool::Verify(verify) => verify.page(&cx),
            Tool::Kexec(entry) => entry.page(&cx),
            Tool::KexecClone(clone) => clone.page(&cx),
            Tool::KexecInit => self.install_page(),
            Tool::SessionEnd(end) => end.page(cx.running),
            Tool::SessionEmergency => session::emergency_page(),
            Tool::Media(media) => media.page(cx.running),
        })
    }

    /// Install the Volume's System: the command, and nothing to press. `init`
    /// asks for a password for each account of the new system, which only the
    /// configuration names, so it runs where it can ask.
    fn install_page(&self) -> Page {
        let mut page = tool_page(ToolKind::KexecInit, text::KEXEC_INIT_WHAT);
        page.fix = text::install_from_terminal(self.engine.as_deref());
        page
    }

    pub(super) fn tool_action(&mut self, label: &str) -> Option<Effect> {
        if self.kexec_in_flight {
            return None;
        }
        let hidden = self.context().hidden;
        if label == text::SESSION_POWER_OFF {
            if self.in_kexec_session
                && matches!(&self.tool, Some(Tool::SessionEnd(end)) if end.offers())
            {
                self.asking = Some(super::Asking::SessionEnd);
                self.question = Some(session::End::question());
            }
            return None;
        }
        if label == text::SESSION_EMERGENCY_NOW {
            if matches!(self.tool, Some(Tool::SessionEmergency)) {
                return self.emergency();
            }
            return None;
        }
        if label == text::KEXEC_CLONE_ACTION {
            if let Some(Tool::KexecClone(clone)) = &self.tool
                && !hidden
                && !clone.pending()
                && let Some(args) = clone.args()
            {
                self.question = Some(kexec_clone::question(&args));
                self.asking = Some(super::Asking::KexecClone(args));
            }
            return None;
        }
        if label == text::KEXEC_CANCEL {
            if !hidden && matches!(&self.tool, Some(Tool::Kexec(entry)) if entry.offers_cancel()) {
                self.asking = Some(super::Asking::KexecCancel);
                self.question = Some(kexec::cancel_question());
            }
            return None;
        }
        let ask = match self.tool.as_mut()? {
            Tool::Verify(verify) => verify.action(label),
            Tool::Kexec(entry) if !hidden => entry.action(label),
            Tool::Media(_) if self.in_kexec_session => session::Media::action(label),
            Tool::Kexec(_)
            | Tool::KexecInit
            | Tool::KexecClone(_)
            | Tool::SessionEnd(_)
            | Tool::SessionEmergency
            | Tool::Media(_) => None,
        }?;
        if matches!(ask, Ask::Plan(_)) {
            self.planning = true;
        }
        self.track_kexec(Some(ask)).map(Effect::Ask)
    }

    pub(super) fn answers_tool(&self, kind: Kind) -> bool {
        match kind {
            Kind::Verify => self.tool.is_some(),
            Kind::KexecCancel | Kind::KexecStatus => matches!(self.tool, Some(Tool::Kexec(_))),
            Kind::KexecClone | Kind::KexecSwapCheck => {
                matches!(self.tool, Some(Tool::KexecClone(_)))
            }
            Kind::SessionEnd => matches!(self.tool, Some(Tool::SessionEnd(_))),
            Kind::SessionMedia | Kind::SessionUnfence => matches!(self.tool, Some(Tool::Media(_))),
            Kind::SessionStatus => false,
            Kind::Plan | Kind::Apply => self.planning,
        }
    }

    pub(super) fn tool_answered(&mut self, kind: Kind, answer: &Answer) -> Vec<Ask> {
        if matches!(kind, Kind::Plan | Kind::Apply) {
            self.planning = false;
            self.close_question();
        }
        match self.tool.as_mut() {
            Some(Tool::Verify(verify)) => verify.answered(answer),
            Some(Tool::Kexec(entry)) => {
                if kind == Kind::KexecStatus {
                    entry.status_answered(answer);
                    return Vec::new();
                }
                entry.answered(kind, answer);
                if entry.reads_status_again() {
                    return vec![Ask::KexecStatus];
                }
            }
            Some(Tool::KexecClone(clone)) => {
                if kind == Kind::KexecSwapCheck {
                    return clone.swap_answered(answer).into_iter().collect();
                }
                clone.answered(answer);
            }
            Some(Tool::SessionEnd(end)) => end.answered(answer),
            Some(Tool::Media(media)) => return media.answered(kind, answer),
            Some(Tool::KexecInit | Tool::SessionEmergency) | None => {}
        }
        Vec::new()
    }

    pub(super) fn kexec_planned(
        &mut self,
        data: &nails_api::protocol::KexecPlanData,
    ) -> Option<super::Question> {
        match &mut self.tool {
            Some(Tool::Kexec(entry)) => entry.planned(data),
            _ => None,
        }
    }

    pub(super) fn tool_withdrawn(&mut self) {
        if let Some(Tool::Kexec(entry)) = &mut self.tool {
            entry.withdrawn();
        }
    }

    pub(super) fn kexec_line(&mut self, line: &str) {
        if self.running == Some(Kind::KexecStatus) {
            return;
        }
        match &mut self.tool {
            Some(Tool::Kexec(entry)) => entry.line(line),
            Some(Tool::KexecClone(clone)) => clone.line(line),
            _ => {}
        }
    }

    pub(super) fn kexec_clone_start(
        &mut self,
        args: nails_api::protocol::KexecCloneArgs,
    ) -> Option<Ask> {
        if self.context().hidden {
            return None;
        }
        match &mut self.tool {
            Some(Tool::KexecClone(clone)) => clone.start(args),
            _ => None,
        }
    }

    /// The tool that is open, if any.
    #[must_use]
    pub fn open_tool(&self) -> Option<ToolKind> {
        self.tool.as_ref().map(Tool::kind)
    }
}

#[cfg(test)]
#[path = "tools_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tools_kexec_tests.rs"]
mod kexec_tests;

#[cfg(test)]
#[path = "tools_kexec_init_tests.rs"]
mod kexec_init_tests;

#[cfg(test)]
#[path = "tools_kexec_clone_tests.rs"]
mod kexec_clone_tests;

#[cfg(test)]
#[path = "tools_session_tests.rs"]
mod session_tests;
