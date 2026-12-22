// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! The window in a hidden session that `nails-kexec` entered: the window
//! reads that `/` is ext4 on `nails-root` ([`nails_api::kexec_session`])
//! before anything connects, and the helper reads the same before it runs
//! any of the session's verbs.
//!
//! The session's page is its status, `nails-kexec status` as the helper ran
//! it: each line, a refusal with its identifier, its text and its remedy.
//! Its rows open End Session, Emergency and Removable Media
//! ([`super::tools::session`]). The Emergency control shows on every page
//! and powers off: the helper runs `nails-kexec emergency` there. The
//! window asks the engine nothing of its own: no status, no check, no
//! setting.
//!
//! Fail closed: an end that did not begin, or whose helper went before it
//! answered, makes the window fire its own Emergency too
//! ([`Model::take_fail_closed`]), which powers off by the helper or, past
//! its grace, by `systemctl poweroff`, and names the power button.

use super::tools::Tool;
use super::tools::session::Ran;
use super::{Model, Page, pages::busy_page};
use crate::client::Answer;
use crate::emergency::Finish;
use crate::model::Effect;
use crate::text;
use crate::worker::{Ask, Kind, SessionAsk};

impl Model {
    /// The window runs in a hidden session that `nails-kexec` entered, by its
    /// own reading (`kexec`): a hidden session's, so the Emergency control
    /// shows from the start, whose pages are its status, End Session,
    /// Emergency and Removable Media, and none of the engine's.
    #[must_use]
    pub fn in_kexec_session(mut self, kexec: bool) -> Self {
        self.in_kexec_session = kexec;
        self.in_hidden_session |= kexec;
        self
    }

    /// `asks` in the terms of a session `nails-kexec` entered, which asks
    /// the engine nothing: its status is that program's, and no check or
    /// setting applies. Elsewhere `asks` as they are.
    pub(super) fn in_session_terms(&self, asks: Vec<Ask>) -> Vec<Ask> {
        if !self.in_kexec_session {
            return asks;
        }
        asks.into_iter()
            .filter_map(|ask| match ask {
                Ask::Status => Some(self.status_ask()),
                Ask::Check(_) | Ask::ConfigShow => None,
                ask => Some(ask),
            })
            .collect()
    }

    /// Fail closed on the answer of a `kind` request: an end that did not
    /// begin powers off.
    pub(super) fn end_answered(&mut self, kind: Kind, answer: &Answer) {
        if kind == Kind::SessionEnd && !Ran::read(answer, "session_end").passed() {
            self.fail_closed = true;
        }
    }

    /// Take in the session's status.
    pub(super) fn session_status_answered(&mut self, value: &serde_json::Value) {
        let answer = Answer {
            exit: 0,
            envelope: value.clone(),
        };
        self.session_status = Some(Ran::read(&answer, "session_status"));
    }

    /// The power-off, once its question was `confirmed`: only in a session
    /// the window reads as one, from End Session.
    pub(super) fn session_end(&mut self, confirmed: bool) -> Option<Ask> {
        if !(confirmed && self.in_kexec_session) {
            return None;
        }
        match &mut self.tool {
            Some(Tool::SessionEnd(end)) => end.start(),
            _ => None,
        }
    }

    /// Open the disk `identity`, once its question was `confirmed`: only in
    /// a session the window reads as one, from Removable Media.
    pub(super) fn session_unfence(&mut self, confirmed: bool, identity: String) -> Option<Ask> {
        (confirmed && self.in_kexec_session && matches!(self.tool, Some(Tool::Media(_))))
            .then_some(Ask::Session(SessionAsk::Unfence(identity)))
    }

    /// The ask that brings the session's page up to date: the engine's
    /// status, or in a session `nails-kexec` entered, that program's.
    pub(super) fn status_ask(&self) -> Ask {
        if self.in_kexec_session {
            Ask::Session(SessionAsk::Status)
        } else {
            Ask::Status
        }
    }

    /// The page of a session `nails-kexec` entered: its status, and the
    /// rows of its pages once the status came in.
    pub(super) fn kexec_session_page(&self) -> Page {
        let Some(status) = &self.session_status else {
            return busy_page(text::SESSION_READING, "");
        };
        let mut page = Page {
            heading: text::SESSION_HEADING.to_string(),
            description: text::SESSION_WHAT.to_string(),
            ..Page::default()
        };
        status.show(&mut page, |_| false);
        if !status.passed() {
            page.heading = text::SESSION_STATUS_UNREAD.to_string();
            page.urgent = true;
        }
        page.busy =
            (self.running == Some(Kind::SessionStatus)).then(|| text::SESSION_READING.to_string());
        // The pages open whatever the status said: End and Emergency are
        // the ways out.
        page.links = self.links(crate::envelope::Place::Hidden);
        page
    }

    /// The Emergency the window fires by itself, once: an end of a session
    /// `nails-kexec` entered failed. Its finish, for the emergency's thread;
    /// `None` when nothing failed or the control already fired.
    pub fn take_fail_closed(&mut self) -> Option<Finish> {
        if !std::mem::take(&mut self.fail_closed) {
            return None;
        }
        match self.emergency() {
            Some(Effect::Emergency(finish)) => Some(finish),
            _ => None,
        }
    }
}
