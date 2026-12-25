// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The refusals a line of the volume's settings lifts, judged together: a
//! drive's event log ([`crate::drives`]), a management controller's
//! ([`crate::firmware::management`]) and a visible header
//! ([`crate::header`]). A computer can meet all three, so one run names them
//! all, with every line to add in one block, and the operator edits the
//! settings once.

use crate::settings::Settings;
use crate::terminal::{Text, terminal};
use crate::{Refusal, drives, firmware, header};
use nails_enter::drive::Drive;
use std::path::Path;

/// The settings file below the volume's top ([`nails_enter::drive::SETTINGS`]),
/// as a text for the operator's terminal alone.
const FILE: Text = terminal!("etc/nails/kexec.conf");

/// When to write the file on a volume that holds no system yet.
const WHEN: &str = ", before `init` with a configuration but after `init --clone`, which takes \
                    only an empty volume";

/// The refusals the settings do not lift yet, and the lines that would.
#[derive(Debug, Default)]
pub struct Accepts {
    /// The refusals, in the order the checks run.
    pub refused: Vec<Refusal>,
    /// The settings lines that lift them all.
    pub lines: Vec<String>,
}

impl Accepts {
    /// Judge the drives `found`, the controller below the sysfs root `sys`
    /// and what [`header::check`] said, by the volume's `settings`. Any
    /// refusal no line lifts comes back alone.
    pub fn judge(
        found: &[Drive],
        sys: &Path,
        header: Result<(), Refusal>,
        settings: &Settings,
    ) -> Result<Self, Refusal> {
        let mut all = Self::default();
        all.take("drive-log", drives::check(found, &settings.serials), || {
            Ok(drives::lines(found, &settings.serials))
        })?;
        all.take("management-log", firmware::management(sys, &settings.controllers), || {
            Ok(vec![format!("accept-controller-log {}", firmware::uuid(sys)?)])
        })?;
        all.take("visible-header", header, || Ok(vec![header::ACCEPT.to_string()]))?;
        Ok(all)
    }

    fn take(
        &mut self,
        lifted: &str,
        result: Result<(), Refusal>,
        lines: impl FnOnce() -> Result<Vec<String>, Refusal>,
    ) -> Result<(), Refusal> {
        match result {
            Err(refusal) if refusal.id == lifted => {
                self.lines.extend(lines()?);
                self.refused.push(refusal);
                Ok(())
            }
            other => other,
        }
    }

    /// The same without the header, for `init --clone`, which asks about it.
    pub fn without_header(mut self) -> Self {
        self.refused.retain(|refusal| refusal.id != "visible-header");
        self.lines.retain(|line| line != header::ACCEPT);
        self
    }

    /// The block that lifts them all: the settings file of the volume
    /// mounted at `root`, and each line to add. A volume without `etc` holds
    /// no system yet, and a clone refuses one that holds the file already, so
    /// there the block says when to write it. None when nothing refused.
    pub fn block(&self, root: &Path) -> Option<String> {
        let empty = matches!(nails_sys::nomount::file_type(&root.join("etc"), false), Ok(None));
        self.block_when(root, if empty { WHEN } else { "" })
    }

    fn block_when(&self, root: &Path, when: &str) -> Option<String> {
        if self.refused.is_empty() {
            return None;
        }
        let lines: String = self.lines.iter().map(|line| format!("\n  {line}")).collect();
        let file = root.join(FILE.shown());
        Some(format!(
            "to accept all of this at once, add to {}{when} (make the file and its directory if \
             they are missing):{lines}",
            file.display().to_string().escape_debug()
        ))
    }

    /// Give `say` every refusal but the first, then the block, and refuse
    /// with the first, which the caller prints: each is said once.
    pub fn refuse(self, root: &Path, say: impl Fn(&str)) -> Result<(), Refusal> {
        self.refused.iter().skip(1).for_each(|refusal| say(&refusal.to_string()));
        if let Some(block) = self.block(root) {
            say(&block);
        }
        self.refused.into_iter().next().map_or(Ok(()), Err)
    }

    /// The same as a warning, for a volume that is only being set up.
    pub fn warn(&self, root: &Path, say: impl Fn(&str)) {
        if let Some(block) = self.block_when(root, "") {
            say("warning: this goes on, but `activate` will refuse until the settings accept:");
            self.refused.iter().for_each(|refusal| say(&refusal.to_string()));
            say(&format!("when this is done, {block}"));
        }
    }
}

#[cfg(test)]
#[path = "accepts_tests.rs"]
mod tests;
