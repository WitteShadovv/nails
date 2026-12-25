// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What `activate` asks this system again after its question, first while
//! the volume is still open and once more with it closed, right before the
//! end that loads the next kernel ([`crate::finish`]).
//!
//! The operator may take a while to answer, and logind's view and the crash
//! stores can both change meanwhile. The mute of the stores is not made
//! again: whatever set one back could do so once more, so that refuses.

use crate::Refusal;
use crate::activate::{ready, unreadable};
use nails_enter::crashlog;
use std::path::Path;

/// Refuse unless logind is still ready and the crash stores are still muted.
pub(crate) fn ask(busctl: &Path, systemctl: Option<&Path>) -> Result<(), Refusal> {
    ready(busctl, systemctl)?;
    still_muted(Path::new("/sys"), Path::new("/proc"))
}

/// The crash stores below the sysfs and procfs `sys` and `proc` read and
/// judged as after the mute, with nothing set.
fn still_muted(sys: &Path, proc: &Path) -> Result<(), Refusal> {
    let facts = crashlog::read(sys, proc).map_err(unreadable("the crash stores"))?;
    crashlog::judge(&facts).map(drop).map_err(|refusal| {
        let text = format!("this changed after the crash stores were muted: {}", refusal.text);
        Refusal::new(refusal.id, text)
    })
}

#[cfg(test)]
#[path = "again_tests.rs"]
mod tests;
