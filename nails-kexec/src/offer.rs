// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The kernel `activate` offers after a start that did not finish.

use crate::activate::{pick, say};
use crate::{Refusal, journal};
use nails_enter::kernel::Kernel;
use std::fs::File;
use std::io::{self, IsTerminal};

/// What [`pick`] answers: the kernel, the volume's init, and the copy of
/// the decoy's mounts its modules are read through.
pub type Picked = (Kernel, String, Option<File>);

/// The kernel to boot, from the one `picked` and the journal `past`, and
/// whether the operator was told how the last start went. When the newest
/// start with the picked kernel did not finish, the newest other kernel
/// that arrived is offered once, unless one was asked for (`wanted`), and
/// only when it can boot here: a volume that no longer holds it, or a Nix
/// profile with one kernel, refuses it, and then there is no offer and the
/// picked kernel stays. In lockdown (`locked`) only the running release can
/// boot, so there is nothing to offer. Without a terminal the offer is told
/// and not asked ([`settle`]).
pub fn kernel(
    root: &File,
    (locked, wanted): (bool, Option<&str>),
    past: &str,
    picked: Picked,
    running: impl FnOnce(Option<&str>) -> Result<(Kernel, File), Refusal>,
) -> Result<(Picked, bool), Refusal> {
    let release = &picked.0.release;
    let failed = journal::failed(past, release);
    let offered = match journal::offer(past, release) {
        Some(other) if wanted.is_none() && !locked => {
            pick(root, locked, Some(&other), running).ok().map(|picked| (other, picked))
        }
        _ => None,
    };
    let told = failed || offered.is_some();
    if let Some((other, offer)) = offered {
        let stdin = io::stdin();
        if settle(stdin.is_terminal(), release, &other, |line| stdin.read_line(line))? {
            return Ok((offer, told));
        }
    } else if failed {
        say(&journal::about_picked(release));
    }
    Ok((picked, told))
}

/// Whether the operator takes `other` instead of `picked`, by the one line
/// that `read` gives ([`journal::accepts`]). No answer refuses, with the
/// volume still open. Where standard input is no `terminal` the offer is only
/// told: the window's helper, or `printf yes |`, holds the answer to the
/// question of `activate` alone and would wait here for ever, or give that
/// answer to this question.
fn settle(
    terminal: bool,
    picked: &str,
    other: &str,
    read: impl FnOnce(&mut String) -> io::Result<usize>,
) -> Result<bool, Refusal> {
    if !terminal {
        say(&journal::offer_told(picked, other));
        return Ok(false);
    }
    say(&journal::offer_question(picked, other));
    let mut answer = String::new();
    match read(&mut answer) {
        Ok(0) => Err(Refusal::new("not-confirmed", "no answer; the volume is still open")),
        Ok(_) => Ok(journal::accepts(&answer)),
        Err(e) => Err(Refusal::new("not-confirmed", format!("no answer: {e}"))),
    }
}

#[cfg(test)]
#[path = "offer_tests.rs"]
mod tests;
