// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Whether the kernel the volume starts is new enough. nails-init powers the
//! computer off at once on a kernel before Linux 6.3 (its `at_least_6_3`),
//! which it can tell only once this system is down. This asks the same of the
//! release the entry picked, before anything closes.

use crate::Refusal;

/// Whether nails-init would go on with the kernel `release`, read as
/// `at_least_6_3` reads it. A test holds the two to the same answers.
fn new_enough(release: &str) -> bool {
    let mut parts = release.trim().split(['.', '-']).map(str::parse::<u32>);
    match (parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor))) => (major, minor) >= (6, 3),
        _ => false,
    }
}

/// Refuse (`kernel-too-old`) a kernel of release `release` at which the
/// session would stop.
pub fn check(release: &str) -> Result<(), Refusal> {
    if new_enough(release) {
        return Ok(());
    }
    let shown = release.escape_debug();
    let text = format!(
        "the volume would start the kernel {shown}, and a session needs Linux 6.3 or newer: with \
         this one the computer would power off at its start"
    );
    Err(Refusal::new("kernel-too-old", text))
}

#[cfg(test)]
#[path = "kernel_age_tests.rs"]
mod tests;
