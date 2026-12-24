// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The decoy's half of the gate: whether the window may open on this decoy,
//! and the refusal that names every reason it may not.
//!
//! The window opens on the decoy only when all of these hold:
//!
//! - the decoy keeps no persistent record (a volatile journal, no syslog or
//!   audit daemon);
//! - no swap on a disk is active: the window is long-lived and its memory is
//!   not locked, so its pages could be written to the decoy disk. zram keeps
//!   them in RAM. Activation needs the swap off anyway;
//! - the launcher can start the window with every mount `noatime` (root in
//!   the system's own user namespace), so its reads move no access time;
//! - the desktop is admitted exactly as it runs here: the whole
//!   `XDG_CURRENT_DESKTOP` value, a Wayland session, the os-release `ID` and
//!   the major part of its `VERSION_ID`, as one of [`Admitted`] names them.

use std::path::Path;

use super::Refusal;
use super::gate::{Admitted, DecoyFacts};
use crate::cli::output::ExitStatus;

/// The session type every trace test ran in.
const TESTED_SESSION: &str = "wayland";

/// The major part of an os-release `VERSION_ID`: `13` of `13`, `26` of
/// `26.11`.
pub(super) fn major(version_id: &str) -> String {
    version_id
        .trim()
        .split('.')
        .next()
        .unwrap_or_default()
        .to_string()
}

/// The active swaps of a `/proc/swaps` table that are not zram, by their
/// file name as the table gives it. A line the table cannot be read from
/// counts as one, as it may name a swap on a disk.
pub(super) fn disk_swaps(table: &str) -> Vec<String> {
    table
        .lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| {
            let name = line.split_whitespace().next()?;
            let device = name.strip_prefix("/dev/").unwrap_or_default();
            let zram = device
                .strip_prefix("zram")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
            (!zram).then(|| printable(Some(name), "?"))
        })
        .collect()
}

/// Whether the desktop as it runs here is one `admitted` names.
pub(super) fn is_admitted(facts: &DecoyFacts, admitted: &[Admitted]) -> bool {
    let (Some(desktop), Some(session), Some(distribution), Some(release)) = (
        facts.desktop.as_deref(),
        facts.session_type.as_deref(),
        facts.distribution.as_deref(),
        facts.release.as_deref(),
    ) else {
        return false;
    };
    session == TESTED_SESSION
        && admitted.iter().any(|ok| {
            ok.desktop == desktop && ok.distribution == distribution && ok.release == release
        })
}

/// The gate on a decoy with `facts`, where the `admitted` desktops passed
/// their trace test. `engine` names the command that works instead.
pub(super) fn decide(
    facts: &DecoyFacts,
    admitted: &[Admitted],
    engine: &Path,
) -> Result<(), Refusal> {
    let desktop_admitted = is_admitted(facts, admitted);
    if facts.persistence.is_empty()
        && facts.disk_swaps.is_empty()
        && facts.noatime
        && desktop_admitted
    {
        return Ok(());
    }
    let binary = nails_core::next_step::shell_word(engine.as_os_str());
    let mut lines = Vec::new();
    if !facts.persistence.is_empty() {
        // A record NAILS cannot tell about counts, and the decoy may keep it.
        let keeps = if facts
            .persistence
            .iter()
            .any(|finding| finding.untold.is_some())
        {
            "keeps, or may keep,"
        } else {
            "keeps"
        };
        lines.push(format!(
            "This decoy {keeps} a record on its disk, so the window does not open here:"
        ));
        lines.extend(
            facts
                .persistence
                .iter()
                .map(|finding| format!("- {}", finding.sentence)),
        );
    }
    if !facts.disk_swaps.is_empty() {
        lines.push(format!(
            "A swap on a disk is on ({}), so the window's memory could be written to this \
             disk. Turn swap off (sudo swapoff -a) or use zram.",
            facts.disk_swaps.join(", ")
        ));
    }
    if !facts.noatime {
        lines.push(
            "The window cannot start here with every mount noatime (the launcher does not run \
             as root of the system's own user namespace), so its reads would move access \
             times on this disk."
                .to_string(),
        );
    }
    if !desktop_admitted {
        lines.push(untested(facts, admitted));
    }
    let (status, code) = if !facts.persistence.is_empty() {
        lines.push(format!(
            "Fix this first: sudo {binary} check lists every finding."
        ));
        (ExitStatus::PreflightRefused, "decoy_persistent")
    } else if !facts.disk_swaps.is_empty() {
        (ExitStatus::PreflightRefused, "decoy_swap")
    } else if !facts.noatime {
        (ExitStatus::Unsupported, "no_noatime")
    } else {
        (ExitStatus::Unsupported, "desktop_untested")
    };
    lines.push(format!("Use: sudo {binary} activate"));
    Err(Refusal::new(status, code, lines.join("\n")))
}

/// The line that says the desktop here is not one tested, what here is, and
/// where the test passed.
fn untested(facts: &DecoyFacts, admitted: &[Admitted]) -> String {
    let here = format!(
        "{} in a {} session on {} {}",
        printable(facts.desktop.as_deref(), "XDG_CURRENT_DESKTOP is not set"),
        printable(facts.session_type.as_deref(), "XDG_SESSION_TYPE is not set"),
        printable(facts.distribution.as_deref(), "os-release names no ID"),
        printable(facts.release.as_deref(), "and no VERSION_ID"),
    );
    let tested = if admitted.is_empty() {
        "none yet".to_string()
    } else {
        admitted
            .iter()
            .map(|ok| {
                format!(
                    "{} in a {TESTED_SESSION} session on {} {}",
                    ok.desktop, ok.distribution, ok.release
                )
            })
            .collect::<Vec<_>>()
            .join("; ")
    };
    format!(
        "The window has not been tested here ({here}), so it does not open here. On the decoy \
         it opens only where its disk, journal and D-Bus trace test passed: {tested}."
    )
}

/// A value as a refusal names it: its printable characters only, or
/// `missing` where it is not set.
fn printable(value: Option<&str>, missing: &str) -> String {
    match value {
        Some(value) if !value.trim().is_empty() => value
            .chars()
            .map(|c| if c.is_ascii_graphic() { c } else { '?' })
            .take(64)
            .collect(),
        _ => missing.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zram_is_no_disk_swap_and_everything_else_is() {
        let table = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n\
                     /dev/zram0                              partition\t4194300\t0\t100\n\
                     /dev/sda3                               partition\t8388604\t0\t-2\n\
                     /swapfile                               file\t\t2097148\t0\t-3\n\
                     /dev/zramx                              partition\t1\t0\t-4\n";
        assert_eq!(disk_swaps(table), ["/dev/sda3", "/swapfile", "/dev/zramx"]);
        assert!(disk_swaps("Filename Type Size Used Priority\n").is_empty());
        assert!(disk_swaps("").is_empty());
    }

    #[test]
    fn the_major_release_is_the_part_before_the_first_dot() {
        assert_eq!(major("13"), "13");
        assert_eq!(major("26.11"), "26");
        assert_eq!(major(" 44 "), "44");
    }
}
