// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! The words the window shows, in one place.
//!
//! Titles and buttons are in header capitalisation, everything else in
//! sentence capitalisation. A title is the verdict; the sentence under it
//! says where things stand; a refusal says what happened, what was not
//! changed and what fixes it. Nothing here claims more than the engine
//! reports: where the engine gives its own reason or fix, the window shows
//! that one.

use std::path::Path;

use crate::emergency::Finish;
use crate::launch;

mod session;
mod tools;

pub use session::*;
pub use tools::*;

/// The window's title, the same on every page and on the decoy: it names
/// nothing about NAILS.
pub const WINDOW_TITLE: &str = "Session";

/// The window's app id on Wayland and X11, which is also the name of the menu
/// entry a hidden session gets: neutral, like the title. It is the name of
/// the window's program and process too (`<root>/gui/bin/session`), which a
/// process list shows and an accessibility tool names the application by.
pub const APP_ID: &str = "session";

/// The window's app id beside a decoy's Plasma: Konsole's, the terminal the
/// launcher was typed in.
///
/// At a logout, restart or power-off Plasma before 6.8 writes the app id of
/// every open window to the operator's home once, to start those programs
/// again at the next login (`plasma-fallback-session-save`). An open Konsole
/// is in that list anyway, so the window adds nothing to it. `session` would
/// be a program this computer does not have.
pub const PLASMA_TERMINAL: &str = "org.kde.konsole";

/// The window's app id: [`APP_ID`], but [`PLASMA_TERMINAL`] outside a hidden
/// session (`kexec_session`) on a desktop whose `XDG_CURRENT_DESKTOP` names
/// KDE.
#[must_use]
pub fn app_id(kexec_session: bool, desktop: &str) -> &'static str {
    if !kexec_session && desktop.split(':').any(|name| name == "KDE") {
        PLASMA_TERMINAL
    } else {
        APP_ID
    }
}

/// While the handshake runs.
pub const STARTING: &str = "Starting";
/// The heading of the decoy's main page.
pub const DECOY_HEADING: &str = "This Computer";
/// What the decoy's main page offers.
pub const DECOY_WHAT: &str = "No hidden session runs. Enter one, set up its volume, or look \
     for traces on this computer.";

/// While pkexec's password dialog is up.
pub const WAITING_FOR_PASSWORD: &str = "Waiting for Your Password";
/// Why the window asks for the password.
pub const WAITING_FOR_PASSWORD_WHY: &str =
    "The window asks for your password each time it opens, to reach its controls.";

/// pkexec could not get the password.
pub const PASSWORD_NEEDED: &str = "Password Needed";
/// Why the window cannot go on without it.
pub const PASSWORD_NEEDED_WHY: &str = "The window needs your password to work and did not get it.";

/// The main action of a hidden session's page: it opens the question first.
pub const DEACTIVATE: &str = "Deactivate\u{2026}";

/// While a hidden session ends.
pub const ENDING: &str = "Ending the Hidden Session";

/// The Emergency control at rest. Its labels are its markup's own
/// (`ui/adw/emergency.slint`); the tests read them back against these.
pub const EMERGENCY: &str = "Emergency";

/// What the Emergency control's description says: how to use it, and how it
/// ends the session.
#[must_use]
pub fn emergency_how(finish: Finish) -> &'static str {
    match finish {
        Finish::PowerOff => "Press and hold to end the hidden session now and power off",
        Finish::Reboot => "Press and hold to end the hidden session now and restart the computer",
    }
}

/// The fact that says what the Emergency control does, on a hidden session's
/// page and on any page where it powers off instead of what its setting
/// says; the label of its setting too.
pub const FACT_EMERGENCY: &str = "What Emergency does";
/// While the pointer holds it and the bar fills.
pub const EMERGENCY_KEEP_HOLDING: &str = "Keep Holding";
/// Once the bar is full.
pub const EMERGENCY_RELEASE: &str = "Release to End";
/// After a press too short, for two seconds.
pub const EMERGENCY_HOLD_HINT: &str = "Hold to End the Session";
/// After the keyboard's first press.
pub const EMERGENCY_AGAIN: &str = "Press Enter Again to End Now";
/// Once the emergency fired to power off.
pub const EMERGENCY_NOW: &str = "The computer powers off now.";
/// Once the emergency fired to restart.
pub const EMERGENCY_RESTARTING_NOW: &str = "The computer restarts now.";
/// The way out that needs nothing of the window or of NAILS.
pub const POWER_BUTTON_IF_STILL_ON: &str =
    "If the computer does not turn off, hold the power button until it is off.";
/// What follows a restart that does not come: the window's own power-off,
/// then the power button.
pub const POWER_OFF_IF_STILL_HERE: &str = "If the hidden session does not end, the computer \
     powers off instead. If it stays on, hold the power button until it is off.";

/// A refusal changed nothing.
pub const NOTHING_CHANGED: &str = "Nothing was changed.";

/// The window and the engine are of different releases.
pub const MISMATCH: &str = "Different Releases";
/// What fixes it.
pub const MISMATCH_FIX: &str = "Fix: use the window and NAILS from one release.";
/// The helper refused a request.
pub const REFUSED: &str = "Request Refused";
/// The pipe closed.
pub const LOST: &str = "Connection Lost";
/// What it means.
pub const LOST_WHY: &str = "The window lost its connection to NAILS.";
/// A request was waiting when it closed.
pub const LOST_IN_FLIGHT: &str =
    "The last request did not get an answer. Open the window again to see where things stand.";
/// An answer the window cannot read.
pub const UNREADABLE: &str = "Unexpected Answer";
/// The helper could not be started.
pub const NOT_STARTED: &str = "Controls Not Available";

/// A hidden session without its session plan.
pub const HIDDEN_WITHOUT_PLAN: &str = "Hidden session without its session plan.";

/// A duration as the window writes one: `2 h 10 min`, `40 min`, or less.
#[must_use]
pub fn duration(seconds: i64) -> String {
    let minutes = seconds.max(0) / 60;
    let (hours, minutes) = (minutes / 60, minutes % 60);
    match (hours, minutes) {
        (0, 0) => "less than 1 min".to_string(),
        (0, minutes) => format!("{minutes} min"),
        (hours, 0) => format!("{hours} h"),
        (hours, minutes) => format!("{hours} h {minutes} min"),
    }
}

/// How many problems a check found, and that nothing was changed.
#[must_use]
pub fn problems(failed: usize) -> String {
    match failed {
        1 => format!("1 problem. {NOTHING_CHANGED}"),
        n => format!("{n} problems. {NOTHING_CHANGED}"),
    }
}

/// A fix the engine gave, ready to show: its code quotes dropped, since
/// the window shows the command as plain text.
#[must_use]
pub fn engine_fix(remediation: &str) -> String {
    remediation.replace('`', "")
}

/// The line that opens the window from a terminal with `engine`.
#[must_use]
pub fn open_from_terminal(engine: Option<&Path>) -> String {
    format!("Open a terminal and run: {}", launch::gui_line(engine))
}

/// The two releases, when the window and the engine differ.
#[must_use]
pub fn mismatch(
    window: &nails_api::protocol::Hello,
    engine: &nails_api::protocol::Hello,
) -> String {
    if window.engine == engine.engine {
        format!(
            "This window speaks protocol {} and NAILS on the hidden volume protocol {}. \
             They work together only when both come from one release.",
            window.protocol, engine.protocol
        )
    } else {
        format!(
            "This window is from release {} and NAILS on the hidden volume from release {}. \
             They work together only when both come from one release.",
            window.engine, engine.engine
        )
    }
}

/// A sentence of the engine's, as the window shows it: with a capital first
/// letter and a full stop. A first word that names something as a program or
/// a file writes it (`systemd`, `soft-reboot.target`, `apt/dpkg`) keeps its
/// case.
#[must_use]
pub fn sentence(text: &str) -> String {
    let text = text.trim();
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let named = text.split_whitespace().next().is_some_and(is_a_name);
    let mut out: String = if named {
        text.to_string()
    } else {
        first.to_uppercase().chain(chars).collect()
    };
    if !out.ends_with(['.', '?', ':']) {
        out.push('.');
    }
    out
}

/// Whether `word` names something the way a program or a file writes it:
/// with a character no word of prose has (a dot, a slash, a hyphen, a digit,
/// a quote), or as one of the programs the engine starts a sentence with.
fn is_a_name(word: &str) -> bool {
    const PROGRAMS: &[&str] = &[
        "auditd",
        "cryptsetup",
        "iw",
        "ip",
        "journald",
        "logind",
        "nft",
        "pkexec",
        "rsyslog",
        "sudo",
        "systemd",
        "timesyncd",
        "zram",
    ];
    let word = word.trim_end_matches([',', ':', ';', '.', '!', '?']);
    word.chars().any(|c| !c.is_alphabetic()) || PROGRAMS.contains(&word)
}

#[cfg(test)]
#[path = "text_tests.rs"]
mod tests;
