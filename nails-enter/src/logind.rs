// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the entry asks of logind, through `busctl` with JSON output, each
//! call bounded (nails-sys's tool runner, which runs it with a clean
//! environment and without access times): the reboot that kexecs into the
//! loaded kernel (`RebootWithFlags` with `SD_LOGIND_REBOOT_VIA_KEXEC`, as
//! `systemctl kexec` asks it), whether logind holds a shutdown or a sleep
//! (`PreparingForShutdown`, `PreparingForSleep`), the programs that block a
//! shutdown, and
//! whether logind ends what a login leaves behind once the login ends (its
//! kill settings, and the user of a session).

use nails_sys::tools::{self, Outcome, TOOL_BUDGET};
use serde_json::Value;
use std::path::Path;

/// logind's manager object: service, path and interface.
const MANAGER: [&str; 3] =
    ["org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager"];

/// `SD_LOGIND_REBOOT_VIA_KEXEC`.
pub const VIA_KEXEC: &str = "2";

/// The arguments of `busctl` for the kexec reboot. The call carries no
/// `--timeout`: with one, `busctl` gives up on a logind that answers late
/// and ends with an error, which reads as a refusal while logind still acts
/// on the call it got. Without it the tool runner's budget ends the wait,
/// and that outcome is unknown, which the end leaves to the guard.
pub fn reboot_args() -> Vec<&'static str> {
    let mut args = vec!["call"];
    args.extend(MANAGER);
    args.extend(["RebootWithFlags", "t", VIA_KEXEC]);
    args
}

/// Ask logind for the reboot that kexecs into the loaded kernel.
pub fn reboot_via_kexec(busctl: &Path) -> Outcome {
    tools::run(busctl, &reboot_args(), TOOL_BUDGET)
}

/// The `data` of a `busctl --json=short` reply.
fn data(text: &str) -> Option<Value> {
    let Ok(reply) = serde_json::from_str::<Value>(text.trim()) else { return None };
    reply.get("data").cloned()
}

/// Whether a `get-property … PreparingForShutdown` reply says logind
/// holds a shutdown.
pub fn parse_preparing(text: &str) -> Option<bool> {
    data(text)?.as_bool()
}

/// logind's boolean property `property`; `None` when it does not answer.
fn preparing(busctl: &Path, property: &'static str) -> Option<bool> {
    let mut args = vec!["--json=short", "--timeout=2", "get-property"];
    args.extend(MANAGER);
    args.push(property);
    parse_preparing(&tools::run_output(busctl, &args, TOOL_BUDGET)?)
}

/// Whether logind holds a shutdown; `None` when it does not answer.
pub fn preparing_for_shutdown(busctl: &Path) -> Option<bool> {
    preparing(busctl, "PreparingForShutdown")
}

/// Whether logind holds a sleep; `None` when it does not answer. While it
/// holds a shutdown or a sleep, logind refuses a reboot call.
pub fn preparing_for_sleep(busctl: &Path) -> Option<bool> {
    preparing(busctl, "PreparingForSleep")
}

/// The programs a `ListInhibitors` reply names as blocking a shutdown: an
/// inhibitor of mode `block` whose `what` holds `shutdown`.
pub fn parse_blockers(text: &str) -> Option<Vec<String>> {
    let mut blockers = Vec::new();
    for entry in data(text)?.get(0)?.as_array()? {
        let field = |at: usize| entry.get(at).and_then(Value::as_str);
        let (what, who, mode) = (field(0)?, field(1)?, field(3)?);
        if mode == "block" && what.split(':').any(|what| what == "shutdown") {
            blockers.push(who.to_string());
        }
    }
    Some(blockers)
}

/// The programs that block a shutdown; `None` when logind does not answer.
pub fn blockers(busctl: &Path) -> Option<Vec<String>> {
    let mut args = vec!["--json=short", "--timeout=2", "call"];
    args.extend(MANAGER);
    args.push("ListInhibitors");
    parse_blockers(&tools::run_output(busctl, &args, TOOL_BUDGET)?)
}

/// logind's settings for the programs a login leaves behind when it ends.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Kill {
    /// `KillUserProcesses`, as logind holds it: its default is a build
    /// option, so the settings files alone do not tell it.
    pub user_processes: bool,
    /// `KillOnlyUsers`.
    pub only: Vec<String>,
    /// `KillExcludeUsers`.
    pub exclude: Vec<String>,
}

impl Kill {
    /// Whether logind stops the scope of a login of `user` once the login
    /// ends, as its own rule decides (`manager_shall_kill`): never root
    /// while no user is excluded by name and logind takes that to let root be
    /// (`empty_spares_root`: older ones do, newer ones let nobody be), never
    /// an excluded user, only the named users when some are named, else
    /// `KillUserProcesses`.
    pub fn ends(&self, user: &str, empty_spares_root: bool) -> bool {
        if self.exclude.is_empty() && user == "root" && empty_spares_root {
            return false;
        }
        if self.exclude.iter().any(|name| name == user) {
            return false;
        }
        if !self.only.is_empty() {
            return self.only.iter().any(|name| name == user);
        }
        self.user_processes
    }
}

/// The names in a JSON array of strings.
fn names(value: &Value) -> Option<Vec<String>> {
    value.as_array()?.iter().map(|name| name.as_str().map(str::to_string)).collect()
}

/// The kill settings in a `get-property … KillUserProcesses KillOnlyUsers
/// KillExcludeUsers` reply: one JSON line for each, in that order, and no
/// other.
pub fn parse_kill(text: &str) -> Option<Kill> {
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    let user_processes = data(lines.next()?)?.as_bool()?;
    let only = names(&data(lines.next()?)?)?;
    let exclude = names(&data(lines.next()?)?)?;
    match lines.next() {
        None => Some(Kill { user_processes, only, exclude }),
        Some(_) => None,
    }
}

/// logind's kill settings; `None` when it does not answer.
pub fn kill(busctl: &Path) -> Option<Kill> {
    let mut args = vec!["--json=short", "--timeout=2", "get-property"];
    args.extend(MANAGER);
    args.extend(["KillUserProcesses", "KillOnlyUsers", "KillExcludeUsers"]);
    parse_kill(&tools::run_output(busctl, &args, TOOL_BUDGET)?)
}

/// The user of the session `id` in a `ListSessions` reply, whose entries
/// are the session's identifier, the user's number and the user's name.
pub fn parse_session_user(text: &str, id: &str) -> Option<String> {
    let reply = data(text)?;
    let sessions = reply.get(0)?.as_array()?;
    let found = sessions.iter().find(|entry| entry.get(0).and_then(Value::as_str) == Some(id))?;
    found.get(2)?.as_str().map(str::to_string)
}

/// The user of logind's session `id`; `None` when logind does not answer
/// or knows no such session.
pub fn session_user(busctl: &Path, id: &str) -> Option<String> {
    let mut args = vec!["--json=short", "--timeout=2", "call"];
    args.extend(MANAGER);
    args.push("ListSessions");
    parse_session_user(&tools::run_output(busctl, &args, TOOL_BUDGET)?, id)
}

#[cfg(test)]
#[path = "logind_tests.rs"]
mod tests;
