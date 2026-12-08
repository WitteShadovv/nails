// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the entry asks of logind, through `busctl` with JSON output, each
//! call bounded (nails-teardown's tool runner, which runs it with a clean
//! environment and without access times): the reboot that kexecs into the
//! loaded kernel (`RebootWithFlags` with `SD_LOGIND_REBOOT_VIA_KEXEC`, as
//! `systemctl kexec` asks it), whether logind holds a shutdown
//! (`PreparingForShutdown`), and the programs that block a shutdown.

use nails_teardown::whole_root::tools::{self, Outcome, TOOL_BUDGET};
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

/// Whether logind holds a shutdown; `None` when it does not answer.
pub fn preparing_for_shutdown(busctl: &Path) -> Option<bool> {
    let mut args = vec!["--json=short", "--timeout=2", "get-property"];
    args.extend(MANAGER);
    args.push("PreparingForShutdown");
    parse_preparing(&tools::run_output(busctl, &args, TOOL_BUDGET)?)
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

#[cfg(test)]
#[path = "logind_tests.rs"]
mod tests;
