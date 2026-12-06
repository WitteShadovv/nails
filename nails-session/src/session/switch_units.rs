// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The units of the switch besides its last step, and every unit whose action
//! could end the switch otherwise than in a power-off, as PID 1 has them
//! loaded ([`check_switch_units`]).
//!
//! `systemd-soft-reboot.service` requires `shutdown.target`, `umount.target`
//! and `final.target`. A job timeout of one of them that ends first fails its
//! job, and with it the switch's, before the timeout guard of
//! `soft-reboot.target` powers the machine off: the switch stops where it
//! stood, the hidden volume's key in RAM. So does a unit any of them requires
//! that fails to start, or one it conflicts with that fails to stop: PID 1
//! fails the job of each unit that requires the failed one, and the last
//! step, which never ran, takes none of its actions ([`requirement`]).
//!
//! A unit whose action is `soft-reboot-force` makes PID 1 switch at once,
//! without the switch's last step, where that action fires: the hidden
//! session would start without its masks. A forced reboot, kexec or halt
//! ends the switch with the hidden volume's key still in RAM, which a
//! power-off clears: a reboot keeps RAM powered through the reset, a kexec
//! hands it to another kernel whole, and a halt leaves it powered until
//! someone cuts the power ([`ENDS_ELSEWHERE`]). The check judges each such
//! action by whether PID 1 could take it during the switch ([`fires`]), not
//! by the unit's name: an action fires only when its unit stops, fails,
//! succeeds, restarts or has a job that times out, so it can fire only on a
//! unit that runs, or one PID 1 starts during the switch by itself
//! ([`started`]). A start the switch asks of a unit that is active,
//! reloading or refreshing PID 1 drops, and with it what only that start
//! would pull in. A start of a unit that is activating, deactivating or in
//! maintenance, or that has a job queued, PID 1 keeps, and it pulls in
//! again what that unit requires, wants, binds to or upholds
//! ([`start_dropped`]). systemd's own reboot, kexec and halt units, and its
//! measured boot steps where the machine did not boot measured, are
//! inactive and nothing the switch starts pulls them in, so they pass, as
//! will a unit a later systemd adds; a measured boot step that runs, whose
//! stop at the switch extends a TPM register and reboots where that fails,
//! does not, nor does any other unit with such an action that runs, whether
//! or not its stop can fail. A start that a program or a person asks for
//! during the switch (`systemctl`, a D-Bus activation, a connection to a
//! socket that starts a unit for each, a key such as Ctrl+Alt+Del, a device
//! plugged in, a filesystem mounted by hand) is not judged: where the unit
//! such a start reaches has such an action, the switch can still end in it.

use super::guards::{GuardHost, SWITCH_STEP_UNIT, timespan_usec};
use crate::error::{NailsError, Result};
use nails_teardown::whole_root::transition;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

/// The targets `systemd-soft-reboot.service` requires.
pub const SWITCH_TARGETS: [&str; 3] = ["shutdown.target", "umount.target", "final.target"];

/// The properties [`GuardHost::switch_units`] lists of each unit. `Restart`
/// is a service's alone; PID 1 lists the others of every unit.
pub const UNIT_PROPERTIES: [&str; 23] = [
    "Id",
    "ActiveState",
    "Job",
    "Restart",
    "JobTimeoutUSec",
    "JobRunningTimeoutUSec",
    "JobTimeoutAction",
    "SuccessAction",
    "FailureAction",
    "StartLimitAction",
    "Requires",
    "Requisite",
    "Wants",
    "BindsTo",
    "Upholds",
    "OnFailure",
    "OnSuccess",
    "Triggers",
    "RequiredBy",
    "RequisiteOf",
    "BoundBy",
    "ConsistsOf",
    "Conflicts",
];

/// A unit's actions, each of which PID 1 takes on its own.
const ACTIONS: [&str; 4] = [
    "JobTimeoutAction",
    "SuccessAction",
    "FailureAction",
    "StartLimitAction",
];

/// The actions that would take the switch over, or end it otherwise than in
/// a power-off: a soft-reboot without its last step, or a reboot, a kexec or
/// a halt by force. A power-off (`poweroff-force`, `poweroff-immediate`, and
/// `exit-force`, which PID 1 takes for a power-off outside a container) ends
/// the switch as its own guard would. PID 1 skips the plain actions
/// (`reboot`, `kexec`, `halt`, `poweroff`, `exit`, `soft-reboot`) while
/// `shutdown.target` is active or has a job, as all through the switch.
const ENDS_ELSEWHERE: [&str; 6] = [
    "soft-reboot-force",
    "reboot-force",
    "reboot-immediate",
    "kexec-force",
    "halt-force",
    "halt-immediate",
];

/// The dependencies through which a unit PID 1 starts, or restarts, has it
/// start other units as well: those it requires, wants, binds to or upholds,
/// those it starts when it fails or succeeds, and what it triggers.
const START_EDGES: [&str; 8] = [
    "Requires",
    "Requisite",
    "Wants",
    "BindsTo",
    "Upholds",
    "OnFailure",
    "OnSuccess",
    "Triggers",
];

/// The dependencies through which a unit that runs has PID 1 start other
/// units with no job of its own: when it stops, fails or succeeds, what it
/// upholds while it runs, and what it triggers (a socket, a timer, a path or
/// an automount).
const EVENT_EDGES: [&str; 4] = ["OnFailure", "OnSuccess", "Upholds", "Triggers"];

/// The units a restart of a unit restarts in turn where they run: those that
/// require it, need it active, bind to it or are part of it.
const RESTART_EDGES: [&str; 4] = ["RequiredBy", "RequisiteOf", "BoundBy", "ConsistsOf"];

/// The dependencies through which a failed start of one unit fails the job
/// of the unit that has them.
const REQUIREMENT_EDGES: [&str; 3] = ["Requires", "Requisite", "BindsTo"];

/// The arguments of the `systemctl` that lists the units of the switch
/// ([`GuardHost::switch_units`]): the properties [`UNIT_PROPERTIES`] names,
/// of the switch's targets by their names, then of every unit PID 1 has
/// loaded. `--all` lists an inactive unit too: without it, `systemctl show`
/// expands `*` to the units that are active or have a job, and the units the
/// switch's shutdown starts are inactive when the entry asks.
pub fn switch_units_args() -> Vec<String> {
    let mut args = vec![
        "show".to_string(),
        "--all".to_string(),
        format!("--property={}", UNIT_PROPERTIES.join(",")),
    ];
    args.extend(SWITCH_TARGETS.iter().map(|target| (*target).to_string()));
    args.push("*".to_string());
    args
}

/// A unit as the listing has it: its `Name=value` pairs.
type Unit<'a> = Vec<(&'a str, &'a str)>;

/// The units of `listing` (what `systemctl show --property=...` prints of
/// several units: blocks of `Name=value` lines, set apart by blank lines),
/// each as its pairs.
fn units(listing: &str) -> Vec<Unit<'_>> {
    listing
        .split("\n\n")
        .map(|block| {
            block
                .lines()
                .filter_map(|line| line.trim().split_once('='))
                .collect::<Vec<_>>()
        })
        .filter(|unit| !unit.is_empty())
        .collect()
}

/// `property` of `unit`, where the listing names it.
fn value<'a>(unit: &[(&str, &'a str)], property: &str) -> Option<&'a str> {
    unit.iter()
        .find_map(|(name, value)| (*name == property).then_some(*value))
}

/// The units `property` of `unit` names (`Wants=a.service b.service`), each
/// as the unit's `Id=` reads. `systemctl show` quotes a name with a
/// backslash in it, as an escaped unit name has, the shell's way, with the
/// backslash doubled (`"system-serial\\x2dgetty.slice"`): such a name is
/// read back ([`unquoted`]).
fn names<'a>(unit: &[(&str, &'a str)], property: &str) -> impl Iterator<Item = Cow<'a, str>> {
    value(unit, property)
        .unwrap_or_default()
        .split_whitespace()
        .map(unquoted)
}

/// `word` as the shell reads it where `systemctl show` quoted it: between
/// double quotes, a backslash before `"`, `\`, `` ` `` or `$` stands for that
/// character alone, and any other backslash for itself. A word that is not
/// quoted reads as it is.
fn unquoted(word: &str) -> Cow<'_, str> {
    let Some(inner) = word
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
    else {
        return Cow::Borrowed(word);
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        let escaped = chars
            .peek()
            .copied()
            .filter(|next| c == '\\' && matches!(next, '"' | '\\' | '`' | '$'));
        if let Some(next) = escaped {
            chars.next();
            out.push(next);
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// Whether `unit` runs: its state is any but inactive or failed, or the
/// listing does not say. Its stop at the switch, or its end while the switch
/// runs, can then fire its actions.
fn runs(unit: &[(&str, &str)]) -> bool {
    !matches!(value(unit, "ActiveState"), Some("inactive" | "failed"))
}

/// Whether `unit` is active, reloading or refreshing: the states in which
/// PID 1 counts a start of the unit as done already, and drops its job
/// (`job_type_is_redundant`, `UNIT_IS_ACTIVE_OR_RELOADING`). systemd 257
/// added refreshing. No other state counts so: not activating, deactivating
/// or maintenance.
fn active_or_reloading(unit: &[(&str, &str)]) -> bool {
    matches!(
        value(unit, "ActiveState"),
        Some("active" | "reloading" | "refreshing")
    )
}

/// Whether PID 1 drops a start of `unit` that the switch asks for, and with
/// it what only that start would pull in: the unit is active, reloading or
/// refreshing ([`active_or_reloading`]) and has no job queued. PID 1 keeps a
/// start of a unit with a stop job queued, which the start conflicts with,
/// and the listing does not say what kind of job a unit has queued: a unit
/// with any job queued counts as one whose start PID 1 keeps.
fn start_dropped(unit: &[(&str, &str)]) -> bool {
    active_or_reloading(unit) && value(unit, "Job").unwrap_or_default().trim().is_empty()
}

/// Whether PID 1 restarts `unit` by itself where it ends: a service whose
/// `Restart=` is anything but `no`.
fn restarts_by_itself(unit: &[(&str, &str)]) -> bool {
    value(unit, "Restart").is_some_and(|restart| restart != "no")
}

/// How the switch comes to a unit: PID 1 may start it, or, where it runs,
/// restart it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Start,
    Restart,
}

/// The units PID 1 may start during the switch by itself, each with why:
/// `soft-reboot.target`, which is the switch, and every unit with a job
/// queued; what a unit that runs starts when it stops, fails or succeeds,
/// upholds or triggers ([`EVENT_EDGES`]); and what a unit that does not run
/// yet and is started so, or one that runs and restarts by itself, starts
/// with it ([`START_EDGES`]). A restart restarts in turn the units that
/// run and require the restarted one, or are part of it ([`RESTART_EDGES`]).
/// A start of a unit that is active, reloading or refreshing, with no job
/// queued, pulls nothing in: PID 1 drops it, and with it the units only that
/// start would pull in ([`start_dropped`]). A start of a unit in any other
/// state pulls in what the unit starts, one that is activating, deactivating
/// or in maintenance too: PID 1 keeps that start. A unit the listing does
/// not have is the error: nothing could be told of it.
fn started<'a>(
    units: &BTreeMap<&'a str, &'a [(&'a str, &'a str)]>,
) -> std::result::Result<BTreeMap<&'a str, String>, String> {
    let mut todo: Vec<(Cow<'a, str>, Step, String)> = vec![(
        Cow::Borrowed(transition::SWITCH_TIMEOUT_UNIT),
        Step::Start,
        "the switch starts it".to_string(),
    )];
    for (&id, &unit) in units {
        let job = value(unit, "Job").unwrap_or_default().trim();
        if !job.is_empty() {
            todo.push((
                Cow::Borrowed(id),
                Step::Start,
                format!("it has a job queued (Job={job})"),
            ));
        }
        if runs(unit) {
            for edge in EVENT_EDGES {
                for name in names(unit, edge) {
                    todo.push((
                        name,
                        Step::Start,
                        format!("{id}, which runs, names it in {edge}="),
                    ));
                }
            }
            if restarts_by_itself(unit) {
                todo.push((Cow::Borrowed(id), Step::Restart, String::new()));
            }
        }
    }
    let mut starts = BTreeMap::new();
    let mut restarts = BTreeSet::new();
    while let Some((name, step, why)) = todo.pop() {
        let Some((&id, &unit)) = units.get_key_value(name.as_ref()) else {
            return Err(format!(
                "PID 1 did not list {name}, which the switch could start: {why}"
            ));
        };
        let pull = match step {
            Step::Start if starts.contains_key(id) => false,
            Step::Start => {
                starts.insert(id, why);
                !start_dropped(unit)
            }
            Step::Restart => runs(unit) && restarts.insert(id),
        };
        if !pull {
            continue;
        }
        let how = if step == Step::Restart {
            ", which can restart during the switch,"
        } else {
            ""
        };
        for edge in START_EDGES {
            for name in names(unit, edge) {
                todo.push((name, Step::Start, format!("{id}{how} names it in {edge}=")));
            }
        }
        if step == Step::Restart {
            for edge in RESTART_EDGES {
                for name in names(unit, edge) {
                    todo.push((name, Step::Restart, String::new()));
                }
            }
        }
    }
    Ok(starts)
}

/// Whether `action` of `unit` (set to `set`) could fire during the switch,
/// on a unit that runs or that PID 1 may start then (`started`, with why):
/// `None` where it cannot. The switch step's own `SuccessAction=`, which is
/// the switch, never counts ([`super::guards::check_switch_step`] holds it),
/// nor does a job timeout's action where the unit has no job timeout, which
/// never fires then.
fn fires(
    id: &str,
    unit: &[(&str, &str)],
    action: &str,
    set: &str,
    started: &BTreeMap<&str, String>,
) -> Option<String> {
    if id == SWITCH_STEP_UNIT && action == "SuccessAction" && set == "soft-reboot-force" {
        return None;
    }
    let timeouts = ["JobTimeoutUSec", "JobRunningTimeoutUSec"];
    if action == "JobTimeoutAction"
        && timeouts
            .iter()
            .all(|timeout| value(unit, timeout) == Some("infinity"))
    {
        return None;
    }
    if runs(unit) {
        return Some(format!(
            "it runs (ActiveState={}), and its stop at the switch, or its end while the switch \
             runs, can fire that action",
            value(unit, "ActiveState").unwrap_or("not listed")
        ));
    }
    started
        .get(id)
        .map(|why| format!("PID 1 may start it during the switch ({why})"))
}

/// Why a failed job of a unit `soft-reboot.target` requires could fail the
/// switch's before its last step runs, or `None`: following what it
/// requires, needs active or binds to ([`REQUIREMENT_EDGES`]) through every
/// unit that is not active, reloading or refreshing (a start job of such a
/// unit PID 1 drops, [`active_or_reloading`]), no
/// unit but the switch's own (`soft-reboot.target`, its last step and
/// [`SWITCH_TARGETS`]) may be reached, and none of those may conflict with
/// another unit, whose failed stop would fail their start. Each failure
/// comes with the unit whose setting to remove. A `.requires/` link counts
/// as `Requires=` does: PID 1 lists both alike.
fn requirement<'a>(
    units: &BTreeMap<&'a str, &'a [(&'a str, &'a str)]>,
) -> Option<(String, String)> {
    let own = |id: &str| {
        id == transition::SWITCH_TIMEOUT_UNIT
            || id == SWITCH_STEP_UNIT
            || SWITCH_TARGETS.contains(&id)
    };
    let mut seen = BTreeSet::new();
    let mut todo: Vec<(Cow<'a, str>, &str, &str)> =
        vec![(Cow::Borrowed(transition::SWITCH_TIMEOUT_UNIT), "", "")];
    while let Some((name, by, edge)) = todo.pop() {
        let Some((&id, &unit)) = units.get_key_value(name.as_ref()) else {
            let reason = if by.is_empty() {
                format!("PID 1 did not list {name}")
            } else {
                format!("PID 1 did not list {name}, which {by} names in {edge}=")
            };
            let unit = if by.is_empty() { name.as_ref() } else { by };
            return Some((reason, unit.to_string()));
        };
        if !seen.insert(id) {
            continue;
        }
        if active_or_reloading(unit) {
            continue;
        }
        if !own(id) {
            return Some((
                format!(
                    "{by} has {edge}={id} with every drop-in loaded, a link in its `.requires/` \
                     directory included, and {id} is not active: a start of {id} that fails \
                     fails the job of {by}, and with it the switch, before the switch's last \
                     step runs and without its power-off, the hidden volume's key in RAM"
                ),
                by.to_string(),
            ));
        }
        let conflicts = value(unit, "Conflicts").unwrap_or_default().trim();
        if !conflicts.is_empty() {
            return Some((
                format!(
                    "{id} has Conflicts={conflicts} with every drop-in loaded: a stop of one of \
                     them that fails fails the job of {id}, and with it the switch, before the \
                     switch's last step runs and without its power-off, the hidden volume's key \
                     in RAM"
                ),
                id.to_string(),
            ));
        }
        for edge in REQUIREMENT_EDGES {
            for name in names(unit, edge) {
                todo.push((name, id, edge));
            }
        }
    }
    None
}

/// How `systemctl show` lists the unit `id` with the properties
/// [`UNIT_PROPERTIES`] names: those `set` gives, the others as a unit has
/// them that runs nothing and is wanted by nothing (inactive, no job, no
/// timeout, no action, no dependency), `Restart` only where `set` gives it,
/// as PID 1 lists it of a service alone. Each line ends in a newline.
fn listed(id: &str, set: &[(&str, &str)]) -> String {
    UNIT_PROPERTIES
        .iter()
        .filter_map(|property| {
            let given = set
                .iter()
                .find(|(name, _)| name == property)
                .map(|(_, value)| *value);
            let value = match *property {
                "Id" => Some(id),
                "Restart" => given,
                "ActiveState" => Some(given.unwrap_or("inactive")),
                "JobTimeoutUSec" | "JobRunningTimeoutUSec" => Some(given.unwrap_or("infinity")),
                action if ACTIONS.contains(&action) => Some(given.unwrap_or("none")),
                _ => Some(given.unwrap_or_default()),
            };
            value.map(|value| format!("{property}={value}\n"))
        })
        .collect()
}

/// What a stock PID 1 lists ([`GuardHost::switch_units`]) once the entry has
/// loaded its guards and the switch step's unit: the switch's targets with no
/// timeout and no action, `soft-reboot.target` with its timeout guard and
/// the switch step's unit, which requires the targets and its slice;
/// systemd's reboot units, inactive; its measured boot steps (systemd 262's
/// `systemd-pcrosseparator.service` among them), skipped at boot where the
/// machine did not boot measured, wanted by `sysinit.target`, which runs;
/// and journald, which runs, restarts by itself and is triggered by its
/// socket. A test's PID 1 answers with this.
pub fn stock_listing() -> String {
    let unit = listed;
    let targets = "shutdown.target umount.target final.target system.slice";
    let pcr = [
        ("Restart", "no"),
        ("FailureAction", "reboot-force"),
        ("Conflicts", "shutdown.target"),
    ];
    [
        unit("shutdown.target", &[]),
        unit("umount.target", &[]),
        unit("final.target", &[]),
        unit(
            transition::SWITCH_TIMEOUT_UNIT,
            &[
                ("JobTimeoutUSec", "30min"),
                ("JobRunningTimeoutUSec", "30min"),
                ("JobTimeoutAction", transition::SWITCH_TIMEOUT_ACTION),
                ("Requires", SWITCH_STEP_UNIT),
            ],
        ),
        unit(
            SWITCH_STEP_UNIT,
            &[
                ("Restart", "no"),
                ("SuccessAction", "soft-reboot-force"),
                ("FailureAction", "poweroff-force"),
                ("Requires", targets),
            ],
        ),
        unit("system.slice", &[("ActiveState", "active")]),
        unit(
            "reboot.target",
            &[
                ("JobTimeoutUSec", "30min"),
                ("JobTimeoutAction", "reboot-force"),
                ("Requires", "systemd-reboot.service"),
            ],
        ),
        unit(
            "systemd-reboot.service",
            &[
                ("Restart", "no"),
                ("SuccessAction", "reboot-force"),
                ("Requires", targets),
            ],
        ),
        unit(
            "sysinit.target",
            &[
                ("ActiveState", "active"),
                (
                    "Wants",
                    "systemd-pcrphase-sysinit.service systemd-pcrosseparator.service \
                     systemd-journald.service",
                ),
                ("Conflicts", "shutdown.target"),
            ],
        ),
        unit("systemd-pcrphase-sysinit.service", &pcr),
        unit("systemd-pcrosseparator.service", &pcr),
        unit("systemd-pcrphase.service", &pcr),
        unit("systemd-pcrfs@boot.service", &pcr),
        unit(
            "systemd-journald.service",
            &[
                ("ActiveState", "active"),
                ("Restart", "always"),
                ("Requires", "system.slice systemd-journald.socket"),
                ("Wants", "systemd-journald.socket"),
                ("Conflicts", "soft-reboot.target"),
            ],
        ),
        unit(
            "systemd-journald.socket",
            &[
                ("ActiveState", "active"),
                ("Requires", "system.slice"),
                ("Triggers", "systemd-journald.service"),
            ],
        ),
    ]
    .join("\n")
}

/// The entry's refusal for `reason`, with `fix`.
fn refusal(reason: String, fix: String) -> NailsError {
    NailsError::PreFlightCheckFailed(vec![("switch-units".to_string(), reason, Some(fix))])
}

/// The fix of a refusal over a setting of `unit`.
fn remove_setting(unit: &str) -> String {
    format!(
        "Remove that setting of {unit} (`systemctl cat {unit}` shows where it is) and activate \
         again"
    )
}

/// Refuse the entry unless, with every drop-in loaded:
///
/// - the switch's targets ([`SWITCH_TARGETS`]) have no job timeout as short
///   as the switch's or shorter;
/// - no unit whose failed job would fail the switch's before its last step
///   runs is reached from `soft-reboot.target` ([`requirement`]);
/// - no unit has an action that takes the switch over or ends it otherwise
///   than in a power-off ([`ENDS_ELSEWHERE`]) where PID 1 could take that
///   action during the switch: on a unit that runs, or one PID 1 may start
///   then ([`fires`], [`started`]).
///
/// PID 1 lists the targets first, loaded by their names, then every unit it
/// has loaded ([`GuardHost::switch_units`], [`switch_units_args`]). A target
/// it does not list, a unit the switch reaches that it does not list, and a
/// PID 1 that cannot be asked refuse the entry too.
pub fn check_switch_units(host: &(impl GuardHost + ?Sized)) -> Result<()> {
    let listing = match host.switch_units() {
        Ok(listing) => listing,
        Err(NailsError::InvalidState(why)) => {
            return Err(refusal(
                format!("the units of the switch could not be read: {why}"),
                remove_setting(SWITCH_STEP_UNIT),
            ));
        }
        Err(other) => return Err(other),
    };
    let budget_unit = transition::SWITCH_TIMEOUT_UNIT;
    let budget = host.job_timeout(budget_unit)?;
    let budget = timespan_usec(budget.trim()).ok_or_else(|| {
        NailsError::InvalidState(format!(
            "systemctl show printed JobTimeoutUSec={} for {budget_unit}, which reads as no span \
             of time",
            budget.trim()
        ))
    })?;
    let read = units(&listing);
    let mut by_id: BTreeMap<&str, &[(&str, &str)]> = BTreeMap::new();
    for unit in &read {
        if let Some(id) = value(unit, "Id") {
            by_id.entry(id).or_insert(unit.as_slice());
        }
    }
    for target in SWITCH_TARGETS {
        let Some(unit) = by_id.get(target) else {
            return Err(refusal(
                format!("PID 1 did not list {target}"),
                remove_setting(target),
            ));
        };
        for property in ["JobTimeoutUSec", "JobRunningTimeoutUSec"] {
            let timeout = value(unit, property).unwrap_or_default();
            if timeout == "infinity" || timespan_usec(timeout).is_some_and(|usec| usec > budget) {
                continue;
            }
            return Err(refusal(
                format!(
                    "{target} has {property}={timeout} with every drop-in loaded, no longer than \
                     the job timeout of {budget_unit} or no span of time: its job could fail the \
                     switch before the switch's power-off, and leave the machine where it \
                     stopped, the hidden volume's key in RAM"
                ),
                remove_setting(target),
            ));
        }
    }
    if let Some((reason, unit)) = requirement(&by_id) {
        return Err(refusal(reason, remove_setting(&unit)));
    }
    let started = started(&by_id).map_err(|why| refusal(why, remove_setting(SWITCH_STEP_UNIT)))?;
    for unit in &read {
        let id = value(unit, "Id").unwrap_or_default();
        for action in ACTIONS {
            let set = value(unit, action).unwrap_or_default();
            if !ENDS_ELSEWHERE.contains(&set) {
                continue;
            }
            let Some(when) = fires(id, unit, action, set, &started) else {
                continue;
            };
            return Err(refusal(
                format!(
                    "{id} has {action}={set} with every drop-in loaded, and {when}: where that \
                     action fires during the switch, PID 1 would switch past the switch's last \
                     step, or end the switch in a forced reboot, kexec or halt instead of a \
                     power-off, the hidden volume's key still in RAM"
                ),
                format!(
                    "Remove that setting of {id}, or what starts {id} during the switch, where \
                     the decoy makes it (`systemctl cat {id}` shows where it is), or set \
                     {action}=poweroff-force in a drop-in of {id} (`systemctl edit {id}`), and \
                     activate again"
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "switch_units_tests.rs"]
mod tests;
