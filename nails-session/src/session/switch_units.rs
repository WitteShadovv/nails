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
//! ([`started`]).
//!
//! Which of those starts PID 1 keeps, and so what each pulls in, the check
//! does not work out as PID 1 does: one rule keeps every start but one kind,
//! and not every restart (see the limits below).
//! PID 1 drops a start of a unit that is active as done already, and with it
//! what only that start pulls in, but not where the start is the first job
//! of its transaction (the switch's own, or one PID 1 asks for itself when a
//! unit fails or succeeds, upholds another or triggers it, as a timer does
//! when it elapses), nor where a stop job of the same unit joins it in the
//! transaction and is merged away (a conflict with a unit the transaction
//! starts, or a unit it is part of that stops), which the listing cannot
//! tell. So the check counts a start as dropped only where its unit is
//! active, reloading or refreshing and conflicts with `shutdown.target` or
//! `umount.target`, and the start is pulled in by another: the switch starts
//! and needs both targets, and inside the switch's own transaction PID 1
//! deletes such a start, with what only it pulls in, for the stop that conflict
//! brings ([`start_dropped`]). Every other start pulls in again what its unit
//! requires, wants, binds to or upholds, starts when it fails or succeeds, or
//! triggers, whatever its state.
//!
//! systemd's own reboot, kexec and halt units, which nothing wants, and its
//! measured boot steps where the machine did not boot measured are inactive.
//! What wants a measured boot step, `sysinit.target` and a mount that
//! conflicts with `umount.target`, is active and conflicts with one of those
//! targets, so its start counts as dropped: nothing the check follows pulls
//! the steps in, and they pass, as will a unit a later systemd adds. The
//! root mount conflicts with neither target, and units that run require it,
//! so where it wants `systemd-pcrfs-root.service` (systemd's GPT
//! auto-discovery mounted the root, or its fstab line has
//! `x-systemd.pcrfs`), that step refuses even where the machine did not boot
//! measured. A measured boot step that runs, whose stop at the switch
//! extends a TPM register and reboots where that fails, refuses too, as does
//! any other unit with such an action that runs, whether or not its stop can
//! fail.
//!
//! Not judged is a start that comes from outside the switch: one a program
//! or a person asks for during the switch (`systemctl`, a D-Bus activation,
//! a connection to a socket that starts a unit for each, a key such as
//! Ctrl+Alt+Del, a filesystem mounted by hand), and one a device's uevent
//! asks for through its udev property `SYSTEMD_WANTS` (a device plugged in,
//! or one that changes). Where the unit such a start reaches has such an
//! action, the switch can still end in it. The check has these limits too. An
//! active unit that conflicts with `shutdown.target` or `umount.target` has its
//! pulled-in start deleted only inside the switch's own transaction: a start
//! PID 1 makes in a transaction of its own before the switch's jobs are queued
//! (a timer, a restart) is dropped as done already, and what it pulls in can
//! still start. A restart of a unit that does not run when the entry asks, but
//! is started and fails during the switch, can restart units bound to it
//! (`PartOf=`, `Requires=`, `Requisite=`, `BindsTo=`), and what those pull in
//! is not counted. `OnFailureJobMode=flush` or `OnSuccessJobMode=flush` on a
//! unit that fails or succeeds during the switch cancels the switch's jobs, so
//! the switch ends without its power-off; the check does not read those job
//! modes. A required unit that is up when the entry asks, then fails and is
//! restarted by PID 1 during the switch, can fail the switch's jobs, and the
//! switch ends without its power-off. And the check reads each unit's state as
//! PID 1 lists it when the entry asks, not as the switch leaves it.

use super::guards::{GuardHost, SWITCH_STEP_UNIT, timespan_usec};
use crate::error::{NailsError, Result};
use nails_teardown::whole_root::tools::{self, NoOutput};
use nails_teardown::whole_root::transition;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

/// The targets `systemd-soft-reboot.service` requires.
pub const SWITCH_TARGETS: [&str; 3] = ["shutdown.target", "umount.target", "final.target"];

/// The properties [`GuardHost::switch_units`] lists of each unit. `Restart`
/// and `RestartForceExitStatus` are a service's alone; PID 1 lists the
/// others of every unit.
pub const UNIT_PROPERTIES: [&str; 24] = [
    "Id",
    "ActiveState",
    "Job",
    "Restart",
    "RestartForceExitStatus",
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

/// The dependencies through which a unit has PID 1 start other units with no
/// job of its own: when it stops, fails or succeeds, what it upholds while it
/// runs, and what it triggers (a socket, a timer, a path or an automount).
/// Each such start is the first job of a transaction of its own, which PID 1
/// keeps whatever the state of its unit ([`Step::Kept`]).
const EVENT_EDGES: [&str; 4] = ["OnFailure", "OnSuccess", "Upholds", "Triggers"];

/// The targets the switch starts and needs, its last step requiring them,
/// whose conflict makes PID 1 delete a start pulled in: the start pulls in a
/// stop of the target, which loses to the target's own start and takes the
/// start that pulled it in with it, and what only that start pulled in goes
/// too ([`start_dropped`]).
const STOPPED_BY_SWITCH: [&str; 2] = ["shutdown.target", "umount.target"];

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

/// Why the listing is missing where `systemctl` overran its budget.
const UNANSWERED: &str = "the system manager did not answer in time";

/// What `program args…` lists within `budget`, `program` being `systemctl`
/// and `args` [`switch_units_args`] ([`GuardHost::switch_units`]).
pub(crate) fn listing_of(program: &Path, args: &[&str], budget: Duration) -> Result<String> {
    tools::run_output_within(program, args, budget).map_err(|why| {
        NailsError::InvalidState(
            match why {
                NoOutput::Overran => UNANSWERED,
                NoOutput::Failed => "systemctl show failed",
            }
            .to_string(),
        )
    })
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

/// Whether the check counts a start of `unit` that another start pulls in as
/// one PID 1 drops, and with it what only that start would pull in: the unit
/// is active, reloading or refreshing ([`active_or_reloading`]) and
/// conflicts with `shutdown.target` or `umount.target`
/// ([`STOPPED_BY_SWITCH`]), so that the switch stops it rather than starts
/// it. PID 1 drops a start of any unit that is active as done already, but
/// keeps it where a stop job of that unit joins it in the transaction and is
/// merged away, and installs what it pulled in, as no garbage collection
/// follows its second redundancy pass: the listing cannot tell where that
/// happens, so no other start counts as dropped. A start that is the first
/// job of its transaction, and one of a unit with a job queued, never does
/// ([`Step::Kept`]).
fn start_dropped(unit: &[(&str, &str)]) -> bool {
    active_or_reloading(unit)
        && names(unit, "Conflicts").any(|name| STOPPED_BY_SWITCH.contains(&name.as_ref()))
}

/// Whether PID 1 restarts `unit` by itself where it ends: a service whose
/// `Restart=` is anything but `no`, or that names an exit status in
/// `RestartForceExitStatus=`, which restarts it whatever its `Restart=`.
fn restarts_by_itself(unit: &[(&str, &str)]) -> bool {
    value(unit, "Restart").is_some_and(|restart| restart != "no")
        || !value(unit, "RestartForceExitStatus")
            .unwrap_or_default()
            .trim()
            .is_empty()
}

/// How the switch comes to a unit.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    /// A start PID 1 keeps whatever the unit's state: the first job of a
    /// transaction (the switch's own, of `soft-reboot.target`, or one PID 1
    /// asks for itself when a unit fails or succeeds, upholds the unit or
    /// triggers it, [`EVENT_EDGES`]), or a start of a unit with a job queued,
    /// which may be a stop that keeps it.
    Kept,
    /// A start another start pulls in, which PID 1 may drop
    /// ([`start_dropped`]).
    Start,
    /// A restart of a unit that runs.
    Restart,
}

/// The units PID 1 may start during the switch by itself, each with why:
/// `soft-reboot.target`, which is the switch, every unit with a job queued,
/// and what a unit that runs names in `OnFailure=`, `OnSuccess=`, `Upholds=`
/// or `Triggers=` ([`EVENT_EDGES`]), each a start PID 1 keeps
/// ([`Step::Kept`]); and what each start pulls in in turn through the
/// dependencies [`START_EDGES`] names, whatever the state of its unit: those
/// [`EVENT_EDGES`] names as starts PID 1 keeps, the others as starts it may
/// drop ([`start_dropped`]), which pull in nothing more. A unit that runs and
/// restarts by itself starts what it names so at its restart, and restarts
/// in turn the units that run and require it, or are part of it
/// ([`RESTART_EDGES`]). A unit the listing does not have is the error:
/// nothing could be told of it.
fn started<'a>(
    units: &BTreeMap<&'a str, &'a [(&'a str, &'a str)]>,
) -> std::result::Result<BTreeMap<&'a str, String>, String> {
    let mut todo: Vec<(Cow<'a, str>, Step, String)> = vec![(
        Cow::Borrowed(transition::SWITCH_TIMEOUT_UNIT),
        Step::Kept,
        "the switch starts it".to_string(),
    )];
    for (&id, &unit) in units {
        let job = value(unit, "Job").unwrap_or_default().trim();
        if !job.is_empty() {
            todo.push((
                Cow::Borrowed(id),
                Step::Kept,
                format!("it has a job queued (Job={job})"),
            ));
        }
        if runs(unit) {
            for edge in EVENT_EDGES {
                for name in names(unit, edge) {
                    todo.push((
                        name,
                        Step::Kept,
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
    let mut pulled = BTreeSet::new();
    let mut restarts = BTreeSet::new();
    while let Some((name, step, why)) = todo.pop() {
        let Some((&id, &unit)) = units.get_key_value(name.as_ref()) else {
            return Err(format!(
                "PID 1 did not list {name}, which the switch could start: {why}"
            ));
        };
        let pull = match step {
            Step::Start if start_dropped(unit) => false,
            Step::Kept | Step::Start => {
                starts.entry(id).or_insert(why);
                pulled.insert(id)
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
            let next = if EVENT_EDGES.contains(&edge) {
                Step::Kept
            } else {
                Step::Start
            };
            for name in names(unit, edge) {
                todo.push((name, next, format!("{id}{how} names it in {edge}=")));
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
/// requires, needs active or binds to ([`REQUIREMENT_EDGES`]) from
/// `soft-reboot.target`, whose start is the switch's own and kept whatever
/// its state, through every unit whose start PID 1 may keep, no unit but the
/// switch's own (`soft-reboot.target`, its last step and [`SWITCH_TARGETS`])
/// may be reached, and none of those may conflict with another unit, whose
/// failed stop would fail their start. A start of a unit that is active,
/// reloading or refreshing ([`active_or_reloading`]) with no job queued PID 1
/// drops before any of it is installed, in its first redundancy pass or its
/// second, so that it cannot fail; a start of one with a job queued, which
/// may be a stop the start conflicts with, it keeps. Each failure comes with
/// the unit whose setting to remove. A `.requires/` link counts as
/// `Requires=` does: PID 1 lists both alike.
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
        let job = value(unit, "Job").unwrap_or_default().trim();
        if id != transition::SWITCH_TIMEOUT_UNIT && active_or_reloading(unit) && job.is_empty() {
            continue;
        }
        if !own(id) {
            return Some((
                format!(
                    "{by} has {edge}={id} with every drop-in loaded, a link in its `.requires/` \
                     directory included, and {id} is not active, or has a job queued: a start \
                     of {id} that fails fails the job of {by}, and with it the switch, before \
                     the switch's last step runs and without its power-off, the hidden volume's \
                     key in RAM"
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
/// timeout, no action, no dependency), `Restart` and
/// `RestartForceExitStatus` only where `set` gives them, as PID 1 lists them
/// of a service alone. Each line ends in a newline.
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
                "Restart" | "RestartForceExitStatus" => given,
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
/// systemd's reboot units, inactive; its measured boot steps
/// (`systemd-pcrosseparator.service`, an initrd step from systemd 261 on,
/// among them), skipped at boot where the machine did not boot measured,
/// wanted by `sysinit.target`, which runs and conflicts with
/// `shutdown.target`; and journald, which runs, restarts by itself and is
/// triggered by its socket. A test's PID 1 answers with this.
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
            let fix = if why == UNANSWERED {
                "Activate again when the computer is less busy".to_string()
            } else {
                remove_setting(SWITCH_STEP_UNIT)
            };
            return Err(refusal(
                format!("the units of the switch could not be read: {why}"),
                fix,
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
                    "Set {action}=poweroff-force in a drop-in of {id} that lives in /run until \
                     the next boot, so that the drop-in writes nothing to the decoy disk (`systemctl edit \
                     --runtime {id}`; the editor it opens may keep history, such as \
                     ~/.viminfo, and the shell or sudo may record the command line, which \
                     `edit --stdin` of systemctl 262 avoids), and activate again. Removing that setting of {id}, or \
                     what starts {id} during the switch, where the decoy makes it (`systemctl \
                     cat {id}` shows where it is), or a drop-in `systemctl edit {id}` makes, \
                     writes to the decoy disk"
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "switch_units_tests.rs"]
mod tests;
