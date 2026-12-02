// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The units of the switch besides its last step, and every unit that could
//! take the switch over, as PID 1 has them loaded ([`check_switch_units`]).
//!
//! `systemd-soft-reboot.service` requires `shutdown.target`, `umount.target`
//! and `final.target`. A job timeout of one of them that ends first fails its
//! job, and with it the switch's, before the timeout guard of
//! `soft-reboot.target` powers the machine off: the switch stops where it
//! stood, the hidden volume's key in RAM. And a unit whose action is
//! `soft-reboot-force` makes PID 1 switch at once, without the switch's last
//! step, where that action fires: the hidden session would start without its
//! masks. A forced reboot, kexec or halt ends the switch with the hidden
//! volume's key still in RAM, which a power-off clears: a reboot keeps RAM
//! powered through the reset, a kexec hands it to another kernel whole, and a
//! halt leaves it powered until someone cuts the power ([`ENDS_ELSEWHERE`]).
//! Only the units that carry one of these as their packages ship them, for a
//! reboot, a kexec or a halt that is asked for, or at a failure of a measured
//! boot's step, may have one ([`STOCK_ACTIONS`]). Every loaded unit counts, an
//! inactive one too: the units the switch's shutdown starts are inactive
//! when the entry asks.

use super::guards::{GuardHost, SWITCH_STEP_UNIT, timespan_usec};
use crate::error::{NailsError, Result};
use nails_teardown::whole_root::transition;

/// The targets `systemd-soft-reboot.service` requires.
pub const SWITCH_TARGETS: [&str; 3] = ["shutdown.target", "umount.target", "final.target"];

/// The properties [`GuardHost::switch_units`] lists of each unit.
pub const UNIT_PROPERTIES: [&str; 7] = [
    "Id",
    "JobTimeoutUSec",
    "JobRunningTimeoutUSec",
    "JobTimeoutAction",
    "SuccessAction",
    "FailureAction",
    "StartLimitAction",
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

/// The units that carry one of [`ENDS_ELSEWHERE`] as their packages ship
/// them, each with that action: the switch's own unit; systemd's reboot,
/// kexec and halt, which act only when one is asked for; systemd's measured
/// boot steps (`systemd-pcr*`, from systemd 258), which reboot when they
/// fail, and are skipped unless the machine booted a measured unified
/// kernel image; and the check systemd makes of a filesystem before it
/// mounts it (`systemd-validatefs@`), which reboots when the filesystem is
/// not the one its partition names. A name that ends in `@.service` stands
/// for each of its instances.
pub const STOCK_ACTIONS: [(&str, &str, &str); 17] = [
    (SWITCH_STEP_UNIT, "SuccessAction", "soft-reboot-force"),
    ("reboot.target", "JobTimeoutAction", "reboot-force"),
    ("systemd-reboot.service", "SuccessAction", "reboot-force"),
    ("kexec.target", "JobTimeoutAction", "kexec-force"),
    ("systemd-kexec.service", "SuccessAction", "kexec-force"),
    ("halt.target", "JobTimeoutAction", "halt-force"),
    ("systemd-halt.service", "SuccessAction", "halt-force"),
    ("systemd-pcrphase.service", "FailureAction", "reboot-force"),
    (
        "systemd-pcrphase-sysinit.service",
        "FailureAction",
        "reboot-force",
    ),
    (
        "systemd-pcrphase-initrd.service",
        "FailureAction",
        "reboot-force",
    ),
    (
        "systemd-pcrphase-factory-reset.service",
        "FailureAction",
        "reboot-force",
    ),
    (
        "systemd-pcrphase-storage-target-mode.service",
        "FailureAction",
        "reboot-force",
    ),
    (
        "systemd-pcrmachine.service",
        "FailureAction",
        "reboot-force",
    ),
    ("systemd-pcrnvdone.service", "FailureAction", "reboot-force"),
    (
        "systemd-pcrfs-root.service",
        "FailureAction",
        "reboot-force",
    ),
    ("systemd-pcrfs@.service", "FailureAction", "reboot-force"),
    (
        "systemd-validatefs@.service",
        "FailureAction",
        "reboot-immediate",
    ),
];

/// Whether the unit `id` carries `action`=`set` as its package ships it
/// ([`STOCK_ACTIONS`]).
fn stock(id: &str, action: &str, set: &str) -> bool {
    let named = |name: &str| {
        name == id
            || name.strip_suffix("@.service").is_some_and(|template| {
                id.strip_prefix(template)
                    .and_then(|rest| rest.strip_prefix('@'))
                    .and_then(|rest| rest.strip_suffix(".service"))
                    .is_some_and(|instance| !instance.is_empty())
            })
    };
    STOCK_ACTIONS
        .iter()
        .any(|(name, a, s)| named(name) && *a == action && *s == set)
}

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

/// The units of `listing` (what `systemctl show --property=...` prints of
/// several units: blocks of `Name=value` lines, set apart by blank lines),
/// each as its pairs.
fn units(listing: &str) -> Vec<Vec<(&str, &str)>> {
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

/// What a stock PID 1 lists ([`GuardHost::switch_units`]) once the entry has
/// loaded its guards and the switch step's unit: the switch's targets with no
/// timeout and no action, `soft-reboot.target` with its timeout guard, the
/// switch step's unit, the reboot's units and two measured boot steps as
/// systemd ships them, inactive, and a unit with no action. A test's PID 1
/// answers with this.
pub fn stock_listing() -> String {
    let unit = |id: &str, timeout: &str, actions: [&str; 4]| {
        format!(
            "Id={id}\nJobTimeoutUSec={timeout}\nJobRunningTimeoutUSec={timeout}\n\
             JobTimeoutAction={}\nSuccessAction={}\nFailureAction={}\nStartLimitAction={}\n",
            actions[0], actions[1], actions[2], actions[3]
        )
    };
    let none = ["none"; 4];
    [
        unit("shutdown.target", "infinity", none),
        unit("umount.target", "infinity", none),
        unit("final.target", "infinity", none),
        unit(
            transition::SWITCH_TIMEOUT_UNIT,
            "30min",
            [transition::SWITCH_TIMEOUT_ACTION, "none", "none", "none"],
        ),
        unit(
            SWITCH_STEP_UNIT,
            "infinity",
            ["none", "soft-reboot-force", "poweroff-force", "none"],
        ),
        unit(
            "reboot.target",
            "30min",
            ["reboot-force", "none", "none", "none"],
        ),
        unit(
            "systemd-reboot.service",
            "infinity",
            ["none", "reboot-force", "none", "none"],
        ),
        unit(
            "systemd-pcrphase.service",
            "infinity",
            ["none", "none", "reboot-force", "none"],
        ),
        unit(
            "systemd-pcrfs@boot.service",
            "infinity",
            ["none", "none", "reboot-force", "none"],
        ),
        unit("systemd-journald.service", "infinity", none),
    ]
    .join("\n")
}

/// Refuse the entry unless, with every drop-in loaded, the switch's targets
/// ([`SWITCH_TARGETS`]) have no job timeout as short as the switch's or
/// shorter, and no loaded unit, active or not, but those [`STOCK_ACTIONS`]
/// lists has an action that takes the switch over or ends it otherwise than
/// in a power-off ([`ENDS_ELSEWHERE`]). PID 1 lists the targets first, loaded
/// by their names, then every unit it has loaded ([`GuardHost::switch_units`],
/// [`switch_units_args`]). A target it does not list, and a PID 1 that cannot
/// be asked, refuse the entry too.
pub fn check_switch_units(host: &(impl GuardHost + ?Sized)) -> Result<()> {
    let refuse = |reason: String, unit: &str| {
        Err(NailsError::PreFlightCheckFailed(vec![(
            "switch-units".to_string(),
            reason,
            Some(format!(
                "Remove that setting of {unit} (`systemctl cat {unit}` shows where it is) and \
                 activate again"
            )),
        )]))
    };
    let listing = match host.switch_units() {
        Ok(listing) => listing,
        Err(NailsError::InvalidState(why)) => {
            return refuse(
                format!("the units of the switch could not be read: {why}"),
                SWITCH_STEP_UNIT,
            );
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
    let units = units(&listing);
    for target in SWITCH_TARGETS {
        let Some(unit) = units.iter().find(|unit| value(unit, "Id") == Some(target)) else {
            return refuse(format!("PID 1 did not list {target}"), target);
        };
        for property in ["JobTimeoutUSec", "JobRunningTimeoutUSec"] {
            let timeout = value(unit, property).unwrap_or_default();
            if timeout == "infinity" || timespan_usec(timeout).is_some_and(|usec| usec > budget) {
                continue;
            }
            return refuse(
                format!(
                    "{target} has {property}={timeout} with every drop-in loaded, no longer than \
                     the job timeout of {budget_unit} or no span of time: its job could fail the \
                     switch before the switch's power-off, and leave the machine where it \
                     stopped, the hidden volume's key in RAM"
                ),
                target,
            );
        }
    }
    for unit in &units {
        let id = value(unit, "Id").unwrap_or_default();
        for action in ACTIONS {
            let set = value(unit, action).unwrap_or_default();
            if ENDS_ELSEWHERE.contains(&set) && !stock(id, action, set) {
                return refuse(
                    format!(
                        "{id} has {action}={set} with every drop-in loaded: where that action \
                         fires during the switch, PID 1 would switch past the switch's last \
                         step, or end the switch in a forced reboot, kexec or halt instead of a \
                         power-off, the hidden volume's key still in RAM"
                    ),
                    id,
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "switch_units_tests.rs"]
mod tests;
