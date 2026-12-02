// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

/// A PID 1 that lists `listing` for the units of the switch, or fails, and
/// gives `soft-reboot.target` the job timeout `budget`.
struct Pid1 {
    listing: Option<String>,
    budget: &'static str,
}

impl GuardHost for Pid1 {
    fn unit_stop_commands(&self, _: &str) -> Result<String> {
        unreachable!()
    }
    fn job_timeout_action(&self, _: &str) -> Result<String> {
        unreachable!()
    }
    fn job_timeout(&self, unit: &str) -> Result<String> {
        assert_eq!(unit, transition::SWITCH_TIMEOUT_UNIT);
        Ok(format!("{}\n", self.budget))
    }
    fn service_watchdogs(&self) -> Result<String> {
        unreachable!()
    }
    fn switch_units(&self) -> Result<String> {
        self.listing
            .clone()
            .ok_or_else(|| NailsError::InvalidState("systemctl show failed".to_string()))
    }
}

/// The stock listing with `line` set in the unit `id`'s block, in place of
/// the line of the same property.
fn with(id: &str, line: &str) -> Pid1 {
    let (property, _) = line.split_once('=').unwrap();
    let listing = stock_listing()
        .split("\n\n")
        .map(|block| {
            if !block.lines().any(|l| l == format!("Id={id}")) {
                return block.to_string();
            }
            block
                .lines()
                .map(|l| {
                    if l.starts_with(&format!("{property}=")) {
                        line.to_string()
                    } else {
                        l.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
        })
        .collect::<Vec<_>>()
        .join("\n\n");
    Pid1 {
        listing: Some(listing),
        budget: "30min",
    }
}

/// The one refusal `error` carries: its check, its reason and its fix.
fn refusal(error: &NailsError) -> (String, String, String) {
    let NailsError::PreFlightCheckFailed(failures) = error else {
        panic!("not a refusal: {error}")
    };
    assert_eq!(failures.len(), 1, "{error}");
    let (check, reason, fix) = &failures[0];
    (
        check.clone(),
        reason.clone(),
        fix.clone().unwrap_or_default(),
    )
}

#[test]
fn a_stock_pid_1_passes() {
    let pid1 = Pid1 {
        listing: Some(stock_listing()),
        budget: "30min",
    };
    assert!(check_switch_units(&pid1).is_ok());
    // A unit with a block of its own after the listing's, with no action.
    let pid1 = Pid1 {
        listing: Some(format!(
            "{}\nId=x.service\nSuccessAction=none\nFailureAction=poweroff-force\n",
            stock_listing()
        )),
        budget: "30min",
    };
    assert!(check_switch_units(&pid1).is_ok());
}

/// A job timeout of a target the switch requires that ends first fails the
/// switch before its power-off: as short as the switch's or shorter refuses,
/// longer or none passes.
#[test]
fn a_switch_target_s_timeout_must_be_longer_than_the_switch_s() {
    for target in SWITCH_TARGETS {
        for property in ["JobTimeoutUSec", "JobRunningTimeoutUSec"] {
            for value in ["5min", "30min", "0", "soon", ""] {
                let pid1 = with(target, &format!("{property}={value}"));
                let (check, reason, fix) = refusal(&check_switch_units(&pid1).unwrap_err());
                assert_eq!(check, "switch-units");
                assert!(
                    reason.contains(&format!("{target} has {property}={value} ")),
                    "{reason}"
                );
                assert!(fix.contains(&format!("systemctl cat {target}")), "{fix}");
            }
            for value in ["30min 0.5s", "1h", "infinity"] {
                let pid1 = with(target, &format!("{property}={value}"));
                assert!(
                    check_switch_units(&pid1).is_ok(),
                    "{target} {property}={value}"
                );
            }
        }
    }
}

/// A target the listing lacks, and a listing that cannot be read, refuse.
#[test]
fn a_target_pid_1_does_not_list_refuses_the_entry() {
    for target in SWITCH_TARGETS {
        let listing = stock_listing()
            .split("\n\n")
            .filter(|block| !block.lines().any(|l| l == format!("Id={target}")))
            .collect::<Vec<_>>()
            .join("\n\n");
        let pid1 = Pid1 {
            listing: Some(listing),
            budget: "30min",
        };
        let (_, reason, _) = refusal(&check_switch_units(&pid1).unwrap_err());
        assert_eq!(reason, format!("PID 1 did not list {target}"));
    }
    let pid1 = Pid1 {
        listing: None,
        budget: "30min",
    };
    let (_, reason, _) = refusal(&check_switch_units(&pid1).unwrap_err());
    assert!(
        reason.contains("could not be read: systemctl show failed"),
        "{reason}"
    );
}

/// An action that switches at once, or reboots, hands RAM to another kernel or
/// halts by force, on any loaded unit, refuses the entry, but on the units
/// that carry it as their packages ship them.
#[test]
fn an_action_that_takes_the_switch_over_refuses_the_entry() {
    for id in [
        "shutdown.target",
        "final.target",
        transition::SWITCH_TIMEOUT_UNIT,
        "reboot.target",
        "systemd-reboot.service",
        "systemd-pcrphase.service",
        "systemd-pcrfs@boot.service",
        "systemd-journald.service",
        SWITCH_STEP_UNIT,
    ] {
        for action in ACTIONS {
            for set in ENDS_ELSEWHERE {
                let pid1 = with(id, &format!("{action}={set}"));
                let stock = stock(id, action, set);
                let result = check_switch_units(&pid1);
                if stock {
                    assert!(result.is_ok(), "{id} {action}={set}");
                    continue;
                }
                let (_, reason, fix) = refusal(&result.unwrap_err());
                assert!(
                    reason.starts_with(&format!("{id} has {action}={set} ")),
                    "{reason}"
                );
                assert!(fix.contains(&format!("systemctl cat {id}")), "{fix}");
            }
        }
    }
    let pid1 = Pid1 {
        listing: Some(format!(
            "{}\nId=x.service\nStartLimitAction=soft-reboot-force\n",
            stock_listing()
        )),
        budget: "30min",
    };
    let (_, reason, _) = refusal(&check_switch_units(&pid1).unwrap_err());
    assert!(
        reason.starts_with("x.service has StartLimitAction="),
        "{reason}"
    );
}

/// An action that ends in a power-off, as the switch's own guard does, and a
/// plain action, which PID 1 skips while the switch's shutdown runs, pass on
/// any unit.
#[test]
fn an_action_that_powers_off_or_joins_the_switch_passes() {
    for action in ACTIONS {
        for set in [
            "none",
            "",
            "poweroff",
            "poweroff-force",
            "poweroff-immediate",
            "exit",
            "exit-force",
            "soft-reboot",
            "reboot",
            "kexec",
            "halt",
        ] {
            let pid1 = with("systemd-journald.service", &format!("{action}={set}"));
            assert!(check_switch_units(&pid1).is_ok(), "{action}={set}");
        }
    }
}

/// A stock unit passes with the action its package ships, and no other: a
/// template's name stands for itself and each of its instances, a name with
/// a `*` for every service whose name goes on from what comes before it
/// (systemd 262's `systemd-pcrosseparator.service` among the measured boot
/// steps), and neither for any other unit.
#[test]
fn a_stock_unit_passes_only_with_its_own_action() {
    for (id, action, set) in STOCK_ACTIONS {
        assert!(stock(id, action, set), "{id} {action}={set}");
    }
    assert!(stock(
        "systemd-pcrfs@boot.service",
        "FailureAction",
        "reboot-force"
    ));
    assert!(stock(
        "systemd-pcrfs@.service",
        "FailureAction",
        "reboot-force"
    ));
    assert!(stock(
        "systemd-validatefs@-.service",
        "FailureAction",
        "reboot-immediate"
    ));
    for id in [
        "systemd-pcrphase.service",
        "systemd-pcrphase-sysinit.service",
        "systemd-pcrmachine.service",
        "systemd-pcrosseparator.service",
        "systemd-pcrfs-root.service",
    ] {
        assert!(stock(id, "FailureAction", "reboot-force"), "{id}");
    }
    for (id, action, set) in [
        (
            "systemd-pcrfs@boot.service",
            "SuccessAction",
            "reboot-force",
        ),
        ("systemd-pcrfs@boot.service", "FailureAction", "reboot"),
        ("systemd-pcrfs@boot.socket", "FailureAction", "reboot-force"),
        ("systemd-pcr.service", "FailureAction", "reboot-force"),
        (
            "systemd-validatefs@.socket",
            "FailureAction",
            "reboot-immediate",
        ),
        (
            "systemd-validatefsx@-.service",
            "FailureAction",
            "reboot-immediate",
        ),
        (
            "x-systemd-pcrphase.service",
            "FailureAction",
            "reboot-force",
        ),
        ("systemd-pcrphase.service", "FailureAction", "halt-force"),
        ("reboot.target", "SuccessAction", "reboot-force"),
        ("systemd-reboot.service", "SuccessAction", "reboot"),
    ] {
        assert!(!stock(id, action, set), "{id} {action}={set}");
    }
}

/// The listing asks for every loaded unit, an inactive one too (`--all`),
/// with the properties the check reads, of the switch's targets first.
#[test]
fn the_listing_asks_for_every_loaded_unit() {
    let args = switch_units_args();
    assert_eq!(args[..2], ["show", "--all"]);
    assert_eq!(args[2], format!("--property={}", UNIT_PROPERTIES.join(",")));
    assert_eq!(args[3..6], SWITCH_TARGETS);
    assert_eq!(args[6..], ["*"]);
}

/// A budget that reads as no span of time is no answer to go on with.
#[test]
fn a_switch_timeout_that_reads_as_none_is_an_error() {
    let pid1 = Pid1 {
        listing: Some(stock_listing()),
        budget: "soon",
    };
    assert!(matches!(
        check_switch_units(&pid1),
        Err(NailsError::InvalidState(why)) if why.contains("JobTimeoutUSec=soon")
    ));
}

/// The listing reads as blocks of `Name=value` lines set apart by blank
/// lines.
#[test]
fn the_listing_reads_as_one_block_a_unit() {
    let read = units("Id=a\nX=1\n\nId=b\nY=\n\n\n");
    assert_eq!(
        read,
        vec![vec![("Id", "a"), ("X", "1")], vec![("Id", "b"), ("Y", "")]]
    );
    assert_eq!(value(&read[1], "Y"), Some(""));
    assert_eq!(value(&read[1], "Z"), None);
}

/// A host that does not ask PID 1 for the units of the switch refuses the
/// entry, by the default of [`GuardHost::switch_units`].
#[test]
fn a_host_that_does_not_ask_pid_1_refuses_the_entry() {
    struct Unasked;
    impl GuardHost for Unasked {
        fn unit_stop_commands(&self, _: &str) -> Result<String> {
            unreachable!()
        }
        fn job_timeout_action(&self, _: &str) -> Result<String> {
            unreachable!()
        }
        fn job_timeout(&self, _: &str) -> Result<String> {
            Ok("30min".to_string())
        }
        fn service_watchdogs(&self) -> Result<String> {
            unreachable!()
        }
    }
    let (check, reason, _) = refusal(&check_switch_units(&Unasked).unwrap_err());
    assert_eq!(check, "switch-units");
    assert_eq!(
        reason,
        "the units of the switch could not be read: PID 1 was not asked for the units of the \
         switch"
    );
}

/// The entry's host asks the running PID 1 through `systemctl show`: where
/// there is a service manager to ask, the listing names the switch's targets
/// first, each as a unit of its own with every property asked for; where
/// there is none (no `systemctl`, or no systemd running), it is an error, as
/// a refusal reads it.
#[test]
fn the_entry_s_host_lists_the_switch_s_targets_from_pid_1() {
    match super::super::entry::RealEntryHost.switch_units() {
        Ok(listing) => {
            let read = units(&listing);
            for (unit, target) in read.iter().zip(SWITCH_TARGETS) {
                assert_eq!(value(unit, "Id"), Some(target), "{listing}");
                for property in UNIT_PROPERTIES {
                    assert!(value(unit, property).is_some(), "{property}: {listing}");
                }
            }
            assert!(read.len() >= SWITCH_TARGETS.len(), "{listing}");
        }
        Err(error) => assert!(matches!(error, NailsError::InvalidState(_)), "{error}"),
    }
}
