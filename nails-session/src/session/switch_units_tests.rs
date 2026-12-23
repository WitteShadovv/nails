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

/// A PID 1 that lists `listing`, with systemd's own budget.
fn pid1(listing: String) -> Pid1 {
    Pid1 {
        listing: Some(listing),
        budget: "30min",
    }
}

/// `listing` with `line` set in the unit `id`'s block, in place of the line
/// of the same property, which the block must have.
fn set_in(listing: &str, id: &str, line: &str) -> String {
    let (property, _) = line.split_once('=').unwrap();
    let mut found = false;
    let listing = listing
        .split("\n\n")
        .map(|block| {
            if !block.lines().any(|l| l == format!("Id={id}")) {
                return block.to_string();
            }
            block
                .split('\n')
                .map(|l| {
                    if l.starts_with(&format!("{property}=")) {
                        found = true;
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
    assert!(found, "{id} has no {property}= in the listing");
    listing
}

/// The stock listing with `line` set in the unit `id`'s block.
fn with(id: &str, line: &str) -> Pid1 {
    pid1(set_in(&stock_listing(), id, line))
}

/// The stock listing with `lines` set, each in its unit's block, and the
/// units `more` lists after it.
fn changed(lines: &[(&str, &str)], more: &[String]) -> Pid1 {
    let mut listing = stock_listing();
    for (id, line) in lines {
        listing = set_in(&listing, id, line);
    }
    for block in more {
        listing = format!("{listing}\n{block}");
    }
    pid1(listing)
}

/// An inactive service that reboots by force where it fails, as systemd's
/// measured boot steps do.
fn rebooter(id: &str) -> String {
    listed(id, &[("Restart", "no"), ("FailureAction", "reboot-force")])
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

/// The reason `pid1` is refused for.
fn refused(pid1: &Pid1) -> String {
    let (check, reason, _) = refusal(&check_switch_units(pid1).unwrap_err());
    assert_eq!(check, "switch-units");
    reason
}

/// A unit with nothing set lists as `systemctl show` lists a unit that runs
/// nothing and is wanted by nothing: inactive, no job, no job timeout, each
/// action `none`, each dependency empty, and no `Restart` or
/// `RestartForceExitStatus`, which PID 1 lists of a service alone.
#[test]
fn a_unit_with_nothing_set_lists_as_pid_1_lists_it() {
    let block = listed("x.target", &[]);
    for line in [
        "Id=x.target",
        "ActiveState=inactive",
        "Job=",
        "JobTimeoutUSec=infinity",
        "JobRunningTimeoutUSec=infinity",
        "JobTimeoutAction=none",
        "SuccessAction=none",
        "FailureAction=none",
        "StartLimitAction=none",
        "Requires=",
        "Conflicts=",
    ] {
        assert!(block.lines().any(|l| l == line), "{line}: {block}");
    }
    assert!(!block.contains("Restart="), "{block}");
    assert!(!block.contains("RestartForceExitStatus="), "{block}");
    assert!(listed("x.service", &[("Restart", "no")]).contains("\nRestart=no\n"));
    let block = listed("x.service", &[("RestartForceExitStatus", "7")]);
    assert!(block.contains("\nRestartForceExitStatus=7\n"), "{block}");
}

#[test]
fn a_stock_pid_1_passes() {
    assert!(check_switch_units(&pid1(stock_listing())).is_ok());
    // A unit with a block of its own after the listing's, with no action.
    let pid1 = pid1(format!(
        "{}\nId=x.service\nSuccessAction=none\nFailureAction=poweroff-force\n",
        stock_listing()
    ));
    assert!(check_switch_units(&pid1).is_ok());
}

/// systemd 262's units with an action that would end the switch elsewhere,
/// as Fedora 45 and Arch Linux ship them and `systemctl show` lists them on
/// a machine that did not boot measured: each is inactive, and none is
/// pulled in by what the switch starts, as `sysinit.target`, which wants
/// them, conflicts with `shutdown.target`. They pass, whatever their names:
/// `systemd-pcrnvdone.service` (from systemd 259, an initrd step from 261 on)
/// and `systemd-pcrosseparator.service` (an initrd step, from systemd 261)
/// among them. Where the machine booted measured, `systemd-pcrphase.service`
/// runs, and its stop at the switch extends a TPM register, which reboots by
/// force where it fails: that refuses.
#[test]
fn systemd_262_s_own_units_pass_unless_they_run() {
    let targets = "shutdown.target umount.target final.target system.slice";
    let units = [
        listed(
            "kexec.target",
            &[
                ("JobTimeoutUSec", "30min"),
                ("JobTimeoutAction", "kexec-force"),
                ("Requires", "systemd-kexec.service"),
            ],
        ),
        listed(
            "systemd-kexec.service",
            &[
                ("Restart", "no"),
                ("SuccessAction", "kexec-force"),
                ("Requires", targets),
            ],
        ),
        listed(
            "halt.target",
            &[
                ("JobTimeoutUSec", "30min"),
                ("JobTimeoutAction", "halt-force"),
                ("Requires", "systemd-halt.service"),
            ],
        ),
        listed(
            "systemd-halt.service",
            &[
                ("Restart", "no"),
                ("SuccessAction", "halt-force"),
                ("Requires", targets),
            ],
        ),
        listed(
            "systemd-pcrosseparator.service",
            &[
                ("Restart", "no"),
                ("FailureAction", "reboot-force"),
                ("Conflicts", "shutdown.target initrd-switch-root.target"),
            ],
        ),
        listed(
            "systemd-pcrnvdone.service",
            &[
                ("Restart", "no"),
                ("FailureAction", "reboot-force"),
                ("Conflicts", "shutdown.target initrd-switch-root.target"),
            ],
        ),
        listed(
            "systemd-pcrphase-initrd.service",
            &[
                ("Restart", "no"),
                ("FailureAction", "reboot-force"),
                ("Conflicts", "shutdown.target initrd-switch-root.target"),
            ],
        ),
        listed(
            "systemd-pcrmachine.service",
            &[
                ("Restart", "no"),
                ("FailureAction", "reboot-force"),
                ("Conflicts", "shutdown.target"),
            ],
        ),
        listed(
            "systemd-validatefs@efi.service",
            &[
                ("Restart", "no"),
                ("FailureAction", "reboot-immediate"),
                ("BindsTo", "efi.mount"),
                ("Conflicts", "shutdown.target"),
            ],
        ),
        listed("efi.mount", &[("Wants", "systemd-validatefs@efi.service")]),
    ];
    let wants = "systemd-pcrphase-sysinit.service systemd-pcrosseparator.service \
                 systemd-journald.service systemd-pcrnvdone.service \
                 systemd-pcrphase-initrd.service systemd-pcrmachine.service";
    let pid1 = changed(
        &[("sysinit.target", format!("Wants={wants}").as_str())],
        &units,
    );
    assert!(check_switch_units(&pid1).is_ok());
    let measured = changed(
        &[
            ("sysinit.target", format!("Wants={wants}").as_str()),
            ("systemd-pcrphase.service", "ActiveState=active"),
        ],
        &units,
    );
    let reason = refused(&measured);
    assert!(
        reason.starts_with(
            "systemd-pcrphase.service has FailureAction=reboot-force with every drop-in loaded, \
             and it runs (ActiveState=active), and its stop at the switch"
        ),
        "{reason}"
    );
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
        assert_eq!(
            refused(&pid1(listing)),
            format!("PID 1 did not list {target}")
        );
    }
    let pid1 = Pid1 {
        listing: None,
        budget: "30min",
    };
    let (_, reason, fix) = refusal(&check_switch_units(&pid1).unwrap_err());
    assert!(
        reason.contains("could not be read: systemctl show failed"),
        "{reason}"
    );
    assert!(
        fix.contains(&format!("systemctl cat {SWITCH_STEP_UNIT}")),
        "{fix}"
    );
}

/// A unit the switch reaches that PID 1 does not list could have any
/// action: that refuses, `soft-reboot.target` itself among them.
#[test]
fn a_unit_the_switch_reaches_that_pid_1_does_not_list_refuses_the_entry() {
    let listing = stock_listing()
        .split("\n\n")
        .filter(|block| {
            !block
                .lines()
                .any(|l| l == format!("Id={}", transition::SWITCH_TIMEOUT_UNIT))
        })
        .collect::<Vec<_>>()
        .join("\n\n");
    assert_eq!(
        refused(&pid1(listing)),
        format!("PID 1 did not list {}", transition::SWITCH_TIMEOUT_UNIT)
    );
    let pid1 = with("final.target", "Wants=ghost.service");
    assert_eq!(
        refused(&pid1),
        "PID 1 did not list ghost.service, which the switch could start: final.target names it \
         in Wants="
    );
    let pid1 = with(
        SWITCH_STEP_UNIT,
        "Requires=shutdown.target umount.target final.target system.slice ghost.service",
    );
    assert_eq!(
        refused(&pid1),
        format!("PID 1 did not list ghost.service, which {SWITCH_STEP_UNIT} names in Requires=")
    );
}

/// An action that switches at once, or reboots, hands RAM to another kernel
/// or halts by force, on a unit that runs refuses the entry, whatever runs
/// means (any state but inactive and failed, or none listed), but a job
/// timeout's action on a unit with no job timeout, which never fires.
#[test]
fn an_action_on_a_unit_that_runs_refuses_the_entry() {
    let id = "systemd-journald.service";
    for action in ACTIONS {
        for set in ENDS_ELSEWHERE {
            let pid1 = with(id, &format!("{action}={set}"));
            if action == "JobTimeoutAction" {
                assert!(check_switch_units(&pid1).is_ok(), "{action}={set}");
                for timeout in ["JobTimeoutUSec", "JobRunningTimeoutUSec"] {
                    let pid1 = changed(
                        &[
                            (id, format!("{action}={set}").as_str()),
                            (id, format!("{timeout}=1h").as_str()),
                        ],
                        &[],
                    );
                    assert!(refused(&pid1).starts_with(&format!("{id} has {action}={set} ")));
                }
                continue;
            }
            let (_, reason, fix) = refusal(&check_switch_units(&pid1).unwrap_err());
            assert!(
                reason.starts_with(&format!(
                    "{id} has {action}={set} with every drop-in loaded, and it runs \
                     (ActiveState=active), and its stop at the switch, or its end while the \
                     switch runs, can fire that action: where that action fires during the \
                     switch, PID 1 would"
                )),
                "{reason}"
            );
            assert!(
                fix.starts_with(&format!(
                    "Set {action}=poweroff-force in a drop-in of {id} that lives in /run until \
                     the next boot, so that the drop-in writes nothing to the decoy disk \
                     (`systemctl edit --runtime {id}`; the editor it opens may keep history, \
                     such as ~/.viminfo, and the shell or sudo may record the command line, \
                     which `edit --stdin` of systemctl 262 avoids), and activate again."
                )),
                "{fix}"
            );
            assert!(fix.contains(&format!("systemctl cat {id}")), "{fix}");
        }
    }
    for state in [
        "activating",
        "deactivating",
        "reloading",
        "refreshing",
        "maintenance",
    ] {
        let pid1 = changed(
            &[
                (
                    "systemd-pcrphase.service",
                    format!("ActiveState={state}").as_str(),
                ),
                ("systemd-pcrphase.service", "Restart=no"),
            ],
            &[],
        );
        assert!(
            refused(&pid1).contains(&format!("it runs (ActiveState={state})")),
            "{state}"
        );
    }
    // A unit with no state listed counts as one that runs.
    let pid1 = pid1(format!(
        "{}\nId=x.service\nFailureAction=reboot-force\n",
        stock_listing()
    ));
    assert!(refused(&pid1).contains("it runs (ActiveState=not listed)"));
    // Inactive and failed units that nothing starts do not run.
    for state in ["inactive", "failed"] {
        let pid1 = with("systemd-pcrphase.service", &format!("ActiveState={state}"));
        assert!(check_switch_units(&pid1).is_ok(), "{state}");
    }
}

/// An action that would end the switch elsewhere on a unit that does not run
/// refuses where PID 1 may start that unit during the switch: what the
/// switch starts pulls it in, through each dependency that starts a unit
/// and on through each unit started so; or a unit that runs starts it when
/// it stops, fails or succeeds, upholds it or triggers it; or it has a job
/// queued. Each refusal names why.
#[test]
fn an_action_on_a_unit_the_switch_starts_refuses_the_entry() {
    let x = rebooter("x.service");
    let refusal_for = |why: &str| {
        format!(
            "x.service has FailureAction=reboot-force with every drop-in loaded, and PID 1 may \
             start it during the switch ({why}): where that action fires during the switch, PID 1 \
             would switch past the switch's last step, or end the switch in a forced reboot, \
             kexec or halt instead of a power-off, the hidden volume's key still in RAM"
        )
    };
    // Through each dependency that starts a unit, of a unit the switch starts
    // that does not run yet, a failed one too.
    for edge in START_EDGES {
        for state in ["inactive", "failed"] {
            let y = listed("y.service", &[("ActiveState", state), (edge, "x.service")]);
            let pid1 = changed(&[("final.target", "Wants=y.service")], &[y, x.clone()]);
            assert_eq!(
                refused(&pid1),
                refusal_for(&format!("y.service names it in {edge}=")),
                "{edge} {state}"
            );
        }
    }
    // From the switch's own units on. What they require refuses before, as a
    // requirement that could fail the switch.
    for by in [
        "final.target",
        transition::SWITCH_TIMEOUT_UNIT,
        "shutdown.target",
        SWITCH_STEP_UNIT,
    ] {
        for edge in START_EDGES
            .iter()
            .filter(|e| !REQUIREMENT_EDGES.contains(e))
        {
            let pid1 = changed(
                &[(by, format!("{edge}=x.service").as_str())],
                std::slice::from_ref(&x),
            );
            assert_eq!(
                refused(&pid1),
                refusal_for(&format!("{by} names it in {edge}=")),
                "{by} {edge}"
            );
        }
    }
    // The refusal names the way the switch reaches the unit first: here
    // final.target itself, though y.service, which final.target starts too,
    // names it as well.
    let y = listed("y.service", &[("Wants", "x.service")]);
    let pid1 = changed(
        &[("final.target", "Wants=y.service x.service")],
        &[y, x.clone()],
    );
    assert_eq!(
        refused(&pid1),
        refusal_for("final.target names it in Wants=")
    );
    // Units that start each other, as many do, are followed once each.
    let a = listed("a.service", &[("Wants", "final.target b.service")]);
    let b = listed("b.service", &[("Requires", "a.service")]);
    let pid1 = changed(&[("final.target", "Wants=a.service")], &[a, b]);
    assert!(check_switch_units(&pid1).is_ok());
    // What a unit that runs starts by itself (a socket, which has no
    // restart of its own). The refusal names the socket, as a unit that runs
    // or as one the check follows from the service it triggers.
    for edge in EVENT_EDGES {
        let pid1 = changed(
            &[(
                "systemd-journald.socket",
                format!("{edge}=x.service").as_str(),
            )],
            std::slice::from_ref(&x),
        );
        let reason = refused(&pid1);
        assert!(
            [
                format!("systemd-journald.socket, which runs, names it in {edge}="),
                format!("systemd-journald.socket names it in {edge}="),
            ]
            .iter()
            .any(|why| reason == refusal_for(why)),
            "{edge}: {reason}"
        );
        // A unit that does not run starts nothing so.
        let pid1 = changed(
            &[(
                "systemd-pcrphase.service",
                format!("{edge}=x.service").as_str(),
            )],
            std::slice::from_ref(&x),
        );
        assert!(check_switch_units(&pid1).is_ok(), "{edge}");
    }
    // A name with a backslash, as systemctl quotes it.
    let pid1 = changed(
        &[("final.target", r#"Wants="x\\x2dy.service""#)],
        &[rebooter(r"x\x2dy.service")],
    );
    assert!(
        refused(&pid1).starts_with(r"x\x2dy.service has FailureAction=reboot-force "),
        "{}",
        refused(&pid1)
    );
    // A job queued.
    let pid1 = with("systemd-pcrphase.service", "Job=42");
    assert!(refused(&pid1).contains("(it has a job queued (Job=42))"));
    let pid1 = with("systemd-pcrphase.service", "Job= ");
    assert!(check_switch_units(&pid1).is_ok());
}

/// A start the switch asks of a unit that is activating, deactivating or in
/// maintenance PID 1 keeps, and it pulls in again what that unit starts: an
/// action that would end the switch elsewhere on a unit pulled in so refuses,
/// through each dependency that starts a unit. So does a start of a unit that
/// is active, reloading or refreshing, which PID 1 keeps where a stop job of
/// that unit joins it in the transaction, as the listing cannot tell; of a
/// unit with a job queued, whatever its state; and of a unit whose state the
/// listing does not give. Only a start of a unit that is active, reloading or
/// refreshing and conflicts with `shutdown.target` or `umount.target`, which
/// the switch starts, counts as dropped, and what only it would pull in stays
/// out; with a job queued it does not.
#[test]
fn a_start_pid_1_keeps_pulls_in_again_what_the_unit_starts() {
    let x = rebooter("x.service");
    let refusal_for = |why: &str| {
        format!(
            "x.service has FailureAction=reboot-force with every drop-in loaded, and PID 1 may \
             start it during the switch ({why}): where that action fires during the switch, PID 1 \
             would switch past the switch's last step, or end the switch in a forced reboot, \
             kexec or halt instead of a power-off, the hidden volume's key still in RAM"
        )
    };
    // final.target wants y.service, which wants x.service: only y.service's
    // state changes.
    for state in ["activating", "deactivating", "maintenance"] {
        for edge in START_EDGES {
            let y = listed("y.service", &[("ActiveState", state), (edge, "x.service")]);
            let pid1 = changed(&[("final.target", "Wants=y.service")], &[y, x.clone()]);
            // What a unit that runs starts by itself, when it fails, succeeds,
            // or what it upholds or triggers, refuses before, by that way.
            let why = if EVENT_EDGES.contains(&edge) {
                format!("y.service, which runs, names it in {edge}=")
            } else {
                format!("y.service names it in {edge}=")
            };
            assert_eq!(refused(&pid1), refusal_for(&why), "{state} {edge}");
        }
    }
    for state in ["active", "reloading", "refreshing"] {
        for edge in START_EDGES.iter().filter(|e| !EVENT_EDGES.contains(e)) {
            let y = listed("y.service", &[("ActiveState", state), (edge, "x.service")]);
            let pid1 = changed(&[("final.target", "Wants=y.service")], &[y, x.clone()]);
            assert_eq!(
                refused(&pid1),
                refusal_for(&format!("y.service names it in {edge}=")),
                "{state} {edge}"
            );
            for target in STOPPED_BY_SWITCH {
                let conflicts = format!("emergency.target {target}");
                let y = listed(
                    "y.service",
                    &[
                        ("ActiveState", state),
                        ("Conflicts", conflicts.as_str()),
                        (edge, "x.service"),
                    ],
                );
                let pid1 = changed(&[("final.target", "Wants=y.service")], &[y, x.clone()]);
                assert!(check_switch_units(&pid1).is_ok(), "{state} {edge} {target}");
                let y = listed(
                    "y.service",
                    &[
                        ("ActiveState", state),
                        ("Job", "42"),
                        ("Conflicts", conflicts.as_str()),
                        (edge, "x.service"),
                    ],
                );
                let pid1 = changed(&[("final.target", "Wants=y.service")], &[y, x.clone()]);
                assert_eq!(
                    refused(&pid1),
                    refusal_for(&format!("y.service names it in {edge}=")),
                    "{state} {edge} {target} with a job queued"
                );
            }
        }
    }
    // A unit that conflicts with the switch's targets but is not up: its
    // start pulls in what it starts.
    for state in [
        "inactive",
        "failed",
        "activating",
        "deactivating",
        "maintenance",
    ] {
        let y = listed(
            "y.service",
            &[
                ("ActiveState", state),
                ("Conflicts", "shutdown.target"),
                ("Wants", "x.service"),
            ],
        );
        let pid1 = changed(&[("final.target", "Wants=y.service")], &[y, x.clone()]);
        assert_eq!(
            refused(&pid1),
            refusal_for("y.service names it in Wants="),
            "{state}"
        );
    }
    // A unit whose state the listing does not give.
    let pid1 = changed(
        &[("final.target", "Wants=y.service")],
        &["Id=y.service\nWants=x.service\n".to_string(), x],
    );
    assert_eq!(refused(&pid1), refusal_for("y.service names it in Wants="));
}

/// The two targets the switch stops, and no other, make a start count as
/// dropped: an active unit that conflicts with `shutdown.target` or
/// `umount.target` has its start deleted by PID 1, but one that conflicts with
/// `final.target`, which the switch starts and keeps, or with any other
/// target, does not, so its start pulls in what the unit wants.
#[test]
fn only_shutdown_target_and_umount_target_make_a_start_count_as_dropped() {
    assert_eq!(
        STOPPED_BY_SWITCH.as_slice(),
        ["shutdown.target", "umount.target"].as_slice()
    );
    let x = rebooter("x.service");
    for (conflicts, dropped) in [
        ("shutdown.target", true),
        ("umount.target", true),
        ("final.target", false),
        ("emergency.target", false),
        ("soft-reboot.target", false),
    ] {
        let y = listed(
            "y.service",
            &[
                ("ActiveState", "active"),
                ("Conflicts", conflicts),
                ("Wants", "x.service"),
            ],
        );
        let pid1 = changed(&[("final.target", "Wants=y.service")], &[y, x.clone()]);
        if dropped {
            assert!(check_switch_units(&pid1).is_ok(), "{conflicts}");
        } else {
            assert_eq!(
                refused(&pid1),
                x_refusal("y.service names it in Wants="),
                "{conflicts}"
            );
        }
    }
}

/// The refusal for `x.service`, an inactive service that reboots by force
/// where it fails ([`rebooter`]), that PID 1 may start during the switch
/// for `why`.
fn x_refusal(why: &str) -> String {
    format!(
        "x.service has FailureAction=reboot-force with every drop-in loaded, and PID 1 may start \
         it during the switch ({why}): where that action fires during the switch, PID 1 would \
         switch past the switch's last step, or end the switch in a forced reboot, kexec or \
         halt instead of a power-off, the hidden volume's key still in RAM"
    )
}

/// A start PID 1 asks for itself is the first job of a transaction of its
/// own, which it never drops as done already: what a timer that elapses, a
/// socket or a path triggers, what a unit that fails or succeeds names in
/// `OnFailure=` or `OnSuccess=`, and what a unit that runs upholds, whatever
/// that unit's state, and even where it conflicts with the switch's targets.
/// Such a start pulls in what the unit wants: an action that would end the
/// switch elsewhere on a unit pulled in so refuses. So does what a unit with
/// a job queued wants, whatever its state.
#[test]
fn a_start_pid_1_asks_for_itself_pulls_in_whatever_the_unit_s_state() {
    let x = rebooter("x.service");
    for state in [
        "inactive",
        "active",
        "reloading",
        "refreshing",
        "activating",
    ] {
        for conflicts in ["", "shutdown.target", "umount.target"] {
            let y = listed(
                "y.service",
                &[
                    ("ActiveState", state),
                    ("Restart", "no"),
                    ("Conflicts", conflicts),
                    ("Wants", "x.service"),
                ],
            );
            for (by, edge) in [
                ("y.timer", "Triggers"),
                ("y.socket", "Triggers"),
                ("y.path", "Triggers"),
                ("f.service", "OnFailure"),
                ("f.service", "OnSuccess"),
                ("f.service", "Upholds"),
            ] {
                let by_unit = listed(by, &[("ActiveState", "active"), (edge, "y.service")]);
                let pid1 = changed(&[], &[by_unit, y.clone(), x.clone()]);
                assert_eq!(
                    refused(&pid1),
                    x_refusal("y.service names it in Wants="),
                    "{by} {edge}=y.service[{state}, Conflicts={conflicts}]"
                );
                // The control: a unit that does not run asks for nothing.
                let by_unit = listed(by, &[(edge, "y.service")]);
                let pid1 = changed(&[], &[by_unit, y.clone(), x.clone()]);
                assert!(
                    check_switch_units(&pid1).is_ok(),
                    "{by} {edge}=y.service[{state}, Conflicts={conflicts}], {by} inactive"
                );
            }
            // A unit the switch starts that would name it so.
            for edge in EVENT_EDGES {
                let pid1 = changed(
                    &[("final.target", format!("{edge}=y.service").as_str())],
                    &[y.clone(), x.clone()],
                );
                assert_eq!(
                    refused(&pid1),
                    x_refusal("y.service names it in Wants="),
                    "final.target {edge}=y.service[{state}, Conflicts={conflicts}]"
                );
            }
            // A unit with a job queued.
            let y = listed(
                "y.service",
                &[
                    ("ActiveState", state),
                    ("Job", "77"),
                    ("Restart", "no"),
                    ("Conflicts", conflicts),
                    ("Wants", "x.service"),
                ],
            );
            let pid1 = changed(&[], &[y, x.clone()]);
            assert_eq!(
                refused(&pid1),
                x_refusal("y.service names it in Wants="),
                "y.service[{state}, Job=77, Conflicts={conflicts}]"
            );
        }
    }
}

/// A start the switch pulls in of a unit that is active, reloading or
/// refreshing PID 1 keeps where a stop job of that unit joins it in the
/// switch's transaction and is merged away: the unit conflicts with another
/// unit the switch starts, it is part of a unit the switch stops, or a unit
/// the switch starts conflicts with it. PID 1 then drops the start only in
/// its second redundancy pass, which no garbage collection follows, and
/// starts what it pulled in. Each such shape refuses, as the listing cannot
/// tell them from a start PID 1 drops at once; the same shapes with a unit
/// that conflicts with `shutdown.target` pass, as PID 1 deletes that start
/// for the stop of the conflict.
#[test]
fn a_start_pid_1_keeps_for_a_stop_it_merges_away_pulls_in_again() {
    let x = rebooter("x.service");
    let u = |state: &str, conflicts: &str, edge: &str| {
        listed(
            "u.service",
            &[
                ("ActiveState", state),
                ("Restart", "no"),
                ("Conflicts", conflicts),
                (edge, "x.service"),
            ],
        )
    };
    for state in ["active", "reloading", "refreshing"] {
        // u conflicts with w.target, which final.target wants as well.
        for edge in ["Wants", "Requires"] {
            let pid1 = changed(
                &[("final.target", "Wants=u.service w.target")],
                &[
                    u(state, "w.target", edge),
                    listed("w.target", &[]),
                    x.clone(),
                ],
            );
            assert_eq!(
                refused(&pid1),
                x_refusal(&format!("u.service names it in {edge}=")),
                "{state} {edge}"
            );
            let pid1 = changed(
                &[("final.target", "Wants=u.service w.target")],
                &[
                    u(state, "w.target shutdown.target", edge),
                    listed("w.target", &[]),
                    x.clone(),
                ],
            );
            assert!(check_switch_units(&pid1).is_ok(), "{state} {edge}");
        }
        // u is part of z.service, which the switch stops.
        let z = listed(
            "z.service",
            &[
                ("ActiveState", "active"),
                ("Restart", "no"),
                ("ConsistsOf", "u.service"),
                ("Conflicts", "shutdown.target"),
            ],
        );
        let pid1 = changed(
            &[("shutdown.target", "Wants=u.service")],
            &[u(state, "", "Wants"), z, x.clone()],
        );
        assert_eq!(
            refused(&pid1),
            x_refusal("u.service names it in Wants="),
            "{state}"
        );
        // final.target requires u and wants w.service, which conflicts with
        // u.
        let w = listed(
            "w.service",
            &[("Restart", "no"), ("Conflicts", "u.service")],
        );
        let pid1 = changed(
            &[
                ("final.target", "Requires=u.service"),
                ("final.target", "Wants=w.service"),
            ],
            &[u(state, "", "Wants"), w, x.clone()],
        );
        assert_eq!(
            refused(&pid1),
            x_refusal("u.service names it in Wants="),
            "{state}"
        );
    }
}

/// The switch's own start, of `soft-reboot.target`, PID 1 keeps whatever
/// that target's state, and it pulls in what the switch starts and requires
/// even where a decoy left the target active: an action on a unit the switch
/// starts refuses, and so does a requirement that could fail the switch. A
/// switch step left active pulls in what it requires as well.
#[test]
fn the_switch_s_own_start_pulls_in_whatever_its_state() {
    let x = rebooter("x.service");
    let root = transition::SWITCH_TIMEOUT_UNIT;
    for state in ["inactive", "active", "reloading", "refreshing"] {
        let active = format!("ActiveState={state}");
        let pid1 = changed(
            &[(root, active.as_str()), ("final.target", "Wants=x.service")],
            std::slice::from_ref(&x),
        );
        assert_eq!(
            refused(&pid1),
            x_refusal("final.target names it in Wants="),
            "{state}"
        );
        let pid1 = changed(
            &[
                (root, active.as_str()),
                ("final.target", "Requires=y.service"),
            ],
            &[listed("y.service", &[("Restart", "no")])],
        );
        assert!(
            refused(&pid1).starts_with("final.target has Requires=y.service with every drop-in"),
            "{state}: {}",
            refused(&pid1)
        );
    }
    let pid1 = changed(
        &[
            (SWITCH_STEP_UNIT, "ActiveState=active"),
            ("final.target", "Wants=x.service"),
        ],
        &[x],
    );
    assert_eq!(refused(&pid1), x_refusal("final.target names it in Wants="));
}

/// A unit the switch's own units require, need active or bind to that is
/// active, reloading or refreshing with a job queued refuses: the job may be
/// a stop, which keeps the start the switch asks for, and that start pulls in
/// again what the unit requires, whose failed start fails the unit's job and
/// the switch's with it. With no job queued it passes, what it requires
/// failing no job of the switch.
#[test]
fn a_required_unit_with_a_job_queued_refuses_the_entry() {
    let z = listed("z.service", &[("Restart", "no")]);
    for edge in REQUIREMENT_EDGES {
        for by in SWITCH_TARGETS {
            for state in ["active", "reloading", "refreshing"] {
                let line = format!("{edge}=y.service");
                let y = listed(
                    "y.service",
                    &[
                        ("ActiveState", state),
                        ("Job", "16"),
                        ("Restart", "no"),
                        ("Requires", "z.service"),
                    ],
                );
                let pid1 = changed(&[(by, line.as_str())], &[y, z.clone()]);
                assert_eq!(
                    refused(&pid1),
                    format!(
                        "{by} has {edge}=y.service with every drop-in loaded, a link in its \
                         `.requires/` directory included, and y.service is not active, or has a \
                         job queued: a start of y.service that fails fails the job of {by}, and \
                         with it the switch, before the switch's last step runs and without its \
                         power-off, the hidden volume's key in RAM"
                    ),
                    "{by} {edge} {state}"
                );
                let y = listed(
                    "y.service",
                    &[
                        ("ActiveState", state),
                        ("Restart", "no"),
                        ("Requires", "z.service"),
                    ],
                );
                let pid1 = changed(&[(by, line.as_str())], &[y, z.clone()]);
                assert!(check_switch_units(&pid1).is_ok(), "{by} {edge} {state}");
            }
        }
    }
}

/// A service whose `Restart=` is `no` but that names an exit status in
/// `RestartForceExitStatus=` restarts where it exits so, and starts again
/// what it wants: that refuses as `Restart=` does. With none named it does
/// not restart.
#[test]
fn restart_force_exit_status_counts_as_a_restart() {
    let x = rebooter("x.service");
    let y = |statuses: &str| {
        listed(
            "y.service",
            &[
                ("ActiveState", "active"),
                ("Restart", "no"),
                ("RestartForceExitStatus", statuses),
                ("Wants", "x.service"),
            ],
        )
    };
    for statuses in ["7", "1 SIGKILL"] {
        let pid1 = changed(&[], &[y(statuses), x.clone()]);
        assert_eq!(
            refused(&pid1),
            x_refusal("y.service, which can restart during the switch, names it in Wants="),
            "{statuses}"
        );
    }
    for statuses in ["", " "] {
        let pid1 = changed(&[], &[y(statuses), x.clone()]);
        assert!(check_switch_units(&pid1).is_ok(), "{statuses:?}");
    }
}

/// What runs requires `sysinit.target`, which wants systemd's measured boot
/// steps: it is active and conflicts with `shutdown.target`, so its start
/// counts as dropped, and the steps, inactive where the machine did not boot
/// measured, stay out. Where it did not conflict, they would refuse. The root
/// mount, which what runs requires too, conflicts with neither of the
/// switch's targets: where it wants `systemd-pcrfs-root.service`, as
/// systemd's GPT auto-discovery has it, that step refuses, measured or not.
#[test]
fn what_runs_reaches_a_measured_boot_step_only_through_the_root_mount() {
    let requires = (
        "systemd-journald.service",
        "Requires=system.slice systemd-journald.socket sysinit.target -.mount",
    );
    let root = |wants: &str| {
        listed(
            "-.mount",
            &[
                ("ActiveState", "active"),
                ("Requires", "-.slice"),
                ("Wants", wants),
            ],
        )
    };
    let slice = listed("-.slice", &[("ActiveState", "active")]);
    let pid1 = changed(&[requires], &[root(""), slice.clone()]);
    assert!(check_switch_units(&pid1).is_ok());
    let pid1 = changed(
        &[requires, ("sysinit.target", "Conflicts=")],
        &[root(""), slice.clone()],
    );
    assert!(
        refused(&pid1).starts_with(
            "systemd-pcrphase-sysinit.service has FailureAction=reboot-force with every drop-in \
             loaded, and PID 1 may start it during the switch (sysinit.target names it in Wants=)"
        ),
        "{}",
        refused(&pid1)
    );
    let pcrfs = listed(
        "systemd-pcrfs-root.service",
        &[
            ("Restart", "no"),
            ("FailureAction", "reboot-force"),
            ("Conflicts", "shutdown.target"),
        ],
    );
    let pid1 = changed(
        &[requires],
        &[root("systemd-pcrfs-root.service"), slice, pcrfs],
    );
    assert!(
        refused(&pid1).starts_with(
            "systemd-pcrfs-root.service has FailureAction=reboot-force with every drop-in \
             loaded, and PID 1 may start it during the switch (-.mount names it in Wants=)"
        ),
        "{}",
        refused(&pid1)
    );
}

/// A unit that runs and restarts by itself starts what it requires or wants
/// again at its restart, and restarts the units that run and require it, need
/// it, bind to it or are part of it, which start what they want in turn. One
/// that does not restart by itself starts nothing so.
#[test]
fn what_a_restart_starts_refuses_the_entry() {
    let x = rebooter("x.service");
    // Here nothing starts journald but its restart: its socket, which
    // triggers it, triggers nothing.
    let untriggered = ("systemd-journald.socket", "Triggers=");
    for restart in ["always", "on-failure", "on-abnormal"] {
        for edge in START_EDGES {
            let pid1 = changed(
                &[
                    untriggered,
                    (
                        "systemd-journald.service",
                        format!("Restart={restart}").as_str(),
                    ),
                    (
                        "systemd-journald.service",
                        format!("{edge}=x.service").as_str(),
                    ),
                ],
                std::slice::from_ref(&x),
            );
            assert!(
                refused(&pid1).contains(&format!(
                    "systemd-journald.service, which can restart during the switch, names it \
                     in {edge}="
                )) || EVENT_EDGES.contains(&edge),
                "{restart} {edge}"
            );
        }
    }
    let pid1 = changed(
        &[
            untriggered,
            ("systemd-journald.service", "Restart=no"),
            ("systemd-journald.service", "Wants=x.service"),
        ],
        std::slice::from_ref(&x),
    );
    assert!(check_switch_units(&pid1).is_ok());
    // Its socket, which triggers it, starts it whatever its state.
    let pid1 = changed(
        &[
            ("systemd-journald.service", "Restart=no"),
            ("systemd-journald.service", "Wants=x.service"),
        ],
        std::slice::from_ref(&x),
    );
    assert!(
        refused(&pid1).contains("(systemd-journald.service names it in Wants=)"),
        "{}",
        refused(&pid1)
    );
    // The restart goes on to what runs and requires the restarted unit.
    for edge in RESTART_EDGES {
        let t = listed(
            "t.target",
            &[("ActiveState", "active"), ("Wants", "x.service")],
        );
        let pid1 = changed(
            &[(
                "systemd-journald.service",
                format!("{edge}=t.target").as_str(),
            )],
            &[t, x.clone()],
        );
        assert!(
            refused(&pid1)
                .contains("(t.target, which can restart during the switch, names it in Wants=)"),
            "{edge}"
        );
        // Not to a unit that does not run, nor from one that does not
        // restart by itself.
        let t = listed("t.target", &[("Wants", "x.service")]);
        let pid1 = changed(
            &[(
                "systemd-journald.service",
                format!("{edge}=t.target").as_str(),
            )],
            &[t, x.clone()],
        );
        assert!(check_switch_units(&pid1).is_ok(), "{edge}");
        let t = listed(
            "t.target",
            &[("ActiveState", "active"), ("Wants", "x.service")],
        );
        let pid1 = changed(
            &[
                ("systemd-journald.service", "Restart=no"),
                (
                    "systemd-journald.service",
                    format!("{edge}=t.target").as_str(),
                ),
            ],
            &[t, x.clone()],
        );
        assert!(check_switch_units(&pid1).is_ok(), "{edge}");
    }
    // A unit's restart is followed once, a cycle of them too.
    let t = listed(
        "t.target",
        &[
            ("ActiveState", "active"),
            ("Restart", "always"),
            ("RequiredBy", "systemd-journald.service"),
        ],
    );
    let pid1 = changed(&[("systemd-journald.service", "RequiredBy=t.target")], &[t]);
    assert!(check_switch_units(&pid1).is_ok());
}

/// The switch step's own `SuccessAction=soft-reboot-force` is the switch and
/// passes. Any other such action of the step's, and that action on any other
/// unit the switch starts, refuses.
#[test]
fn only_the_switch_step_s_own_success_action_passes() {
    for (id, line) in [
        (SWITCH_STEP_UNIT, "FailureAction=reboot-force"),
        (SWITCH_STEP_UNIT, "SuccessAction=reboot-force"),
        (SWITCH_STEP_UNIT, "StartLimitAction=soft-reboot-force"),
        ("final.target", "SuccessAction=soft-reboot-force"),
        (
            transition::SWITCH_TIMEOUT_UNIT,
            "JobTimeoutAction=soft-reboot-force",
        ),
        (
            transition::SWITCH_TIMEOUT_UNIT,
            "SuccessAction=soft-reboot-force",
        ),
    ] {
        let reason = refused(&with(id, line));
        assert!(reason.starts_with(&format!("{id} has {line} ")), "{reason}");
        assert!(
            reason.contains("PID 1 may start it during the switch ("),
            "{reason}"
        );
    }
    // The step's job timeout action never fires without a job timeout.
    let pid1 = with(SWITCH_STEP_UNIT, "JobTimeoutAction=reboot-force");
    assert!(check_switch_units(&pid1).is_ok());
}

/// An action that ends in a power-off, as the switch's own guard does, and a
/// plain action, which PID 1 skips while the switch's shutdown runs, pass on
/// a unit that runs and on one the switch starts.
#[test]
fn an_action_that_powers_off_or_joins_the_switch_passes() {
    for id in ["systemd-journald.service", "final.target"] {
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
                let pid1 = changed(
                    &[
                        (id, format!("{action}={set}").as_str()),
                        (id, "JobTimeoutUSec=1h"),
                    ],
                    &[],
                );
                assert!(check_switch_units(&pid1).is_ok(), "{id} {action}={set}");
            }
        }
    }
}

/// A unit `soft-reboot.target`, the switch's last step or one of the
/// switch's targets requires, needs active or binds to, a link in a
/// `.requires/` directory included, that is not active refuses: its failed
/// start would fail their jobs before the last step runs, and the step, which
/// never ran, takes no action. A unit that is active, reloading or refreshing
/// with no job queued passes, and what it requires in turn does not count:
/// PID 1 drops its start job before it is installed. A conflict of one of the
/// switch's own units, whose failed stop fails their start, refuses as well.
#[test]
fn a_requirement_that_could_fail_the_switch_refuses_the_entry() {
    let step_requires = "shutdown.target umount.target final.target system.slice";
    for edge in REQUIREMENT_EDGES {
        for (by, base) in [
            (SWITCH_STEP_UNIT, step_requires),
            (transition::SWITCH_TIMEOUT_UNIT, ""),
            ("final.target", ""),
            ("umount.target", ""),
        ] {
            let names = if edge == "Requires" && !base.is_empty() {
                format!("{base} x.service")
            } else if edge == "Requires" && by == transition::SWITCH_TIMEOUT_UNIT {
                format!("{SWITCH_STEP_UNIT} x.service")
            } else {
                "x.service".to_string()
            };
            for state in [
                "inactive",
                "failed",
                "activating",
                "deactivating",
                "maintenance",
            ] {
                let x = listed("x.service", &[("ActiveState", state)]);
                let pid1 = changed(&[(by, format!("{edge}={names}").as_str())], &[x]);
                let (_, reason, fix) = refusal(&check_switch_units(&pid1).unwrap_err());
                assert_eq!(
                    reason,
                    format!(
                        "{by} has {edge}=x.service with every drop-in loaded, a link in its \
                         `.requires/` directory included, and x.service is not active, or has a \
                         job queued: a start of x.service that fails fails the job of {by}, and \
                         with it the switch, before the switch's last step runs and without its \
                         power-off, the hidden volume's key in RAM"
                    )
                );
                assert!(fix.contains(&format!("systemctl cat {by}")), "{fix}");
            }
            for state in ["active", "reloading", "refreshing"] {
                let x = listed(
                    "x.service",
                    &[("ActiveState", state), ("Requires", "z.service")],
                );
                let z = listed("z.service", &[]);
                let pid1 = changed(&[(by, format!("{edge}={names}").as_str())], &[x, z]);
                assert!(check_switch_units(&pid1).is_ok(), "{by} {edge} {state}");
            }
        }
    }
    // On through a switch target to what it requires.
    let x = listed("x.service", &[]);
    let pid1 = changed(
        &[("final.target", "Requires=shutdown.target x.service")],
        &[x],
    );
    assert!(refused(&pid1).starts_with("final.target has Requires=x.service "));
    // A conflict of the switch's own units.
    for id in [
        SWITCH_STEP_UNIT,
        transition::SWITCH_TIMEOUT_UNIT,
        "final.target",
        "shutdown.target",
    ] {
        let (_, reason, fix) =
            refusal(&check_switch_units(&with(id, "Conflicts=y.service")).unwrap_err());
        assert_eq!(
            reason,
            format!(
                "{id} has Conflicts=y.service with every drop-in loaded: a stop of one of them \
                 that fails fails the job of {id}, and with it the switch, before the switch's \
                 last step runs and without its power-off, the hidden volume's key in RAM"
            )
        );
        assert!(fix.contains(&format!("systemctl cat {id}")), "{fix}");
        assert!(check_switch_units(&with(id, "Conflicts= ")).is_ok(), "{id}");
    }
    // A conflict of a unit that is active and required passes.
    let pid1 = with("system.slice", "Conflicts=y.service");
    assert!(check_switch_units(&pid1).is_ok());
    // A unit wanted, not required, fails no job.
    let pid1 = changed(
        &[("final.target", "Wants=x.service")],
        &[listed("x.service", &[])],
    );
    assert!(check_switch_units(&pid1).is_ok());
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
    for property in ACTIONS
        .iter()
        .chain(&START_EDGES)
        .chain(&EVENT_EDGES)
        .chain(&RESTART_EDGES)
        .chain(&REQUIREMENT_EDGES)
        .chain(&[
            "Id",
            "ActiveState",
            "Job",
            "Restart",
            "RestartForceExitStatus",
            "Conflicts",
        ])
    {
        assert!(UNIT_PROPERTIES.contains(property), "{property}");
    }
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
/// lines, and a dependency as the units it names, set apart by blanks.
#[test]
fn the_listing_reads_as_one_block_a_unit() {
    let read = units("Id=a\nX=1\n\nId=b\nY=\n\n\n");
    assert_eq!(
        read,
        vec![vec![("Id", "a"), ("X", "1")], vec![("Id", "b"), ("Y", "")]]
    );
    assert_eq!(value(&read[1], "Y"), Some(""));
    assert_eq!(value(&read[1], "Z"), None);
    let unit = [("Wants", " a.service  b.target ")];
    assert_eq!(
        names(&unit, "Wants").collect::<Vec<_>>(),
        ["a.service", "b.target"]
    );
    assert_eq!(names(&unit, "Requires").count(), 0);
    // A name with a backslash, quoted as systemctl quotes it, reads as the
    // unit's Id= does.
    let unit = [(
        "Requires",
        r#"system.slice "system-serial\\x2dgetty.slice""#,
    )];
    assert_eq!(
        names(&unit, "Requires").collect::<Vec<_>>(),
        ["system.slice", r"system-serial\x2dgetty.slice"]
    );
    for (word, read) in [
        (r#""a\\b""#, r"a\b"),
        (r#""a\"b""#, r#"a"b"#),
        (r#""a\$b\`c""#, "a$b`c"),
        (r#""a\xb""#, r"a\xb"),
        (r#""a\""#, r"a\"),
        ("\"", "\""),
        ("\"\"", ""),
        (r"plain\x2d", r"plain\x2d"),
    ] {
        assert_eq!(unquoted(word), read, "{word}");
    }
    // The first block of a unit counts where PID 1 lists it twice, as it
    // lists the switch's targets by name and again in `*`.
    let twice = format!(
        "{}\n{}",
        listed("final.target", &[("Wants", "x.service")]),
        stock_listing()
    );
    let reason = refused(&pid1(format!("{twice}\n{}", rebooter("x.service"))));
    assert!(
        reason.contains("(final.target names it in Wants=)"),
        "{reason}"
    );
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
/// first, each as a unit of its own with every property asked for but a
/// service's own `Restart` and `RestartForceExitStatus`; where there is none
/// (no `systemctl`, or no systemd running), it is an error, as a refusal
/// reads it.
#[test]
fn the_entry_s_host_lists_the_switch_s_targets_from_pid_1() {
    match super::super::entry::RealEntryHost.switch_units() {
        Ok(listing) => {
            let read = units(&listing);
            for (unit, target) in read.iter().zip(SWITCH_TARGETS) {
                assert_eq!(value(unit, "Id"), Some(target), "{listing}");
                for property in UNIT_PROPERTIES
                    .iter()
                    .filter(|p| !["Restart", "RestartForceExitStatus"].contains(p))
                {
                    assert!(value(unit, property).is_some(), "{property}: {listing}");
                }
            }
            assert!(read.len() >= SWITCH_TARGETS.len(), "{listing}");
        }
        Err(error) => assert!(matches!(error, NailsError::InvalidState(_)), "{error}"),
    }
}

/// A `systemctl` that overruns its budget still refuses the entry, with a fix
/// that says to try again, not to change a setting. One that fails keeps the
/// other words.
#[test]
fn a_listing_that_times_out_refuses_the_entry_and_says_to_try_again() {
    struct Late(&'static str);
    impl GuardHost for Late {
        fn unit_stop_commands(&self, _: &str) -> Result<String> {
            unreachable!()
        }
        fn job_timeout_action(&self, _: &str) -> Result<String> {
            unreachable!()
        }
        fn job_timeout(&self, _: &str) -> Result<String> {
            unreachable!()
        }
        fn service_watchdogs(&self) -> Result<String> {
            unreachable!()
        }
        fn switch_units(&self) -> Result<String> {
            let sh = nails_teardown::whole_root::tools::find(None, "sh").expect("a shell");
            listing_of(&sh, &["-c", self.0], std::time::Duration::from_millis(200))
        }
    }
    let (check, reason, fix) =
        refusal(&check_switch_units(&Late("while :; do :; done")).unwrap_err());
    assert_eq!(check, "switch-units");
    assert_eq!(
        reason,
        "the units of the switch could not be read: the system manager did not answer in time"
    );
    assert_eq!(fix, "Activate again when the computer is less busy");
    let (_, reason, fix) = refusal(&check_switch_units(&Late("exit 1")).unwrap_err());
    assert!(reason.ends_with("systemctl show failed"), "{reason}");
    assert!(fix.starts_with("Remove that setting"), "{fix}");
}
