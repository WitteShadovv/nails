// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Unit tests for the runtime guards' checks, on a PID 1 that answers what a
//! test gives it: nothing here reaches a service manager.

use super::*;
use std::path::Path;

/// The guard of `soft-reboot.target`, as the refusals name it.
const TIMEOUT_GUARD: &str = "/run/systemd/system/soft-reboot.target.d/zz-overlay-runtime.conf";

/// A PID 1 that holds every guard, but for what a test sets: the answers as
/// `systemctl show --value` prints them, and a property it cannot be asked
/// about (`unreadable`).
struct Pid1 {
    stop: &'static str,
    action: &'static str,
    watchdogs: &'static str,
    timeout: &'static str,
    dropins: String,
    unreadable: Option<&'static str>,
}

impl Default for Pid1 {
    fn default() -> Self {
        Self {
            stop: "\n",
            action: "poweroff-force\n",
            watchdogs: "yes\n",
            timeout: "30min\n",
            dropins: String::new(),
            unreadable: None,
        }
    }
}

impl Pid1 {
    fn answer(&self, property: &str, unit: &str, value: &str) -> Result<String> {
        if self.unreadable == Some(property) {
            return Err(NailsError::InvalidState(format!(
                "systemctl show {unit} failed"
            )));
        }
        Ok(value.to_string())
    }
}

impl GuardHost for Pid1 {
    fn unit_stop_commands(&self, unit: &str) -> Result<String> {
        assert!(
            !unit.ends_with("-.service"),
            "asked about the prefix {unit}"
        );
        // Only blk-availability's guard has a unit of its own to ask about.
        let stop = if unit == "blk-availability.service" {
            self.stop
        } else {
            "{ path=/bin/true }"
        };
        self.answer("ExecStop", unit, stop)
    }
    fn job_timeout_action(&self, unit: &str) -> Result<String> {
        assert_eq!(unit, "soft-reboot.target");
        self.answer("JobTimeoutAction", unit, self.action)
    }
    fn job_timeout(&self, unit: &str) -> Result<String> {
        assert_eq!(unit, "soft-reboot.target");
        self.answer("JobTimeoutUSec", unit, self.timeout)
    }
    fn service_watchdogs(&self) -> Result<String> {
        self.answer(
            "ServiceWatchdogs",
            "--property=ServiceWatchdogs",
            self.watchdogs,
        )
    }
    fn unit_dropins(&self, unit: &str) -> Result<String> {
        assert_eq!(unit, "soft-reboot.target");
        self.answer("DropInPaths", unit, &self.dropins)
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
fn a_prefix_guard_is_not_asked_about_by_name() {
    assert!(check_stop_guards(&Pid1::default()).is_ok());
}

#[test]
fn a_stop_command_left_after_the_guard_refuses_the_entry() {
    let pid1 = Pid1 {
        stop: "{ path=/usr/sbin/blkdeactivate ; argv[]=/usr/sbin/blkdeactivate -u ; }\n",
        ..Pid1::default()
    };
    let (check, reason, fix) = refusal(&check_stop_guards(&pid1).unwrap_err());
    assert_eq!(check, "stop-guard");
    assert!(
        reason.starts_with(
            "blk-availability.service would still run a stop command during the switch ({ \
             path=/usr/sbin/blkdeactivate"
        ),
        "{reason}"
    );
    assert!(
        reason.contains(
            "/run/systemd/system/blk-availability.service.d/zz-overlay-runtime.conf is not \
             loaded, or a drop-in that sorts after it sets ExecStop= again"
        ),
        "{reason}"
    );
    assert_eq!(
        fix,
        "Remove the ExecStop= from that drop-in (`systemctl cat blk-availability.service` shows \
         where it is) and activate again"
    );
}

/// The entry goes on only when the switch powers off by force at its job
/// timeout with every drop-in loaded: any other action refuses it and names
/// the guard, a plain `poweroff` (which systemd skips during a switch) and
/// the forced or immediate actions that are no switch included.
#[test]
fn a_switch_that_would_not_power_off_at_its_timeout_refuses_the_entry() {
    assert!(check_switch_timeout(&Pid1::default()).is_ok());
    for action in [
        "soft-reboot-force",
        "poweroff",
        "none",
        "reboot-force",
        "poweroff-immediate",
        "",
    ] {
        let pid1 = Pid1 {
            action,
            ..Pid1::default()
        };
        let (check, reason, fix) = refusal(&check_switch_timeout(&pid1).unwrap_err());
        assert_eq!(check, "switch-timeout");
        // It says what PID 1 reports and which drop-in sets the guard's
        // action, and gives the forced switch only as what the unit's own
        // action would do: the others do not switch by force.
        assert!(
            reason.starts_with(&format!(
                "soft-reboot.target has JobTimeoutAction={action} with every drop-in loaded, \
                 not the poweroff-force that {TIMEOUT_GUARD} sets: that drop-in is not loaded, \
                 or one that sorts after it sets the action again."
            )),
            "{reason}"
        );
        assert!(
            reason.ends_with(
                "With soft-reboot-force, the unit's own action, a switch that hung until the \
                 job timeout would go on by force without its last step, which keeps the \
                 hidden session's systemd off the decoy's disks"
            ),
            "{reason}"
        );
        assert_eq!(
            fix,
            "Remove the JobTimeoutAction= from that drop-in (`systemctl cat soft-reboot.target` \
             shows where it is) and activate again"
        );
    }
}

/// With service watchdogs off PID 1 takes no action at a job timeout, the
/// guard's included: the entry is refused. After the entry's reload only the
/// kernel command line, or with systemd 257 and older the `SystemdOptions`
/// EFI variable, can have turned them off, and the fix names both.
#[test]
fn service_watchdogs_turned_off_refuse_the_entry() {
    let pid1 = Pid1 {
        watchdogs: "no\n",
        ..Pid1::default()
    };
    let (check, reason, fix) = refusal(&check_switch_timeout(&pid1).unwrap_err());
    assert_eq!(check, "switch-timeout");
    assert_eq!(
        reason,
        format!(
            "PID 1 has service watchdogs turned off (ServiceWatchdogs=no), and then takes no \
             action at a job timeout: a switch that hung until soft-reboot.target's job timeout \
             would not power off as {TIMEOUT_GUARD} sets, and would stay where it stopped, the \
             hidden volume's key in RAM, until the machine is powered off by hand"
        )
    );
    assert_eq!(
        fix,
        "Remove `systemd.service_watchdogs=` from the kernel command line, and with systemd 257 \
         or older from the SystemdOptions EFI variable (`bootctl systemd-efi-options`): every \
         reload of PID 1, the one activation makes included, sets service watchdogs to what \
         those say, so `systemctl service-watchdogs yes` does not last. Then boot again and \
         activate again"
    );
    // The entry's refusal has nothing for a session to change.
    let unheld = switch_timeout(&pid1, Direction::Enter).unwrap().unwrap();
    assert_eq!(unheld.in_session, None);
}

/// A switch with no job timeout never reaches the guard's power-off: the
/// entry is refused, and the fix names where the timeout went. Any timeout
/// at all lets it go on, a shorter or longer one than the unit's own too.
#[test]
fn a_switch_without_a_job_timeout_refuses_the_entry() {
    let pid1 = Pid1 {
        timeout: "infinity\n",
        ..Pid1::default()
    };
    let (check, reason, fix) = refusal(&check_switch_timeout(&pid1).unwrap_err());
    assert_eq!(check, "switch-timeout");
    assert_eq!(
        reason,
        format!(
            "soft-reboot.target has no job timeout with every drop-in loaded \
             (JobTimeoutUSec=infinity): a switch that hung would never reach the timeout at \
             which {TIMEOUT_GUARD} powers the machine off, and would stay where it stopped, the \
             hidden volume's key in RAM, until the machine is powered off by hand"
        )
    );
    assert_eq!(
        fix,
        "Remove the JobTimeoutSec= that turns the timeout off (`systemctl cat \
         soft-reboot.target` shows the drop-in or unit file that has it) and activate again"
    );
    for timeout in [
        "1min\n",
        "30min",
        "29min 59.999999s",
        "1us",
        "1min 30s",
        "1.500000s",
    ] {
        let pid1 = Pid1 {
            timeout,
            ..Pid1::default()
        };
        assert!(check_switch_timeout(&pid1).is_ok(), "{timeout}");
        assert!(check_way_back(&pid1).is_ok(), "{timeout}");
    }
}

/// A job timeout longer than systemd's own 30 minutes keeps a switch that
/// hangs, and the hidden volume's key, in RAM that much longer: the entry
/// refuses it, the drop-in that sets it named where PID 1 names one.
#[test]
fn a_switch_timeout_longer_than_systemd_s_own_refuses_the_entry() {
    for timeout in [
        "30min 0.000001s",
        "31min",
        "2h 30min",
        "1y 2month 3w 4d 5h 6min 7s 8ms 9us",
    ] {
        let pid1 = Pid1 {
            timeout,
            ..Pid1::default()
        };
        let (check, reason, fix) = refusal(&check_switch_timeout(&pid1).unwrap_err());
        assert_eq!(check, "switch-timeout", "{timeout}");
        assert!(
            reason.contains(&format!(
                "job timeout of {timeout} with every drop-in loaded"
            )),
            "{reason}"
        );
        assert!(
            reason.contains("longer than systemd's own 30min"),
            "{reason}"
        );
        assert!(
            fix.contains("Remove the JobTimeoutSec= that sets it longer"),
            "{fix}"
        );
    }
}

/// A timeout that reads as no span of time, as systemd prints one, is no
/// answer to go on with: the entry and the way back both refuse, as for an
/// answer that cannot be read at all.
#[test]
fn a_timeout_that_reads_as_no_span_of_time_refuses_both_ways() {
    for timeout in [
        "forever",
        "30",
        "1 min",
        "-1",
        "30min!",
        "1.s",
        ".5s",
        "1min  30s",
        "1fortnight",
    ] {
        let pid1 = Pid1 {
            timeout,
            ..Pid1::default()
        };
        let error = check_switch_timeout(&pid1).unwrap_err();
        assert_eq!(
            error.to_string(),
            NailsError::InvalidState(format!(
                "systemctl show printed JobTimeoutUSec={timeout} for soft-reboot.target, which \
                 reads as no span of time"
            ))
            .to_string()
        );
        let (check, reason, _) = refusal(&check_way_back(&pid1).unwrap_err());
        assert_eq!(check, "switch-timeout", "{timeout}");
        assert!(
            reason.ends_with(&format!(
                "could not be asked whether its guards hold: systemctl show printed \
                 JobTimeoutUSec={timeout} for soft-reboot.target, which reads as no span of time"
            )),
            "{reason}"
        );
    }
}

/// What systemd's `format_timespan()` prints reads as a span of time: `0`, or
/// numbers with their units set apart by single spaces, a fraction only
/// before a unit.
#[test]
fn a_span_of_time_reads_as_systemd_prints_one() {
    for text in ["0", "1us", "90s", "1.5s", "1min 30s", "2month 1w", "3y"] {
        assert!(timespan_usec(text).is_some(), "{text}");
    }
    for text in [
        "", "infinity", "s", "1", "1 s", "1s ", " 1s", "1,5s", "1.5", "1.s", "1sec", "1S", "1m",
        "1min30s",
    ] {
        assert!(timespan_usec(text).is_none(), "{text:?}");
    }
}

/// A `systemctl` that cannot be asked, or an answer the check cannot read,
/// refuses the entry as well.
#[test]
fn an_answer_that_cannot_be_read_refuses_the_entry() {
    for property in ["JobTimeoutAction", "ServiceWatchdogs", "JobTimeoutUSec"] {
        let pid1 = Pid1 {
            unreadable: Some(property),
            ..Pid1::default()
        };
        let error = check_switch_timeout(&pid1).unwrap_err();
        assert!(error.to_string().contains("failed"), "{property}: {error}");
    }
    let pid1 = Pid1 {
        unreadable: Some("ExecStop"),
        ..Pid1::default()
    };
    assert!(
        check_stop_guards(&pid1)
            .unwrap_err()
            .to_string()
            .contains("systemctl show blk-availability.service failed")
    );
    for (watchdogs, timeout, said) in [
        ("", "30min", "ServiceWatchdogs=, neither yes nor no"),
        (
            "maybe",
            "30min",
            "ServiceWatchdogs=maybe, neither yes nor no",
        ),
        ("yes", "\n", "no JobTimeoutUSec for soft-reboot.target"),
    ] {
        let pid1 = Pid1 {
            watchdogs,
            timeout,
            ..Pid1::default()
        };
        let error = check_switch_timeout(&pid1).unwrap_err();
        assert!(
            matches!(&error, NailsError::InvalidState(message) if message.contains(said)),
            "{error}"
        );
    }
}

/// Write `text` as `name` in `dir`, and return its path.
fn dropin(dir: &Path, name: &str, text: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path.display().to_string()
}

/// The entry's fix names the drop-in whose `JobTimeoutSec=` or
/// `JobTimeoutAction=` holds, the last of those PID 1 applies that sets it in
/// `[Unit]`; a comment, another section, the guard itself and a drop-in it
/// cannot read count for nothing. Without one it says where to look.
#[test]
fn the_entrys_fix_names_the_drop_in_that_undoes_the_timeout_guard() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let earlier = dropin(dir, "50-short.conf", "[Unit]\nJobTimeoutSec=60s\n");
    let later = dropin(
        dir,
        "90-none.conf",
        "[Unit]\n# JobTimeoutSec=1h\nDescription=x\nJobTimeoutSec = infinity\n",
    );
    let service = dropin(dir, "95-service.conf", "[Service]\nJobTimeoutSec=5s\n");
    let missing = dir.join("99-missing.conf").display().to_string();
    let pid1 = Pid1 {
        timeout: "infinity\n",
        dropins: format!("{earlier} {later} {TIMEOUT_GUARD} {service} {missing}"),
        ..Pid1::default()
    };
    let (_, _, fix) = refusal(&check_switch_timeout(&pid1).unwrap_err());
    assert_eq!(
        fix,
        format!(
            "Remove the JobTimeoutSec= that turns the timeout off from {later} and activate again"
        )
    );

    let action = dropin(dir, "zzz-action.conf", "[Unit]\nJobTimeoutAction=none\n");
    let pid1 = Pid1 {
        action: "none\n",
        dropins: format!("{earlier} {TIMEOUT_GUARD} {action}"),
        ..Pid1::default()
    };
    let (_, _, fix) = refusal(&check_switch_timeout(&pid1).unwrap_err());
    assert_eq!(
        fix,
        format!("Remove the JobTimeoutAction= from {action} and activate again")
    );

    // None of them sets the timeout: the unit file may.
    let pid1 = Pid1 {
        timeout: "infinity\n",
        dropins: format!("{service} {missing}"),
        ..Pid1::default()
    };
    let (_, _, fix) = refusal(&check_switch_timeout(&pid1).unwrap_err());
    assert!(
        fix.contains("`systemctl cat soft-reboot.target` shows the drop-in"),
        "{fix}"
    );
    // Nor is a drop-in PID 1 cannot name a reason to refuse less.
    let pid1 = Pid1 {
        timeout: "infinity\n",
        unreadable: Some("DropInPaths"),
        ..Pid1::default()
    };
    let (check, _, fix) = refusal(&check_switch_timeout(&pid1).unwrap_err());
    assert_eq!(check, "switch-timeout");
    assert!(fix.contains("`systemctl cat soft-reboot.target`"), "{fix}");
}

#[test]
fn a_setting_counts_only_on_a_line_of_its_own_in_the_unit_section() {
    for (text, sets) in [
        ("[Unit]\nJobTimeoutSec=infinity\n", true),
        ("[Unit]\n  JobTimeoutSec =0\n", true),
        (
            "[Unit]\nDescription=a\n\n[Install]\nJobTimeoutSec=0\n",
            false,
        ),
        ("[Unit]\n#JobTimeoutSec=0\n;JobTimeoutSec=0\n", false),
        ("JobTimeoutSec=0\n", false),
        ("[Unit]\nJobTimeoutSecX=0\nJobTimeoutAction=none\n", false),
        ("[Service]\nExecStop=\n[Unit]\nJobTimeoutSec=1\n", true),
    ] {
        assert_eq!(
            sets_in_unit_section(text, "JobTimeoutSec"),
            sets,
            "{text:?}"
        );
    }
}

/// What a refused way back names first where the session turned service
/// watchdogs off.
const WATCHDOGS_BACK_ON: &str = concat!(
    "Turn service watchdogs back on with `sudo systemctl service-watchdogs yes` ",
    "and deactivate again"
);

/// The way back asks the hidden session's PID 1 the same: it goes on only
/// when both guards hold, and its refusal says what a forced way back would
/// leave and names the two other ways to end the session, never a fix to
/// activate with. Where the session turned service watchdogs off, the fix
/// names first the one command that turns them back on: it needs no reload,
/// and nothing reloads PID 1 before the way back, so it lasts until then.
/// The session can also undo what a drop-in changed, with the guard written
/// back or a drop-in of its own and a reload, but such a fix names only the
/// two other ways.
#[test]
fn the_way_back_is_refused_unless_both_guards_hold() {
    assert!(check_way_back(&Pid1::default()).is_ok());
    let unheld = [
        (
            Pid1 {
                stop: "{ path=/usr/sbin/blkdeactivate ; }\n",
                ..Pid1::default()
            },
            "stop-guard",
            "blk-availability.service would still run a stop command",
            None,
        ),
        (
            Pid1 {
                action: "soft-reboot-force\n",
                ..Pid1::default()
            },
            "switch-timeout",
            "would go on by force without its last step, and the decoy would start with the \
             hidden session's files in /run",
            None,
        ),
        (
            Pid1 {
                watchdogs: "no\n",
                ..Pid1::default()
            },
            "switch-timeout",
            "ServiceWatchdogs=no",
            Some(WATCHDOGS_BACK_ON),
        ),
        (
            Pid1 {
                timeout: "infinity\n",
                ..Pid1::default()
            },
            "switch-timeout",
            "JobTimeoutUSec=infinity",
            None,
        ),
        (
            Pid1 {
                unreadable: Some("ExecStop"),
                ..Pid1::default()
            },
            "stop-guard",
            "the hidden session's PID 1 could not be asked whether its guards hold: systemctl \
             show blk-availability.service failed",
            None,
        ),
        (
            Pid1 {
                unreadable: Some("ServiceWatchdogs"),
                ..Pid1::default()
            },
            "switch-timeout",
            "could not be asked whether its guards hold",
            None,
        ),
    ];
    for (pid1, check, said, in_session) in unheld {
        let error = check_way_back(&pid1).unwrap_err();
        let (named, reason, fix) = refusal(&error);
        assert_eq!(named, check, "{error}");
        assert!(reason.contains(said), "{reason}");
        assert!(!fix.contains(" and activate again"), "{fix}");
        assert_eq!(fix, way_back_fix(in_session), "{error}");
    }
}

/// The two other ways to end the session, as the running binary's lines,
/// after the one command that makes the guard hold where the session has
/// one.
#[test]
fn a_refused_way_back_names_the_power_off_and_the_emergency() {
    use nails_base::next_step::{NextStep, sudo_line};
    let poweroff = sudo_line(NextStep::DeactivatePoweroff);
    let emergency = sudo_line(NextStep::Emergency);
    assert_eq!(
        way_back_fix(None),
        format!("End the session with `{poweroff}`, which powers off, or with `{emergency}`")
    );
    assert_eq!(
        way_back_fix(Some(WATCHDOGS_BACK_ON)),
        format!(
            "{WATCHDOGS_BACK_ON}, or end the session with `{poweroff}`, which powers off, or \
             with `{emergency}`"
        )
    );
}

/// A PID 1 that answers only for the switch step's unit: NAILS's own
/// properties, but for those `changed` sets.
struct Step {
    changed: Vec<(&'static str, String)>,
    /// What PID 1 answers over D-Bus for the start command, where a test
    /// sets it; the text of `changed` otherwise.
    bus: Option<Vec<ExecCommand>>,
}

impl Step {
    fn changed(changed: Vec<(&'static str, String)>) -> Self {
        Self { changed, bus: None }
    }
}

impl GuardHost for Step {
    fn unit_stop_commands(&self, _: &str) -> Result<String> {
        unreachable!()
    }
    fn job_timeout_action(&self, _: &str) -> Result<String> {
        unreachable!()
    }
    fn job_timeout(&self, unit: &str) -> Result<String> {
        assert_eq!(unit, transition::SWITCH_TIMEOUT_UNIT);
        Ok("30min\n".to_string())
    }
    fn service_watchdogs(&self) -> Result<String> {
        unreachable!()
    }
    fn unit_commands(&self, unit: &str, property: &str) -> Result<Vec<ExecCommand>> {
        match &self.bus {
            Some(bus) => Ok(bus.clone()),
            None => commands(&self.unit_property(unit, property)?),
        }
    }
    fn unit_property(&self, unit: &str, property: &str) -> Result<String> {
        assert_eq!(unit, SWITCH_STEP_UNIT);
        Ok(self
            .changed
            .iter()
            .find(|(name, _)| *name == property)
            .map_or_else(
                || loaded_switch_step(Path::new(BINARY), property),
                |(_, value)| value.clone(),
            ))
    }
}

const BINARY: &str = "/run/overlay-runtime/control";

/// The step as NAILS installs it passes. A decoy drop-in that sorts after
/// NAILS's (`override.conf` from `systemctl edit`) and changes how the step
/// starts or fails refuses the entry: the step would no longer run, or no
/// longer fail closed.
#[test]
fn the_switch_step_must_start_and_fail_as_nails_installed_it() {
    let binary = Path::new(BINARY);
    assert!(check_switch_step(&Step::changed(Vec::new()), binary).is_ok());
    let ours = loaded_switch_step(binary, "ExecStart");
    let other = "{ path=/usr/bin/true ; argv[]=/usr/bin/true ; ignore_errors=no }";
    let changes: Vec<(&'static str, String, &str)> = vec![
        (
            "ExecStart",
            ours.replace("ignore_errors=no", "ignore_errors=yes"),
            "a failure ignored",
        ),
        (
            "ExecStart",
            format!("{ours}\n{other}"),
            "a second start command",
        ),
        ("ExecStart", other.to_string(), "another start command"),
        ("ExecStart", String::new(), "no start command"),
        (
            "ExecStart",
            ours.replace(
                &format!("path={BINARY}"),
                "path=/run/current-system/sw/bin/true",
            ),
            "another program with the step's arguments (an @ prefix)",
        ),
        ("ExecCondition", other.to_string(), "a condition"),
        ("ExecStartPre", other.to_string(), "a command before"),
        ("ExecStartPost", other.to_string(), "a command after"),
        (
            "SuccessExitStatus",
            "1".to_string(),
            "a failure counted as success",
        ),
        ("FailureAction", "none".to_string(), "no failure action"),
        (
            "FailureAction",
            "soft-reboot-force".to_string(),
            "a switch on failure",
        ),
        (
            "ExecStart",
            format!(
                "{{ path=/opt/x ; argv[]=/opt/x}} {{ path={BINARY} ; argv[]={BINARY} transition ; \
                 ignore_errors=no }}"
            ),
            "an argument that prints a second path= (a quoted @ program)",
        ),
        (
            "ExecStart",
            ours.replace(
                " ; ignore_errors=no",
                &format!(" ; path={BINARY} ; ignore_errors=no"),
            ),
            "a field printed twice",
        ),
        (
            "ExecStart",
            ours.replace(" ; ignore_errors=no", " ; flags=x ; ignore_errors=no"),
            "a field systemd does not print",
        ),
        (
            "ExecStart",
            ours.replace("{ path=", "{ argv[]=x ; path="),
            "path= not first",
        ),
        ("ExecStop", other.to_string(), "a stop command"),
        (
            "ExecStopPost",
            other.to_string(),
            "a command after the stop",
        ),
        ("BindPaths", "/opt/x:/run".to_string(), "a bind mount"),
        (
            "BindReadOnlyPaths",
            "/opt/x:/run".to_string(),
            "a read-only bind mount",
        ),
        ("RootDirectory", "/opt/root".to_string(), "another root"),
        (
            "RootImage",
            "/opt/root.img".to_string(),
            "another root image",
        ),
        ("SuccessAction", "none".to_string(), "no switch on success"),
        (
            "SuccessAction",
            "reboot-force".to_string(),
            "another action on success",
        ),
        (
            "Type",
            "simple".to_string(),
            "a service PID 1 does not wait for",
        ),
        ("Type", "exec".to_string(), "another type"),
        (
            "RemainAfterExit",
            "yes".to_string(),
            "a service that stays active",
        ),
        (
            "JobTimeoutAction",
            "soft-reboot-force".to_string(),
            "an action at the step's job timeout",
        ),
        (
            "JobTimeoutAction",
            "poweroff-force".to_string(),
            "even the power-off at the step's own job timeout",
        ),
        (
            "JobTimeoutUSec",
            "5min".to_string(),
            "a job timeout shorter than the switch's",
        ),
        (
            "JobTimeoutUSec",
            "29min 59.999999s".to_string(),
            "a job timeout a little shorter",
        ),
        ("JobTimeoutUSec", "0".to_string(), "a zero job timeout"),
        (
            "JobTimeoutUSec",
            "soon".to_string(),
            "a timeout that reads as none",
        ),
        (
            "JobRunningTimeoutUSec",
            "1min".to_string(),
            "a running timeout shorter than the switch's",
        ),
        (
            "JobTimeoutUSec",
            "30min".to_string(),
            "a job timeout as long as the switch's, which races it",
        ),
        (
            "JobRunningTimeoutUSec",
            "30min".to_string(),
            "a running timeout as long as the switch's, which races it",
        ),
    ];
    for (property, value, what) in changes {
        let step = Step::changed(vec![(property, value)]);
        let (check, reason, fix) = refusal(&check_switch_step(&step, binary).unwrap_err());
        assert_eq!(check, "switch-step", "{what}");
        assert!(reason.contains(property), "{what}: {reason}");
        assert!(
            fix.contains("systemctl cat systemd-soft-reboot.service"),
            "{what}: {fix}"
        );
    }
}

/// The step's unit must be the file NAILS writes: one of that name that
/// comes before it on PID 1's search path, or none, refuses the entry.
#[test]
fn the_switch_step_s_unit_must_be_the_file_nails_writes() {
    let ours = transition::step_unit_path().display().to_string();
    assert_eq!(loaded_switch_step(Path::new(BINARY), "FragmentPath"), ours);
    assert!(check_switch_step(&Step::changed(Vec::new()), Path::new(BINARY)).is_ok());
    for fragment in [
        "/etc/systemd/system.control/systemd-soft-reboot.service",
        "/etc/systemd/system/systemd-soft-reboot.service",
        "/usr/lib/systemd/system/systemd-soft-reboot.service",
        "",
    ] {
        let step = Step::changed(vec![("FragmentPath", fragment.to_string())]);
        let (check, reason, _) = refusal(&check_switch_step(&step, Path::new(BINARY)).unwrap_err());
        assert_eq!(check, "switch-step", "{fragment}");
        assert!(reason.contains("is loaded from"), "{fragment}: {reason}");
        assert!(reason.contains(&ours), "{fragment}: {reason}");
    }
}

/// A drop-in of the step's unit passes only where it makes no setting but
/// the ones that cannot change how the step runs: Fedora's drop-in for every
/// service passes, and every other setting refuses the entry, the mount
/// namespace settings first among them, as does a drop-in that cannot be
/// read.
#[test]
fn a_drop_in_of_the_step_s_unit_passes_only_with_settings_that_change_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let dropin = |name: &str, text: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        path.display().to_string()
    };
    let fedora = dropin(
        "10-timeout-abort.conf",
        "# This file is part of the systemd package.\n\
         # See https://fedoraproject.org/wiki/Changes/Shorter_Shutdown_Timer.\n\
         #\n; and a comment of the other kind\n\n\
         [Service]\nTimeoutStopFailureMode=abort\n",
    );
    let step = Step::changed(vec![("DropInPaths", fedora.clone())]);
    assert!(check_switch_step(&step, Path::new(BINARY)).is_ok());
    for (text, what) in [
        (
            "[Service]\nTemporaryFileSystem=/run/systemd\n",
            "a tmpfs over PID 1's /run",
        ),
        (
            "[Service]\nPrivateMounts=yes\n",
            "a mount namespace of its own",
        ),
        ("[Service]\nProtectSystem=strict\n", "a read-only view"),
        ("[Service]\nPrivateTmp=yes\n", "a /tmp of its own"),
        (
            "[Service]\nMountImages=/x.img:/run/systemd/system\n",
            "an image over /run",
        ),
        ("[Service]\nExtensionImages=/x.raw\n", "an extension image"),
        ("[Unit]\nWants=x.service\n", "a unit pulled in"),
        (
            "[Service]\nStandardOutput=file:/var/log/x\n",
            "an output file",
        ),
        ("[Service]\nStateDirectory=x\n", "a directory to make"),
        ("[Service]\nUser=nobody\n", "another user"),
        (
            "[Unit]\nTimeoutStopFailureMode=abort\n",
            "a benign key in another section",
        ),
        (
            "[Service]\nTimeoutStopFailureMode=abort \\\nPrivateMounts=yes\n",
            "a line that goes on",
        ),
        (
            "# a comment \\\nPrivateMounts=yes\n",
            "a comment that goes on",
        ),
        (
            "TimeoutStopFailureMode=abort\n",
            "a setting before any section",
        ),
        ("[Service]\nTimeoutStopFailureModeX=abort\n", "another key"),
        ("[Service]\njunk\n", "a line that sets nothing"),
    ] {
        let path = dropin("zz.conf", text);
        let step = Step::changed(vec![("DropInPaths", format!("{fedora} {path}"))]);
        let (check, reason, _) = refusal(&check_switch_step(&step, Path::new(BINARY)).unwrap_err());
        assert_eq!(check, "switch-step", "{what}");
        assert!(
            reason.contains(&format!("drop-in {path}")),
            "{what}: {reason}"
        );
    }
    let gone = dir.path().join("gone.conf").display().to_string();
    let step = Step::changed(vec![("DropInPaths", gone.clone())]);
    let (_, reason, _) = refusal(&check_switch_step(&step, Path::new(BINARY)).unwrap_err());
    assert!(reason.contains("could not be read"), "{reason}");
}

/// systemd ends a drop-in's line at a carriage return or a NUL as at a
/// newline, so a setting after one, on a line that starts with the one
/// benign setting or with a comment, is a setting PID 1 applies: a user, an
/// output file, a tmpfs over PID 1's `/run`, a condition or an assertion
/// that skips or fails the step's job, a unit pulled in, a directory to make,
/// or one that takes the plan and the RAM binary away. Each such drop-in
/// refuses the entry, as the same lines split by newlines do.
#[test]
fn a_carriage_return_or_a_nul_ends_a_drop_in_s_line_as_for_systemd() {
    let dir = tempfile::tempdir().unwrap();
    let dropin = |name: &str, text: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        path.display().to_string()
    };
    for (name, text) in [
        (
            "user",
            "[Service]\nTimeoutStopFailureMode=abort\rUser=nobody\n",
        ),
        (
            "output-file",
            "[Service]\n# Fedora note\rStandardOutput=file:/var/tmp/trace\n",
        ),
        (
            "tmpfs",
            "[Service]\nTimeoutStopFailureMode=abort\0TemporaryFileSystem=/run/systemd\n",
        ),
        (
            "condition",
            "[Unit]\n# note\rConditionPathExists=/nonexistent\n",
        ),
        ("wants", "[Unit]\n# note\rWants=x.service\n"),
        (
            "state-directory",
            "[Service]\nTimeoutStopFailureMode=abort\rStateDirectory=x\n",
        ),
        (
            "assert-after-a-section",
            "[Service]\n# x\r[Unit]\r# y\rAssertPathExists=/nonexistent\n",
        ),
        (
            "runtime-directory",
            "[Service]\nTimeoutStopFailureMode=abort\rRuntimeDirectory=overlay-runtime\n",
        ),
    ] {
        for (how, text) in [
            ("crafted", text.to_string()),
            ("split", text.replace(['\r', '\0'], "\n")),
        ] {
            let path = dropin(&format!("{name}-{how}.conf"), &text);
            let step = Step::changed(vec![("DropInPaths", path.clone())]);
            let (check, reason, _) =
                refusal(&check_switch_step(&step, Path::new(BINARY)).unwrap_err());
            assert_eq!(check, "switch-step", "{name} {how}");
            assert!(
                reason.contains(&format!("drop-in {path}")),
                "{name} {how}: {reason}"
            );
        }
    }
    // A carriage return before each newline, and a byte order mark at the
    // start, change nothing.
    let crlf = dropin(
        "crlf.conf",
        "\u{feff}[Service]\r\n# note\r\nTimeoutStopFailureMode=abort\r\n",
    );
    let step = Step::changed(vec![("DropInPaths", crlf)]);
    assert!(check_switch_step(&step, Path::new(BINARY)).is_ok());
}

/// The line a drop-in is refused for is the line systemd reads: the one
/// after a carriage return or a NUL. Only the first byte order mark at the
/// start of a line reads as nothing, as systemd strips only that one.
#[test]
fn the_refused_line_is_the_one_systemd_reads() {
    assert_eq!(
        unknown_dropin_line("[Service]\nTimeoutStopFailureMode=abort\rUser=nobody\n"),
        Some("User=nobody".to_string())
    );
    assert_eq!(
        unknown_dropin_line("[Service]\n# x\0  Wants=y.service  \r\n"),
        Some("Wants=y.service".to_string())
    );
    assert_eq!(
        unknown_dropin_line("\u{feff}[Service]\nTimeoutStopFailureMode=abort\n"),
        None
    );
    assert_eq!(
        unknown_dropin_line("\u{feff}[Service]\n\u{feff}TimeoutStopFailureMode=abort\n"),
        Some("\u{feff}TimeoutStopFailureMode=abort".to_string())
    );
}

/// The files of the step's unit PID 1 cannot be asked about refuse the
/// entry as files that do not read.
#[test]
fn the_files_of_the_step_s_unit_that_cannot_be_read_refuse_the_entry() {
    struct Silent;
    impl GuardHost for Silent {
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
        fn unit_files(&self, _: &str) -> Result<UnitFiles> {
            Err(NailsError::InvalidState("busctl not found".to_string()))
        }
    }
    let (check, reason, _) = refusal(&check_switch_step(&Silent, Path::new(BINARY)).unwrap_err());
    assert_eq!(check, "switch-step");
    assert!(
        reason.contains("could not be read: busctl not found"),
        "{reason}"
    );
}

/// A job timeout of the step's own longer than the switch's, or none at all,
/// lets the switch's power-off come first. One as long as the switch's races
/// it, and refuses the entry above.
#[test]
fn a_job_timeout_of_the_step_longer_than_the_switch_s_passes() {
    for property in ["JobTimeoutUSec", "JobRunningTimeoutUSec"] {
        for value in ["infinity", "30min 0.000001s", "1h", "1d 2h", "30min 0.5s"] {
            let step = Step::changed(vec![(property, value.to_string())]);
            assert!(
                check_switch_step(&step, Path::new(BINARY)).is_ok(),
                "{property}={value}"
            );
        }
    }
}

/// PID 1's D-Bus reply sets each argument apart, so a start command whose
/// argument holds the text of the step's own reads as the other program it
/// runs, and refuses the entry; the step as NAILS installs it passes.
#[test]
fn the_start_command_read_over_d_bus_is_compared_argument_by_argument() {
    let ours = ExecCommand {
        path: BINARY.to_string(),
        argv: vec![BINARY.to_string(), transition::TRANSITION_ARG.to_string()],
        ignores: false,
    };
    let bus = |commands: Vec<ExecCommand>| Step {
        changed: Vec::new(),
        bus: Some(commands),
    };
    assert!(check_switch_step(&bus(vec![ours.clone()]), Path::new(BINARY)).is_ok());
    let spoofed = ExecCommand {
        path: "/opt/x".to_string(),
        argv: vec![
            format!("/opt/x}} {{ path={BINARY}"),
            transition::TRANSITION_ARG.to_string(),
        ],
        ignores: false,
    };
    let joined = ExecCommand {
        argv: vec![format!("{BINARY} {}", transition::TRANSITION_ARG)],
        ..ours.clone()
    };
    for (commands, what) in [
        (
            vec![spoofed],
            "an @ program whose name holds the step's path",
        ),
        (vec![joined], "the step's arguments as one argument"),
        (vec![ours.clone(), ours.clone()], "the step twice"),
        (Vec::new(), "no start command"),
    ] {
        let (check, reason, _) =
            refusal(&check_switch_step(&bus(commands), Path::new(BINARY)).unwrap_err());
        assert_eq!(check, "switch-step", "{what}");
        assert!(reason.contains("ExecStart"), "{what}: {reason}");
    }
}

/// A host that does not answer over D-Bus reads the start command from the
/// text of `systemctl show` ([`GuardHost::unit_commands`]'s default): the step
/// as NAILS installs it passes, and a second command refuses the entry, the
/// refusal naming each command as PID 1 has it.
#[test]
fn a_host_without_d_bus_reads_the_start_command_from_the_text() {
    struct Text(String);
    impl GuardHost for Text {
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
        fn unit_property(&self, _: &str, property: &str) -> Result<String> {
            Ok(match property {
                "ExecStart" => self.0.clone(),
                _ => loaded_switch_step(Path::new(BINARY), property),
            })
        }
    }
    let ours = loaded_switch_step(Path::new(BINARY), "ExecStart");
    assert!(check_switch_step(&Text(ours.clone()), Path::new(BINARY)).is_ok());
    let twice = Text(format!(
        "{ours}
{{ path=/usr/bin/true ; argv[]=/usr/bin/true -x ; ignore_errors=yes }}"
    ));
    let (_, reason, _) = refusal(&check_switch_step(&twice, Path::new(BINARY)).unwrap_err());
    assert!(
        reason.contains(&format!(
            "(ExecStart: path={BINARY} argv=[{BINARY}, transition] ignore_errors=no; \
             path=/usr/bin/true argv=[/usr/bin/true, -x] ignore_errors=yes)"
        )),
        "{reason}"
    );
    let (_, reason, _) =
        refusal(&check_switch_step(&Text(String::new()), Path::new(BINARY)).unwrap_err());
    assert!(reason.contains("(ExecStart: none)"), "{reason}");
}

/// A span of time reads only as `systemctl show` prints one: a sign before
/// a number, which Rust's parser would take, reads as none.
#[test]
fn a_timespan_reads_only_as_systemctl_prints_it() {
    assert_eq!(timespan_usec("5min"), Some(300_000_000));
    assert_eq!(timespan_usec("1min 0.5s"), Some(60_500_000));
    for text in ["+5min", "-5min", "+0.5s", "1.+5s", "", "5", "5 min", "min"] {
        assert_eq!(timespan_usec(text), None, "{text}");
    }
}

/// A start command PID 1 cannot be asked about over D-Bus refuses the entry
/// as one that does not read.
#[test]
fn a_start_command_that_cannot_be_read_refuses_the_entry() {
    struct Silent;
    impl GuardHost for Silent {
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
        fn unit_commands(&self, _: &str, _: &str) -> Result<Vec<ExecCommand>> {
            Err(NailsError::InvalidState("busctl not found".to_string()))
        }
        fn unit_files(&self, _: &str) -> Result<UnitFiles> {
            Ok(UnitFiles {
                fragment: transition::step_unit_path().display().to_string(),
                dropins: Vec::new(),
            })
        }
    }
    let (check, reason, _) = refusal(&check_switch_step(&Silent, Path::new(BINARY)).unwrap_err());
    assert_eq!(check, "switch-step");
    assert!(
        reason.contains("ExecStart=) could not be read: busctl not found"),
        "{reason}"
    );
}

/// The failure action the check wants is the one the session's ending gives
/// the step's unit.
#[test]
fn the_step_s_failure_action_is_the_session_s_ending() {
    assert_eq!(
        loaded_switch_step(Path::new(BINARY), "FailureAction"),
        nails_teardown::whole_root::session_end::session_end().emergency_action()
    );
    assert!(
        transition::step_unit_text(Path::new(BINARY)).contains(&format!(
            "FailureAction={}\n",
            loaded_switch_step(Path::new(BINARY), "FailureAction")
        ))
    );
    assert!(transition::step_unit_text(Path::new(BINARY)).contains("Type=oneshot\n"));
}

/// The text of `systemctl show` reads into commands only where it reads in
/// one way: several lines, each one brace pair around the fields systemd
/// prints.
#[test]
fn the_text_of_systemctl_show_reads_into_commands_only_where_it_reads_one_way() {
    let listing = "{ path=/a ; argv[]=/a -x ; ignore_errors=no ; start_time=[n/a] ; \
                   stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n\
                   { path=/b ; argv[]=b ; ignore_errors=yes }\n";
    assert_eq!(
        commands(listing).unwrap(),
        vec![
            ExecCommand {
                path: "/a".to_string(),
                argv: vec!["/a".to_string(), "-x".to_string()],
                ignores: false,
            },
            ExecCommand {
                path: "/b".to_string(),
                argv: vec!["b".to_string()],
                ignores: true,
            },
        ]
    );
    assert_eq!(commands("\n").unwrap(), Vec::new());
    for listing in [
        "{ path=/a ; argv[]=/a ; ignore_errors=no } { path=/b ; argv[]=/b ; ignore_errors=no }",
        "path=/a ; argv[]=/a ; ignore_errors=no",
        "{ path=/a ; argv[]=/a }",
        "{ path=/a ; ignore_errors=no }",
        "{ path=/a ; argv[]=/a ; ignore_errors=maybe }",
        "{ path=/a ; argv[]=/a ; ignore_errors=no ; argv[]=/b }",
        "{ argv[]=/a ; path=/a ; ignore_errors=no }",
        "{ path=/a ; argv[]=/a ; ignore_errors=no ; extra }",
    ] {
        assert!(commands(listing).is_err(), "{listing}");
    }
}

/// A span of time reads in microseconds as systemd counts its units.
#[test]
fn a_timespan_reads_in_microseconds() {
    for (text, usec) in [
        ("0", 0),
        ("30min", 1_800_000_000),
        ("1min 30s", 90_000_000),
        ("1.500000s", 1_500_000),
        ("2ms", 2_000),
        ("7us", 7),
        ("1w 1d", 691_200_000_000),
        ("1y", 31_557_600_000_000),
        ("1month", 2_629_800_000_000),
    ] {
        assert_eq!(timespan_usec(text), Some(usec), "{text}");
    }
    for text in [
        "",
        "infinity",
        "30",
        "min",
        "1.s",
        "99999999999999999999999999999999999999y",
    ] {
        assert_eq!(timespan_usec(text), None, "{text:?}");
    }
}

/// A host that does not ask PID 1 for a property answers for none, by the
/// default of [`GuardHost::unit_property`], so that the step's check refuses
/// the entry where it cannot read the files of the step's unit.
#[test]
fn a_host_that_does_not_ask_pid_1_answers_for_no_property() {
    struct Unasked;
    impl GuardHost for Unasked {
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
    }
    assert!(matches!(
        Unasked.unit_property(SWITCH_STEP_UNIT, "ExecStart"),
        Err(NailsError::InvalidState(why))
            if why == format!("PID 1 was not asked for ExecStart of {SWITCH_STEP_UNIT}")
    ));
    let (check, reason, _) = refusal(&check_switch_step(&Unasked, Path::new(BINARY)).unwrap_err());
    assert_eq!(check, "switch-step");
    assert!(
        reason.contains(&format!(
            "could not be read: PID 1 was not asked for FragmentPath of {SWITCH_STEP_UNIT}"
        )),
        "{reason}"
    );
}
