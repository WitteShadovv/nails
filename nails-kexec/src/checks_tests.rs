// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::tests_child::{child, is_child, tool};

fn clean() -> Facts {
    Facts {
        load_disabled: "0\n".into(),
        loaded: "0\n".into(),
        crash_loaded: Some("0\n".into()),
        limit_reboot: Some("-1\n".into()),
        cmdline: "init=/x quiet\n".into(),
        ..Facts::default()
    }
}

fn ids(facts: &Facts) -> Vec<&'static str> {
    judge(facts).iter().map(|refusal| refusal.id).collect()
}

#[test]
fn a_clean_system_passes_every_kexec_fact() {
    assert!(ids(&clean()).is_empty());
    let older = Facts { crash_loaded: None, limit_reboot: None, ..clean() };
    assert!(ids(&older).is_empty(), "a kernel without the files has neither");
}

#[test]
fn each_kexec_fact_refuses_with_its_own_id() {
    let rows: [(Facts, &str); 6] = [
        (Facts { load_disabled: "1".into(), ..clean() }, "kexec-disabled"),
        (Facts { loaded: "1".into(), ..clean() }, "kexec-loaded"),
        (Facts { crash_loaded: Some("1".into()), ..clean() }, "crash-kernel"),
        (Facts { limit_reboot: Some("2".into()), ..clean() }, "kexec-limit"),
        (Facts { default_kexec: Some("LOAD_KEXEC=\"true\"\n".into()), ..clean() }, "load-kexec"),
        (Facts { cmdline: "quiet systemd.watchdog_sec=30".into(), ..clean() }, "watchdog"),
    ];
    for (facts, id) in rows {
        assert_eq!(ids(&facts), [id]);
    }
    let unreadable = Facts { load_disabled: String::new(), ..clean() };
    assert_eq!(ids(&unreadable), ["kexec-disabled"], "anything but 0 refuses");
}

#[test]
fn the_loaded_refusal_names_the_cancel() {
    let refused = judge(&Facts { loaded: "1".into(), ..clean() });
    assert!(refused.iter().any(|r| r.text.contains("activate --cancel")));
}

#[test]
fn the_disabled_refusal_names_its_source() {
    let facts = Facts {
        load_disabled: "1".into(),
        disabled_by: Some("/etc/sysctl.d/k.conf".into()),
        ..clean()
    };
    assert!(judge(&facts).iter().any(|r| r.text.contains("set by /etc/sysctl.d/k.conf")));
    let files = [
        (PathBuf::from("/etc/sysctl.d/a.conf"), "vm.swappiness=1\n".to_string()),
        (PathBuf::from("/etc/sysctl.d/b.conf"), "kernel.kexec_load_disabled = 1\n".to_string()),
    ];
    assert_eq!(disabled_source("quiet", &files).as_deref(), Some("/etc/sysctl.d/b.conf"));
    let line = "quiet sysctl.kernel.kexec_load_disabled=1";
    assert_eq!(disabled_source(line, &files).as_deref(), Some("the kernel command line"));
    assert_eq!(disabled_source("quiet", &[]), None);
}

#[test]
fn the_kexec_watchdog_refuses_unless_the_last_setting_is_off() {
    let conf = |texts: &[&str]| Facts {
        system_conf: texts.iter().map(|t| t.to_string()).collect(),
        ..clean()
    };
    assert_eq!(ids(&conf(&["[Manager]\nKExecWatchdogSec=10min\n"])), ["watchdog"]);
    assert_eq!(
        ids(&conf(&["KExecWatchdogSec=10min\n", "KExecWatchdogSec=off\n"])),
        Vec::<&str>::new()
    );
    assert_eq!(ids(&conf(&["KExecWatchdogSec=0\n", "KExecWatchdogSec=default\n"])), ["watchdog"]);
    assert_eq!(
        ids(&conf(&["#KExecWatchdogSec=10min\n", "RuntimeWatchdogSec=30s\n"])),
        Vec::<&str>::new()
    );
    let off_word = Facts { cmdline: "systemd.watchdog_sec=off".into(), ..clean() };
    assert!(ids(&off_word).is_empty());
}

#[test]
fn load_kexec_refuses_only_when_true() {
    for (text, refused) in
        [("LOAD_KEXEC=false\n", false), ("LOAD_KEXEC=true\n", true), ("# LOAD_KEXEC=true\n", false)]
    {
        let facts = Facts { default_kexec: Some(text.into()), ..clean() };
        assert_eq!(ids(&facts) == ["load-kexec"], refused, "{text}");
    }
}

#[test]
fn the_registry_runs_the_kept_checks_in_their_pinned_order() {
    let registry = registry(Path::new("/mnt/volume"), true, None);
    assert_eq!(registry.names(), KEPT);
    assert!(!KEPT.contains(&BEFORE_COPY));
    assert!(!KEPT.contains(&"pending-offline-update"));
}

#[test]
fn a_failed_check_refuses_and_a_warning_does_not() {
    let results = [
        ("swap".to_string(), CheckResult::Pass("ok".into())),
        ("tools".to_string(), CheckResult::Warn("w".into())),
    ];
    assert_eq!(report(&results), Ok(()));
    let failed = [
        ("swap".to_string(), CheckResult::fail("no")),
        ("tools".to_string(), CheckResult::fail("no")),
    ];
    let refusal = report(&failed).expect_err("refused");
    assert_eq!((refusal.id, refusal.text.as_str()), ("kept-check", "refused by swap, tools"));
}

#[test]
fn a_warning_and_a_refusal_are_shown_and_a_pass_is_not() {
    let output = child("checks::tests::child_reports", "");
    assert!(output.status.success(), "{output:?}");
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("tools: warning: two tools are old\n"), "{said}");
    assert!(said.contains("swap: refused: on a disk\nturn it off\n"), "{said}");
    assert!(!said.contains("fine"), "{said}");
}

#[test]
#[ignore = "a_warning_and_a_refusal_are_shown_and_a_pass_is_not runs it in a child"]
fn child_reports() {
    if is_child() {
        let results = [
            ("locate".to_string(), CheckResult::Pass("fine".into())),
            ("tools".to_string(), CheckResult::Warn("two tools are old".into())),
            ("swap".to_string(), CheckResult::fail_with("on a disk", "turn it off")),
        ];
        assert_eq!(report(&results).expect_err("refused").id, "kept-check");
    }
}

/// The blockers check with a busctl that answers `reply`.
fn blockers_with(reply: &str) -> CheckResult {
    let dir = tempfile::tempdir().expect("a directory");
    let busctl = tool(dir.path(), "busctl", &format!("printf '%s\\n' '{reply}'"));
    PreFlightCheck::<RealFilesystem>::run(&Blockers(Some(busctl)), &RealFilesystem)
        .expect("the check ran")
}

#[test]
fn a_program_that_blocks_a_shutdown_fails_the_check() {
    let none = r#"{"type":"a(ssssuu)","data":[[]]}"#;
    assert!(blockers_with(none).is_pass());
    let apt = r#"{"type":"a(ssssuu)","data":[[["shutdown","apt","Upgrading","block",0,900]]]}"#;
    let blocked = blockers_with(apt);
    assert!(blocked.is_fail());
    assert!(blocked.message().contains("apt"), "{}", blocked.message());
    let unanswered = PreFlightCheck::<RealFilesystem>::run(&Blockers(None), &RealFilesystem);
    assert!(unanswered.expect("the check ran").is_fail(), "no busctl");
}

#[test]
fn a_unit_is_active_unless_systemctl_says_it_is_not() {
    let dir = tempfile::tempdir().expect("a directory");
    let systemctl = tool(dir.path(), "systemctl", "[ \"$3\" = running.service ]");
    assert!(active(&systemctl, "running.service"));
    assert!(!active(&systemctl, "stopped.service"));
}
