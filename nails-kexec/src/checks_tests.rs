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
        pid_ns: FIRST_PID_NS.into(),
        power_off_units: Some("loaded\n\nloaded\n".into()),
        watchdogs: Some(Vec::new()),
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
    let rows: [(Facts, &str); 10] = [
        (Facts { load_disabled: "1".into(), ..clean() }, "kexec-disabled"),
        (Facts { loaded: "1".into(), ..clean() }, "kexec-loaded"),
        (Facts { crash_loaded: Some("1".into()), ..clean() }, "crash-kernel"),
        (Facts { limit_reboot: Some("2".into()), ..clean() }, "kexec-limit"),
        (Facts { default_kexec: Some("LOAD_KEXEC=\"true\"\n".into()), ..clean() }, "load-kexec"),
        (Facts { cmdline: "quiet systemd.watchdog_sec=30".into(), ..clean() }, "watchdog"),
        (Facts { power_off_units: Some("masked\n\nloaded\n".into()), ..clean() }, "kexec-target"),
        (
            Facts { power_off_units: Some("loaded\n\nnot-found\n".into()), ..clean() },
            "kexec-target",
        ),
        (Facts { power_off_units: None, ..clean() }, "kexec-target"),
        (Facts { pid_ns: "pid:[4026532201]".into(), ..clean() }, "pid-namespace"),
    ];
    for (facts, id) in rows {
        assert_eq!(ids(&facts), [id]);
    }
    let unreadable = Facts { load_disabled: String::new(), ..clean() };
    assert_eq!(ids(&unreadable), ["kexec-disabled"], "anything but 0 refuses");
}

#[test]
fn the_loaded_refusal_names_the_cancel_and_its_power_off() {
    let refused = judge(&Facts { loaded: "1".into(), ..clean() });
    let said = |words: &str| refused.iter().any(|r| r.text.contains(words));
    assert!(said("`activate --cancel` unloads it and powers this computer off"));
}

/// Only two lines that both say `loaded` pass: one unit's answer alone, a
/// third line, or any other state refuses. The process namespace must be the
/// first one, read as the link's text.
#[test]
fn both_units_of_a_kexec_restart_must_be_loaded() {
    for (text, passes) in [
        ("loaded\n\nloaded\n", true),
        ("loaded\nloaded", true),
        ("  loaded \n\n loaded\n", true),
        ("loaded\n", false),
        ("", false),
        ("loaded\n\nloaded\n\nloaded\n", false),
        ("loaded\n\nmasked\n", false),
        ("bad-setting\n\nloaded\n", false),
        ("error\n\nloaded\n", false),
    ] {
        let facts = Facts { power_off_units: Some(text.into()), ..clean() };
        assert_eq!(ids(&facts).is_empty(), passes, "{text:?}");
    }
    let namespaced = Facts { pid_ns: String::new(), ..clean() };
    assert_eq!(ids(&namespaced), ["pid-namespace"], "an unread link refuses");
    let spaced = Facts { pid_ns: format!("{FIRST_PID_NS}\n"), ..clean() };
    assert!(ids(&spaced).is_empty());
    assert_eq!(FIRST_PID_NS, "pid:[4026531836]", "the kernel's PROC_PID_INIT_INO");
}

/// A fake `systemctl` that notes its arguments in `dir/calls` and answers
/// `held` for the units systemd holds and `files` for the unit files.
fn units(dir: &Path, held: &str, files: &str) -> PathBuf {
    let calls = dir.join("calls");
    let body = format!(
        "echo \"$*\" >> '{}'\ncase \"$1\" in\nlist-units) printf '{held}' ;;\n\
         --root=/) printf '{files}' ;;\n*) exit 2 ;;\nesac",
        calls.display()
    );
    tool(dir, "systemctl", &body)
}

/// The two units of a power-off: what systemd holds of them and their
/// files must both do, and systemd is asked for nothing it has to read.
#[test]
fn the_load_states_come_from_memory_and_the_unit_files() {
    let dir = tempfile::tempdir().expect("a directory");
    let files = "poweroff.target disabled enabled\\nsystemd-poweroff.service static -\\n";
    let states = |held: &str, files: &str| power_off_units(Some(&units(dir.path(), held, files)));
    let idle = "a.service loaded active running A\\n";
    assert_eq!(states(idle, files).as_deref(), Some("loaded\nloaded\n"), "neither held");
    let asked = std::fs::read_to_string(dir.path().join("calls")).expect("the calls");
    assert!(asked.starts_with("list-units --all --plain --no-legend --no-pager --full\n"));
    assert!(asked.lines().skip(1).all(|call| call.starts_with("--root=/ list-unit-files ")));
    let held = "poweroff.target masked inactive dead\\n";
    assert_eq!(states(held, files).as_deref(), Some("masked\nloaded\n"), "masked in memory");
    let held = "poweroff.target loaded inactive dead\\n";
    let masked = "poweroff.target masked enabled\\nsystemd-poweroff.service bad -\\n";
    assert_eq!(states(held, masked).as_deref(), Some("masked\nbad\n"), "masked since");
    let one = "systemd-poweroff.service static -\\n";
    assert_eq!(states(idle, one).as_deref(), Some("not-found\nloaded\n"));
    assert_eq!(states(idle, ""), None, "a list without either is no answer");
    let failing = tool(dir.path(), "failing", "exit 1");
    assert_eq!(power_off_units(Some(&failing)), None, "a systemctl that failed");
    assert_eq!(power_off_units(None), None, "no systemctl");
}

#[test]
fn a_unit_file_has_its_state_or_none() {
    let dir = tempfile::tempdir().expect("a directory");
    let known = "poweroff.target static -\\n";
    let state = |files: &str| file_state(&units(dir.path(), "", files), "x.service");
    assert_eq!(state(&format!("{known}x.service enabled disabled\\n")).as_deref(), Some("enabled"));
    assert_eq!(state(known).as_deref(), Some(""), "no such unit");
    assert_eq!(state("x.service disabled -\\n"), None, "not a whole answer");
}

#[test]
fn a_unit_is_active_unless_systemd_says_otherwise() {
    let dir = tempfile::tempdir().expect("a directory");
    let is = |held: &str| active(&units(dir.path(), held, ""), "x.service");
    let line = |state: &str| format!("a.mount loaded active x A\\nx.service loaded {state} y X\\n");
    for (state, runs) in [
        ("active", true),
        ("reloading", true),
        ("activating", true),
        ("deactivating", true),
        ("inactive", false),
        ("failed", false),
    ] {
        assert_eq!(is(&line(state)), runs, "{state}");
    }
    assert!(!is("a.mount loaded active x A\\n"), "a unit systemd does not hold");
    assert!(is(""), "an empty list is no answer");
    assert!(active(&tool(dir.path(), "failing", "exit 1"), "x.service"));
}

#[test]
fn the_innermost_unit_is_the_last_unit_name_of_the_unified_line() {
    for (cgroup, unit) in [
        ("0::/user.slice/user-0.slice/session-3.scope\n", Some("session-3.scope")),
        (
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/kitty-79463-0.scope\n",
            Some("kitty-79463-0.scope"),
        ),
        ("0::/system.slice/run-u37.service\n", Some("run-u37.service")),
        ("0::/system.slice/run-r6f2.scope\n", Some("run-r6f2.scope")),
        // A group below a unit that is no unit: the unit above it.
        ("0::/system.slice/docker.service/payload\n", Some("docker.service")),
        ("0::/user.slice/user-0.slice/session-c1.scope/sub\n", Some("session-c1.scope")),
        // Each of the other kinds of unit.
        ("0::/user.slice\n", Some("user.slice")),
        ("0::/system.slice/x.socket\n", Some("x.socket")),
        ("0::/system.slice/x.mount\n", Some("x.mount")),
        ("0::/system.slice/x.swap\n", Some("x.swap")),
        ("0::/system.slice/x.automount\n", Some("x.automount")),
        ("0::/x.target\n", Some("x.target")),
        ("0::/x.timer\n", Some("x.timer")),
        ("0::/x.path\n", Some("x.path")),
        ("0::/x.device\n", Some("x.device")),
        // At the root, or with no unified line.
        ("0::/\n", None),
        ("0::/payload/sub\n", None),
        ("1:name=systemd:/user.slice/user-0.slice/session-3.scope\n", None),
        ("", None),
        // The unified line among others.
        ("1:cpu:/x.service\n0::/init.scope\n", Some("init.scope")),
    ] {
        assert_eq!(innermost_unit(cgroup), unit, "{cgroup:?}");
    }
    assert_eq!(session_of("session-3.scope"), Some("3"));
    assert_eq!(session_of("session-c1.scope"), Some("c1"));
    for other in ["session-.scope", "run-r6f2.scope", "session-3.service", "user-session-3.scope"] {
        assert_eq!(session_of(other), None, "{other}");
    }
}

fn login(user: &str, user_processes: bool) -> Login {
    let kill = Kill { user_processes, only: Vec::new(), exclude: vec!["root".into()] };
    Login { user: user.into(), kill, systemd: Some(257) }
}

/// With `KillUserProcesses=yes` and nobody excluded, root's login is refused
/// unless systemd is known to be one that lets root be all the same.
#[test]
fn a_root_login_nobody_excludes_is_refused_unless_systemd_is_known_to_be_older() {
    let scope = "0::/user.slice/user-0.slice/session-3.scope\n";
    for (systemd, refused) in
        [(Some(254), false), (Some(258), false), (Some(259), true), (Some(262), true), (None, true)]
    {
        let kill = Kill { user_processes: true, ..Kill::default() };
        let login = Login { user: "root".into(), kill, systemd };
        assert_eq!(judge_unit(scope, Some(&login)).is_some(), refused, "{systemd:?}");
    }
}

/// The entry runs only in a scope, and in a login's scope only when logind
/// lets that login's programs be: each row with the first words of its
/// refusal, or none. Every refusal names the way out that works anywhere.
#[test]
fn the_entry_runs_only_in_a_scope_that_outlives_the_shell() {
    let root = "0::/user.slice/user-0.slice/session-3.scope\n";
    let ada = "0::/user.slice/user-1000.slice/session-7.scope\n";
    let window = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/vte-spawn-1.scope\n";
    let rows: [(&str, Option<Login>, Option<&str>); 12] = [
        // A login session's scope (a console, ssh, machinectl shell, run0 with
        // pam_systemd and no --slice) with the settings every distribution
        // ships.
        (root, Some(login("root", false)), None),
        (ada, Some(login("ada", false)), None),
        // KillUserProcesses=yes: root's login is let be, another user's is not.
        (root, Some(login("root", true)), None),
        (ada, Some(login("ada", true)), Some("logind ends the programs of a login of ada")),
        // A login's scope, and logind did not answer.
        (root, None, Some("logind does not say")),
        // A terminal window's scope and a scope of its own are no login's:
        // logind is not asked, and its answer does not count.
        (window, None, None),
        (window, Some(login("ada", true)), None),
        ("0::/system.slice/run-r6f2.scope\n", None, None),
        // A service: systemd-run -t, run0 where it opens no login session (no
        // pam_systemd, or --slice), a getty with no logind session, a terminal
        // in a compositor's service.
        ("0::/system.slice/run-u37.service\n", None, Some("this program runs in run-u37.service")),
        (
            "0::/user.slice/user-1000.slice/user@1000.service/session.slice/wm.service\n",
            Some(login("ada", false)),
            Some("this program runs in wm.service"),
        ),
        // No unit to tell.
        ("0::/\n", None, Some("cannot tell which systemd unit")),
        ("", Some(login("root", false)), Some("cannot tell which systemd unit")),
    ];
    for (cgroup, login, refused) in rows {
        let judged = judge_unit(cgroup, login.as_ref());
        match (&judged, refused) {
            (None, None) => {}
            (Some(refusal), Some(words)) => {
                assert_eq!(refusal.id, "unit", "{cgroup:?}");
                assert!(refusal.text.starts_with(words), "{cgroup:?}: {}", refusal.text);
                assert!(refusal.text.contains("systemd-run --scope"), "{}", refusal.text);
            }
            _ => panic!("{cgroup:?} {login:?}: {judged:?}"),
        }
    }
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
    for line in ["KExecWatchdogSec=10min", "  KExecWatchdogSec = 10min", "KExecWatchdogSec\t=10min"]
    {
        assert_eq!(ids(&conf(&[&format!("[Manager]\n{line}\n")])), ["watchdog"], "{line:?}");
    }
    assert_eq!(ids(&conf(&["KExecWatchdogSec = off\n"])), Vec::<&str>::new());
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
    let root = Path::new("/mnt/volume");
    assert_eq!(registry(root, true, None).names(), KEPT);
    let others: Vec<&str> = KEPT.into_iter().filter(|name| *name != ON_A_LAYER).collect();
    assert_eq!(registry(root, false, None).names(), others);
    assert!(!KEPT.contains(&BEFORE_COPY));
    assert!(!KEPT.contains(&"pending-offline-update"));
}

/// The guide says that no check has an override: each that knows one is made
/// without it.
#[test]
fn no_kept_check_gets_an_override() {
    let source = include_str!("checks.rs");
    assert!(!source.contains(".allowing"));
    assert!(source.contains("DecoyPersistenceCheck::new(false, layered)"));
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
    assert!(said.contains("swap: refused: on a disk\n  fix: turn it off\n"), "{said}");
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
    let unasked = PreFlightCheck::<RealFilesystem>::run(&Blockers(None), &RealFilesystem)
        .expect("the check ran");
    assert!(unasked.is_fail() && unasked.message().contains("busctl was not found"));
    assert!(!unasked.message().contains(SILENT), "nothing was asked");
    let silent = blockers_with("no answer");
    assert!(silent.is_fail() && silent.message().contains(SILENT), "{}", silent.message());
    assert!(silent.remediation().is_some_and(|fix| fix.contains("try again")));
}

fn dog(state: Option<&str>) -> Watchdog {
    Watchdog {
        name: "watchdog0".into(),
        identity: Some("iTCO_wdt\n".into()),
        state: state.map(Into::into),
        timeout: Some("30\n".into()),
    }
}

#[test]
fn a_running_hardware_watchdog_refuses_and_names_the_fix() {
    let running = Facts { watchdogs: Some(vec![dog(Some("active\n"))]), ..clean() };
    assert_eq!(ids(&running), ["hardware-watchdog"]);
    let text = judge(&running)[0].to_string();
    assert!(text.contains("iTCO_wdt") && text.contains("30 s"), "{text}");
    assert!(text.contains("stop") && text.contains("disable it in the firmware"), "{text}");
    let stopped = Facts { watchdogs: Some(vec![dog(Some("inactive\n"))]), ..clean() };
    assert!(ids(&stopped).is_empty());
}

#[test]
fn a_hardware_watchdog_that_cannot_be_read_refuses() {
    let unknown = Facts { watchdogs: Some(vec![dog(None)]), ..clean() };
    assert_eq!(ids(&unknown), ["hardware-watchdog"]);
    assert_eq!(ids(&Facts { watchdogs: None, ..clean() }), ["hardware-watchdog"]);
}

#[test]
fn the_watchdogs_read_from_the_class_directory() {
    let dir = tempfile::tempdir().expect("a directory");
    assert_eq!(watchdogs(&dir.path().join("absent")).expect("no class"), []);
    let one = dir.path().join("watchdog0");
    std::fs::create_dir(&one).expect("a watchdog");
    std::fs::write(one.join("identity"), "iTCO_wdt\n").expect("identity");
    std::fs::write(one.join("state"), "active\n").expect("state");
    std::fs::write(one.join("timeout"), "30\n").expect("timeout");
    std::fs::create_dir(dir.path().join("watchdog1")).expect("a bare watchdog");
    let mut found = watchdogs(dir.path()).expect("the class");
    found.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(
        found,
        [dog(Some("active\n")), Watchdog { name: "watchdog1".into(), ..Watchdog::default() }]
    );
}

#[test]
fn a_disk_swap_refuses_and_none_or_zram_passes() {
    let header = "Filename\tType\tSize\tUsed\tPriority\n";
    let fs = nails_core::MockFilesystem::new();
    fs.mock_add_file("/proc/swaps", header);
    let swap = |fs| SwapCheck.run(fs).expect("the check runs");
    assert!(!swap(&fs).is_fail(), "no swap");
    let fs = nails_core::MockFilesystem::new();
    fs.mock_add_file("/proc/swaps", &format!("{header}/swapfile\tfile\t1048572\t0\t-2\n"));
    assert!(swap(&fs).is_fail(), "a swap file");
    let fs = nails_core::MockFilesystem::new();
    fs.mock_add_file("/proc/swaps", &format!("{header}/dev/zram0\tpartition\t4194300\t0\t100\n"));
    fs.mock_add_file("/sys/block/zram0/backing_dev", "none\n");
    assert!(!swap(&fs).is_fail(), "zram without a disk");
}

/// A system on `nvme0n1p3` whose dm-crypt mapping `data`, on the partition
/// `sdb1` of the type `kind`, is mounted at `/mnt/data`, with this fstab.
fn system_with_a_crypt_mount(fstab: &str, kind: &str) -> nails_core::MockFilesystem {
    let fs = nails_core::MockFilesystem::new();
    fs.mock_set_mount_table(
        "20 1 259:3 / / rw - ext4 /dev/nvme0n1p3 rw\n\
         30 20 253:0 / /mnt/data rw - ext4 /dev/mapper/data rw\n",
    );
    fs.mock_set_path_exists("/mnt/data", true);
    fs.mock_set_path_exists("/sys/class/block", true);
    let devices = [
        ("nvme0n1", "/sys/devices/nvme/nvme0n1", "259:0", None),
        ("nvme0n1p3", "/sys/devices/nvme/nvme0n1/nvme0n1p3", "259:3", None),
        ("sdb", "/sys/devices/usb/sdb", "8:16", None),
        ("sdb1", "/sys/devices/usb/sdb/sdb1", "8:17", None),
        ("dm-0", "/sys/devices/virtual/block/dm-0", "253:0", Some("sdb1")),
    ];
    let mut class = Vec::new();
    for (name, dir, dev, below) in devices {
        let write = |file: &str, text: &str| {
            fs.mock_set_file_content(&format!("{dir}/{file}"), &format!("{text}\n"));
        };
        write("dev", dev);
        let partition = name == "sdb1" || name == "nvme0n1p3";
        let more =
            if partition { format!("\nPARTN=1\nID_PART_ENTRY_TYPE={kind}") } else { String::new() };
        write("uevent", &format!("DEVNAME={name}{more}"));
        if partition {
            write("partition", "1");
        }
        let slaves = Path::new(dir).join("slaves");
        let mut held = Vec::new();
        if let Some(below) = below {
            write("dm/name", "data");
            write("dm/uuid", "CRYPT-LUKS2-00-data");
            let link = slaves.join(below);
            fs.create_symlink(Path::new("/sys/devices/usb/sdb/sdb1"), &link).expect("a link");
            held.push(link);
            fs.create_symlink(Path::new("/dev/dm-0"), Path::new("/dev/mapper/data"))
                .expect("a link");
        }
        fs.mock_set_directory_contents(&slaves, held);
        let entry = PathBuf::from(format!("/sys/class/block/{name}"));
        fs.create_symlink(Path::new(dir), &entry).expect("a link");
        class.push(entry);
    }
    fs.mock_set_directory_contents(Path::new("/sys/class/block"), class);
    fs.mock_set_file_content("/etc/fstab", fstab);
    fs
}

#[test]
fn a_file_system_this_system_mounts_by_its_fstab_is_not_set_up_as_a_volume() {
    let root = "/dev/nvme0n1p3 / ext4 defaults 0 1\n";
    let linux = "0fc63daf-8483-4772-8e79-3d69d8477de4";
    let free = system_with_a_crypt_mount(root, linux);
    let entries = || BackendEntriesCheck::new("/mnt/data".into());
    assert!(!entries().run(&free).expect("the check runs").is_fail(), "a volume of its own");
    let line = format!("{root}/dev/mapper/data /home ext4 defaults 0 2\n");
    let own = system_with_a_crypt_mount(&line, linux);
    assert!(entries().run(&own).expect("the check runs").is_fail(), "its own");
}

#[test]
fn a_refused_kept_check_is_named_by_its_documented_identifier() {
    let failed = CheckResult::fail("the hidden volume is not writable");
    let refusal = report(&[("hidden-volume".to_string(), failed)]).unwrap_err();
    assert_eq!(refusal.id, "kept-check");
    assert_eq!(refusal.text, "refused by hidden-volume");
}

/// Only a systemd that says it is new enough passes: an older one, no
/// `busctl`, one that fails and an answer that is no version refuse.
#[test]
fn a_systemd_older_than_the_minimum_or_unknown_refuses() {
    let dir = tempfile::tempdir().expect("a directory");
    let busctl = |answer: &str| tool(dir.path(), "busctl", answer);
    for new in ["254", "254.26-1", "257.9-1~deb13u1", "261~rc1"] {
        let new = busctl(&format!("echo 's \"{new}\"'"));
        assert_eq!(systemd_version(Some(&new)), Ok(()));
    }
    for (answer, says) in [
        ("echo 's \"253.9\"'", "runs systemd 253,"),
        ("echo 's \"252.39-1~deb12u1\"'", "runs systemd 252,"),
        ("echo 's \"\"'", "did not tell"),
        ("echo 257", "did not tell"),
        ("echo 's \"257\"'; exit 1", "did not tell"),
    ] {
        let refusal = systemd_version(Some(&busctl(answer))).expect_err(answer);
        assert_eq!(refusal.id, "systemd-version");
        assert!(refusal.text.contains(says), "{}", refusal.text);
        assert!(!WITHHELD.iter().any(|word| refusal.text.contains(word)), "{}", refusal.text);
    }
    assert_eq!(systemd_version(None).expect_err("no busctl").id, "systemd-version");
}

/// `busctl` is asked for the one property, never for all of them.
#[test]
fn the_systemd_version_is_asked_for_alone() {
    let dir = tempfile::tempdir().expect("a directory");
    let busctl = tool(
        dir.path(),
        "busctl",
        "[ \"$2 $5 $6 $#\" = 'get-property org.freedesktop.systemd1.Manager Version 6' ] \
         && echo 's \"257\"'",
    );
    assert_eq!(systemd_version(Some(&busctl)), Ok(()));
}

/// The harness gives the check no program to look for, so the VM cell
/// (`ci/kexec_decoy.py`) shows the warning itself.
#[test]
fn the_check_before_the_copy_looks_in_the_callers_path() {
    let source = include_str!("checks.rs");
    let start = source.find("pub fn before_copy(").expect("before_copy");
    let body = source.get(start..).expect("the body");
    let body = body.get(..body.find("\n}").expect("its end")).expect("the body");
    assert!(body.contains("RuntimeEnv::from_process_env().path"), "{body}");
}
