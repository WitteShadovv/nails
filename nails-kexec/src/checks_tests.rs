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
        kexec_units: Some("loaded\n\nloaded\n".into()),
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
        (Facts { kexec_units: Some("masked\n\nloaded\n".into()), ..clean() }, "kexec-target"),
        (Facts { kexec_units: Some("loaded\n\nnot-found\n".into()), ..clean() }, "kexec-target"),
        (Facts { kexec_units: None, ..clean() }, "kexec-target"),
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
        let facts = Facts { kexec_units: Some(text.into()), ..clean() };
        assert_eq!(ids(&facts).is_empty(), passes, "{text:?}");
    }
    assert_eq!(
        KEXEC_UNITS,
        ["show", "--property=LoadState", "--value", "kexec.target", "systemd-kexec.service"]
    );
    let namespaced = Facts { pid_ns: String::new(), ..clean() };
    assert_eq!(ids(&namespaced), ["pid-namespace"], "an unread link refuses");
    let spaced = Facts { pid_ns: format!("{FIRST_PID_NS}\n"), ..clean() };
    assert!(ids(&spaced).is_empty());
    assert_eq!(FIRST_PID_NS, "pid:[4026531836]", "the kernel's PROC_PID_INIT_INO");
}

/// What `systemctl` answers for the two units, by a fake that notes its
/// arguments; none when it is not there or fails.
#[test]
fn the_load_states_are_asked_of_systemd() {
    let dir = tempfile::tempdir().expect("a directory");
    let calls = dir.path().join("calls");
    let body = format!("echo \"$*\" >> '{}'\nprintf 'loaded\\n\\nmasked\\n'", calls.display());
    let systemctl = tool(dir.path(), "systemctl", &body);
    assert_eq!(kexec_units(Some(&systemctl)).as_deref(), Some("loaded\n\nmasked\n"));
    let asked = std::fs::read_to_string(&calls).expect("the calls");
    assert_eq!(asked, "show --property=LoadState --value kexec.target systemd-kexec.service\n");
    let failing = tool(dir.path(), "failing", "exit 1");
    assert_eq!(kexec_units(Some(&failing)), None, "a systemctl that failed");
    assert_eq!(kexec_units(None), None, "no systemctl");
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
    Login { user: user.into(), kill }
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

/// `activate` shows the refusals of the decoy's lines and of the partition's
/// type with their text: no word of them is one [`plain`] withholds.
#[test]
fn the_refusals_of_the_volumes_traces_are_shown() {
    for text in [
        "backend-entries: refused: The decoy's configuration names the volume at /mnt/data: \
         /etc/crypttab: 'data /dev/sdb' (it opens the volume at /mnt/data or a device it is \
         stored on). Such an entry is stored on the decoy, where an examination reads it, and \
         can open or mount the volume at boot.",
        "suspicious-nails-reference: refused: The decoy's /etc/nixos names the hidden \
         environment: /etc/nixos/configuration.nix, line 3: 'device = \"/dev/mapper/data\";' (it \
         names the device of the volume). An examination of the decoy reads this file.",
        nails_core::preflight::backend_entries::REMEDIATION,
        nails_core::preflight::backend_entries::STORAGE_OF_ITS_OWN,
        nails_core::preflight::backend_entries::REMOVE_AND_MOVE,
        nails_core::preflight::backend_entries::UNTOLD,
    ] {
        assert!(!plain(text).contains("details not shown"), "{text}");
    }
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
    assert!(swap_on(&fs).is_ok(), "no swap");
    let fs = nails_core::MockFilesystem::new();
    fs.mock_add_file("/proc/swaps", &format!("{header}/swapfile\tfile\t1048572\t0\t-2\n"));
    assert_eq!(swap_on(&fs).err().map(|r| r.id), Some("kept-check"), "a swap file");
    let fs = nails_core::MockFilesystem::new();
    fs.mock_add_file("/proc/swaps", &format!("{header}/dev/zram0\tpartition\t4194300\t0\t100\n"));
    fs.mock_add_file("/sys/block/zram0/backing_dev", "none\n");
    assert!(swap_on(&fs).is_ok(), "zram without a disk");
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
    assert!(not_this_systems(&free, Path::new("/mnt/data")).is_ok(), "a volume of its own");
    let line = format!("{root}/dev/mapper/data /home ext4 defaults 0 2\n");
    let own = system_with_a_crypt_mount(&line, linux);
    let refusal = not_this_systems(&own, Path::new("/mnt/data")).expect_err("its own");
    assert_eq!(refusal.id, "kept-check");
    assert!(refusal.text.contains("backend-entries"), "{}", refusal.text);
}

#[test]
fn the_report_says_the_kept_checks_texts_in_plain_words() {
    assert_eq!(
        plain("hidden-volume: refused: Hidden volume at /mnt/data is not writable."),
        "volume: refused: volume at /mnt/data is not writable."
    );
    assert_eq!(
        plain(
            "the running binary /a is not under the hidden volume root /b; a copy on the decoy disk"
        ),
        "the running binary /a is not under the volume /b; a copy on the system disk"
    );
    assert_eq!(plain("NAILS cannot tell"), "this program cannot tell");
    assert_eq!(
        plain("decoy-persistence: warning: the decoy's journal"),
        "system-persistence: warning: the system's journal"
    );
    // A word the table does not replace hides the text, not the check.
    assert_eq!(plain("swap: refused: the other system"), "swap: details not shown");
    assert_eq!(plain("hidden thing: refused"), "check: details not shown");
}

#[test]
fn a_refused_kept_check_is_named_in_plain_words() {
    let failed = CheckResult::fail("the hidden volume is not writable");
    let refusal = report(&[("hidden-volume".to_string(), failed)]).unwrap_err();
    assert_eq!(refusal.id, "kept-check");
    assert_eq!(refusal.text, "refused by volume");
}

/// The string literals of `text`, read across a line's continuation, with
/// line comments skipped.
fn literals(text: &str) -> Vec<String> {
    let (mut found, mut chars) = (Vec::new(), text.chars().peekable());
    while let Some(c) = chars.next() {
        match c {
            '/' if chars.peek() == Some(&'/') => {
                chars.by_ref().find(|c| *c == '\n');
            }
            '\'' => {
                // A character literal such as '"', or a lifetime.
                let ahead: String = chars.clone().take(3).collect();
                if ahead.starts_with("\"'") {
                    chars.nth(1);
                } else if ahead.starts_with("\\\"'") || ahead.starts_with("\\''") {
                    chars.nth(2);
                }
            }
            '"' => {
                let mut literal = String::new();
                while let Some(c) = chars.next() {
                    match c {
                        '"' => break,
                        '\\' => match chars.next() {
                            Some('\n') => while chars.next_if(|c| c.is_whitespace()).is_some() {},
                            Some(c) => literal.push(c),
                            None => {}
                        },
                        c => literal.push(c),
                    }
                }
                found.push(literal);
            }
            _ => {}
        }
    }
    found
}

/// Every text of the kept checks' sources in nails-core reads in plain
/// words after [`plain`]: the table covers them all, so none is withheld.
#[test]
fn the_plain_words_cover_every_kept_check_text() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../nails-core/src/preflight/checks");
    let mut files = Vec::new();
    for sub in ["", "backend_detect", "decoy_posture"] {
        for entry in std::fs::read_dir(dir.join(sub)).expect("the checks' sources") {
            let path = entry.expect("an entry").path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
            if path.extension().is_some_and(|e| e == "rs") && !name.contains("test") {
                files.push(path);
            }
        }
    }
    let kept = [
        "backend_detect",
        "decoy_posture",
        "binary_location.rs",
        "hidden_volume.rs",
        "incremental_history_flush.rs",
        "locate_database.rs",
        "upgrade_run.rs",
    ];
    files.retain(|path| kept.iter().any(|k| path.to_string_lossy().contains(k)));
    assert!(files.len() >= 10, "{files:?}");
    let mut withheld = Vec::new();
    for path in files {
        let text = std::fs::read_to_string(&path).expect("a source file");
        // A module's file name is no text.
        for literal in literals(&text).into_iter().filter(|l| !l.ends_with(".rs")) {
            if plain(&literal).ends_with("details not shown") {
                withheld.push(format!("{}: {literal:?}", path.display()));
            }
        }
    }
    assert!(withheld.is_empty(), "{withheld:#?}");
}

#[test]
fn a_table_word_with_capitals_matches_in_any_case() {
    assert_eq!(plain("x. A DATABASE WRITTEN WHILE y"), "x. A database made while y");
}
