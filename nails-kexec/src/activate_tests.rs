// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::tests_child::{child, is_child, tool};
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::time::Duration;

#[test]
fn the_storage_form_is_the_one_nails_init_reads() {
    for names in [&[][..], &["nvme_core"], &["nvme-core", "nvme"], &["nvme", "vmd"], &["vmd"]] {
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let conf = Conf {
            session: [0; 16],
            rtc: 0,
            disk: nails_fence::conf::Disk { capacity: 8, partition: 1, start: 0, len: 8 },
            first: Vec::new(),
            crypt: Vec::new(),
            init: nails_enter::kernel::PROFILE_INIT.into(),
            hook: HOOK.into(),
            rtc_modules: Vec::new(),
            modules: names.iter().map(|name| format!("/lib/modules/{name}.ko.xz")).collect(),
            providers: Vec::new(),
            noproviders: Vec::new(),
            nobind: Vec::new(),
        };
        assert_eq!(storage(&names), nails_init::modules::storage(&conf), "{names:?}");
    }
}

#[test]
fn a_provider_module_two_names_share_is_listed_once_in_its_first_place() {
    let core = |name| {
        let load = ["kernel/nvme-auth.ko.xz", "kernel/nvme-core.ko.xz"].map(String::from).to_vec();
        Provider::Module(name, load)
    };
    let resolved = vec![
        Provider::Builtin("sg"),
        core("nvme"),
        core("nvme-generic"),
        Provider::None("rpmb"),
        Provider::Module("tpm", vec!["kernel/tpm.ko.xz".into()]),
    ];
    let (paths, none) = provider_lines(resolved);
    assert_eq!(paths, ["kernel/nvme-auth.ko.xz", "kernel/nvme-core.ko.xz", "kernel/tpm.ko.xz"]);
    assert_eq!(none, ["rpmb"]);
}

#[test]
fn the_clock_s_modules_load_on_their_own_lines_and_every_file_is_carried_once() {
    let list = |names: &[&str]| names.iter().map(|name| name.to_string()).collect::<Vec<_>>();
    let rtc = list(&["kernel/rtc-cmos.ko.xz", "kernel/shared.ko.xz"]);
    let needed = list(&["kernel/virtio.ko.xz", "kernel/shared.ko.xz", "kernel/dm-mod.ko.xz"]);
    let providers =
        list(&["kernel/nvme-core.ko.xz", "kernel/dm-mod.ko.xz", "kernel/rtc-cmos.ko.xz"]);
    let (paths, all) = module_files(&rtc, needed, &providers);
    assert_eq!(paths, ["kernel/virtio.ko.xz", "kernel/dm-mod.ko.xz"]);
    assert_eq!(
        all,
        [
            "kernel/rtc-cmos.ko.xz",
            "kernel/shared.ko.xz",
            "kernel/virtio.ko.xz",
            "kernel/dm-mod.ko.xz",
            "kernel/nvme-core.ko.xz",
        ]
    );
    // A clock driver built into the kernel: nothing of its own.
    let (paths, all) = module_files(&[], list(&["kernel/virtio.ko.xz"]), &[]);
    assert_eq!((paths, all), (list(&["kernel/virtio.ko.xz"]), list(&["kernel/virtio.ko.xz"])));
}

#[test]
fn a_set_cancel_stops_at_the_next_checkpoint() {
    let cancel = Cancel::default();
    assert!(!cancel.is_set());
    assert_eq!(cancel.checkpoint(), Ok(()));
    // A clone shares the flag, as the signal handlers do.
    cancel.clone().set();
    assert!(cancel.is_set());
    assert_eq!(cancel.checkpoint().expect_err("cancelled").id, "cancelled");
}

/// A run that holds a password ends by itself on each of these, and wipes
/// it: none may end the process.
#[test]
fn a_run_that_holds_a_secret_notes_every_signal_that_would_end_it() {
    use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
    let test =
        nails_core::test_path!(a_run_that_holds_a_secret_notes_every_signal_that_would_end_it);
    let _ = nails_core::test_support::Rerun::new(test).run(|| {
        for signal in [SIGHUP, SIGINT, SIGQUIT, SIGTERM] {
            let cancel = Cancel::install_for_a_secret().expect("installed");
            assert!(!cancel.is_set());
            signal_hook::low_level::raise(signal).expect("raised");
            assert!(cancel.is_set(), "signal {signal}");
        }
    });
}

#[test]
fn sigint_and_sigterm_cancel_and_a_hangup_or_a_quit_does_not() {
    for name in ["child_cancels_on_sigint", "child_cancels_on_sigterm"] {
        let output = child(&format!("activate::tests::{name}"), "");
        assert!(output.status.success(), "{name}: {output:?}");
    }
}

/// Install the cancel, take a SIGHUP and a SIGQUIT, then `signal`, which
/// must cancel. The SIGHUP and the SIGQUIT are ignored, not handled: a
/// program started after the install, such as the guard, ignores them
/// from its start on, and the terminal's stop signals too, as its mask of
/// ignored signals shows.
fn cancels_on(signal: i32) {
    use signal_hook::consts::{SIGHUP, SIGQUIT, SIGTSTP, SIGTTIN, SIGTTOU};
    let cancel = Cancel::install().expect("the handlers");
    signal_hook::low_level::raise(SIGHUP).expect("a hangup");
    assert!(!cancel.is_set(), "a hangup is ignored");
    // The terminal's quit key neither ends this process nor cancels.
    signal_hook::low_level::raise(SIGQUIT).expect("a quit");
    assert!(!cancel.is_set(), "a quit is ignored");
    let shell = std::process::Command::new("/bin/sh")
        .args([
            "-c",
            "kill -HUP $$; echo alive\n\
             while read -r key value; do [ \"$key\" = SigIgn: ] && echo \"$value\"; done \
             < /proc/$$/status",
        ])
        .output()
        .expect("the shell ran");
    let said = String::from_utf8_lossy(&shell.stdout);
    let mut lines = said.lines();
    assert_eq!(lines.next(), Some("alive"), "a child inherits the ignored hangup: {shell:?}");
    let mask = lines.next().map(|mask| u64::from_str_radix(mask, 16));
    let mask = mask.expect("the child's SigIgn").expect("a mask");
    // Named here, not read from the list the code ignores: a signal taken
    // out of that list fails this test.
    for (name, ignored) in [
        ("SIGHUP", SIGHUP),
        ("SIGQUIT", SIGQUIT),
        ("SIGTSTP", SIGTSTP),
        ("SIGTTIN", SIGTTIN),
        ("SIGTTOU", SIGTTOU),
    ] {
        assert_ne!(mask & (1 << (ignored - 1)), 0, "{name} ignored in a child: {shell:?}");
    }
    signal_hook::low_level::raise(signal).expect("the signal");
    assert!(cancel.is_set());
}

#[test]
#[ignore = "sigint_and_sigterm_cancel_and_a_hangup_or_a_quit_does_not runs it in a child"]
fn child_cancels_on_sigint() {
    if is_child() {
        cancels_on(signal_hook::consts::SIGINT);
    }
}

#[test]
#[ignore = "sigint_and_sigterm_cancel_and_a_hangup_or_a_quit_does_not runs it in a child"]
fn child_cancels_on_sigterm() {
    if is_child() {
        cancels_on(signal_hook::consts::SIGTERM);
    }
}

#[test]
fn a_line_for_the_operator_goes_to_standard_error() {
    let output = child("activate::tests::child_says", "");
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("a line for the operator\n"));
}

#[test]
#[ignore = "a_line_for_the_operator_goes_to_standard_error runs it in a child"]
fn child_says() {
    if is_child() {
        say("a line for the operator");
    }
}

#[test]
fn only_yes_goes_on() {
    for (answer, goes_on) in
        [("yes\n", true), ("  yes \n", true), ("no\n", false), ("YES\n", false), ("", false)]
    {
        let output = child("activate::tests::child_confirms", answer);
        assert_eq!(output.status.success(), goes_on, "{answer:?}: {output:?}");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains("Type yes to go on"), "{said}");
        assert!(!said.contains("does not carry"), "nothing is dropped: {said}");
    }
}

#[test]
#[ignore = "only_yes_goes_on runs it in a child"]
fn child_confirms() {
    if is_child() {
        confirm("quiet", &[], &[], true).expect("confirmed");
    }
}

#[test]
fn what_the_next_start_does_not_carry_is_listed_before_the_question() {
    let output = child("activate::tests::child_lists_what_is_dropped", "no\n");
    assert!(output.status.success(), "{output:?}");
    let said = String::from_utf8_lossy(&output.stderr);
    let listed = "does not carry these start settings of this system:\n  mitigations=off\n";
    assert!(said.contains(listed), "{said}");
}

#[test]
#[ignore = "what_the_next_start_does_not_carry_is_listed_before_the_question runs it in a child"]
fn child_lists_what_is_dropped() {
    if is_child() {
        let refused = confirm("quiet mitigations=off", &[], &[], false).expect_err("not confirmed");
        assert_eq!(refused.id, "not-confirmed");
    }
}

#[test]
fn a_missing_file_reads_as_none_and_an_unreadable_one_refuses() {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::write(dir.path().join("set"), "1\n").expect("write");
    let path = |name: &str| dir.path().join(name).to_str().expect("a path").to_string();
    assert_eq!(read_opt(&path("set")), Ok(Some("1\n".to_string())));
    assert_eq!(read_opt(&path("missing")), Ok(None));
    assert_eq!(read(&path("set")), Ok("1\n".to_string()));
    assert_eq!(read(&path("missing")).expect_err("missing").id, "unreadable");
    // A directory is there, but does not read.
    assert_eq!(read_opt(&path("")).expect_err("a directory").id, "unreadable");
}

#[test]
fn a_link_reads_as_its_target_and_a_missing_one_refuses() {
    let dir = tempfile::tempdir().expect("a directory");
    let link = dir.path().join("ns");
    std::os::unix::fs::symlink("pid:[4026531836]", &link).expect("a link");
    let path = |name: &std::path::Path| name.to_str().expect("a path").to_string();
    assert_eq!(read_link(&path(&link)), Ok("pid:[4026531836]".to_string()));
    let missing = dir.path().join("missing");
    assert_eq!(read_link(&path(&missing)).expect_err("missing").id, "unreadable");
    let file = dir.path().join("file");
    std::fs::write(&file, "").expect("write");
    assert_eq!(read_link(&path(&file)).expect_err("no link").id, "unreadable");
}

/// A busctl in `dir` that notes its arguments in `dir/calls` and answers
/// the list of sessions, the kill settings and systemd's version, or fails
/// with `fails`.
fn fake_logind(dir: &Path, fails: bool) -> PathBuf {
    let sessions = r#"{"type":"a(susso)","data":[[["3",0,"root","","/s/3"],["7",1000,"ada","seat0","/s/7"]]]}"#;
    let kill = "{\"type\":\"b\",\"data\":true}\n{\"type\":\"as\",\"data\":[]}\n{\"type\":\"as\",\"data\":[\"root\"]}";
    let body = format!(
        "echo \"$*\" >> '{}'\n[ {fails} = false ] || exit 1\n\
         case \"$*\" in\n*ListSessions*) printf '%s\\n' '{sessions}';;\n\
         *KillUserProcesses*) printf '%s\\n' '{kill}';;\n\
         *Version*) echo 's \"257.9\"';;\n*) exit 1;;\nesac",
        dir.join("calls").display()
    );
    tool(dir, "busctl", &body)
}

/// logind is asked of a login's scope only: its user, and its kill
/// settings, which systemd's version tells how to read. Another unit asks
/// nothing, and no answer is none.
#[test]
fn the_login_is_asked_of_logind_for_a_logins_scope_only() {
    let dir = tempfile::tempdir().expect("a directory");
    let busctl = fake_logind(dir.path(), false);
    let calls = || std::fs::read_to_string(dir.path().join("calls")).unwrap_or_default();
    let kill =
        logind::Kill { user_processes: true, only: Vec::new(), exclude: vec!["root".into()] };
    let ada = login_of("0::/user.slice/user-1000.slice/session-7.scope\n", Some(&busctl));
    assert_eq!(ada, Some(checks::Login { user: "ada".into(), kill, systemd: Some(257) }));
    assert_eq!(calls().lines().count(), 3, "{}", calls());
    let root = login_of("0::/user.slice/user-0.slice/session-3.scope\n", Some(&busctl));
    assert_eq!(root.map(|login| login.user).as_deref(), Some("root"));
    assert_eq!(login_of("0::/user.slice/user-0.slice/session-9.scope\n", Some(&busctl)), None);
    let asked = calls();
    for other in ["0::/system.slice/run-r6f2.scope\n", "0::/system.slice/run-u37.service\n", ""] {
        assert_eq!(login_of(other, Some(&busctl)), None, "{other:?}");
    }
    assert_eq!(calls(), asked, "another unit asks logind nothing");
    assert_eq!(login_of("0::/user.slice/user-0.slice/session-3.scope\n", None), None);
    let silent = tempfile::tempdir().expect("a directory");
    let failing = fake_logind(silent.path(), true);
    assert_eq!(login_of("0::/user.slice/user-0.slice/session-3.scope\n", Some(&failing)), None);
}

/// The questions to logind before the keys are formed: each thing it
/// would refuse the power-off for refuses here, and so does no answer.
#[test]
fn what_logind_would_refuse_the_reboot_for_refuses_before_the_keys() {
    let quiet = || Some(Vec::<String>::new());
    assert_eq!(ready_from(quiet(), Seen::Preparing(false), Some(false)), Ok(()));
    let blocked = ready_from(Some(vec!["apt".into()]), Seen::Preparing(false), Some(false));
    assert_eq!(blocked.expect_err("a blocker").id, "shutdown-blockers");
    let unanswered = ready_from(None, Seen::Preparing(false), Some(false));
    assert_eq!(unanswered.expect_err("no list").id, "logind-silent");
    // logind did not answer for the shutdown, or for the sleep.
    for (seen, sleep) in [(Seen::NoAnswer, Some(false)), (Seen::Preparing(false), None)] {
        let refused = ready_from(quiet(), seen, sleep).expect_err("refused");
        assert_eq!(refused.id, "logind-silent", "{seen:?} {sleep:?}");
    }
    for (seen, sleep) in [
        // A shutdown under way, by systemd's state or by logind's flag.
        (Seen::Preparing(true), Some(false)),
        (Seen::Preparing(true), None),
        // A sleep logind began.
        (Seen::Preparing(false), Some(true)),
        // What the look never returns without a SIGTERM refuses all the same.
        (Seen::Term, Some(false)),
        (Seen::TermWhileStopping, Some(false)),
    ] {
        let refused = ready_from(quiet(), seen, sleep).expect_err("refused");
        assert_eq!(refused.id, "shutdown-under-way", "{seen:?} {sleep:?}");
    }
}

/// A busctl in `dir` that answers the blockers call with no inhibitor and
/// the two flags with `shutdown` and `sleep`, and a systemctl that says
/// `state`.
fn asked(dir: &Path, shutdown: bool, sleep: bool, state: &str) -> (PathBuf, PathBuf) {
    let flag = |value: bool| format!("{{\"type\":\"b\",\"data\":{value}}}");
    let script = format!(
        "case \"$*\" in\n\
         *ListInhibitors*) printf '%s\\n' '{{\"type\":\"a(ssssuu)\",\"data\":[[]]}}';;\n\
         *PreparingForSleep*) printf '%s\\n' '{}';;\n\
         *PreparingForShutdown*) printf '%s\\n' '{}';;\n\
         *) exit 1;;\nesac",
        flag(sleep),
        flag(shutdown)
    );
    let busctl = tool(dir, "busctl", &script);
    let systemctl =
        tool(dir, "systemctl", &format!("[ \"$1\" = is-system-running ] && echo {state}"));
    (busctl, systemctl)
}

/// The questions as asked of the two tools: nothing in the way passes; a
/// stopping system, logind's shutdown flag, its sleep flag, and a logind
/// that does not answer each refuse. Without systemctl, logind's flags
/// decide.
#[test]
fn the_questions_are_asked_of_logind_and_systemd() {
    let dir = tempfile::tempdir().expect("a directory");
    let (busctl, systemctl) = asked(dir.path(), false, false, "running");
    assert_eq!(ready(&busctl, Some(&systemctl)), Ok(()));
    assert_eq!(ready(&busctl, None), Ok(()));
    let (busctl, systemctl) = asked(dir.path(), false, false, "stopping");
    assert_eq!(ready(&busctl, Some(&systemctl)).expect_err("stopping").id, "shutdown-under-way");
    let (busctl, systemctl) = asked(dir.path(), true, false, "running");
    assert_eq!(ready(&busctl, Some(&systemctl)).expect_err("a shutdown").id, "shutdown-under-way");
    let (busctl, _) = asked(dir.path(), true, false, "running");
    assert_eq!(ready(&busctl, None).expect_err("a shutdown").id, "shutdown-under-way");
    let (busctl, systemctl) = asked(dir.path(), false, true, "degraded");
    assert_eq!(ready(&busctl, Some(&systemctl)).expect_err("a sleep").id, "shutdown-under-way");
    let silent = tool(dir.path(), "busctl", "exit 1");
    assert_eq!(ready(&silent, Some(&systemctl)).expect_err("no answer").id, "logind-silent");
}

/// A busy logind may miss each question once: it is asked again, and no more
/// than that.
#[test]
fn a_question_logind_misses_is_asked_once_more() {
    let dir = tempfile::tempdir().expect("a directory");
    let (busctl, systemctl) = asked(dir.path(), false, false, "running");
    let log = dir.path().join("log");
    let miss = |times: usize| {
        std::fs::write(&log, "").expect("an empty log");
        let script = format!(
            "echo \"$*\" >> {log}\n[ $(grep -cxF -- \"$*\" {log}) -gt {times} ] || exit 1\n\
             exec {} \"$@\"",
            busctl.display(),
            log = log.display()
        );
        let ended = ready(&tool(dir.path(), "busy", &script), Some(&systemctl));
        let asked = std::fs::read_to_string(&log).expect("the log").lines().count();
        (ended.map_err(|refusal| refusal.id), asked)
    };
    assert_eq!(miss(0), (Ok(()), 3));
    assert_eq!(miss(1), (Ok(()), 6), "three questions, each asked twice");
    assert_eq!(miss(2), (Err("logind-silent"), 2), "one question that stays without an answer");
}

#[test]
fn each_session_gets_its_own_random_id() {
    let (one, other) = (session_id().expect("an id"), session_id().expect("an id"));
    assert_ne!(one, other);
}

#[test]
fn only_a_function_the_vmd_driver_holds_counts() {
    let dir = tempfile::tempdir().expect("a directory");
    let driver = dir.path().join("vmd");
    assert_eq!(vmd_bound(&driver), Ok(false), "no driver");
    std::fs::create_dir(&driver).expect("mkdir");
    for name in ["bind", "unbind", "module", "new_id"] {
        std::fs::write(driver.join(name), "").expect("write");
    }
    assert_eq!(vmd_bound(&driver), Ok(false), "the driver holds nothing");
    std::fs::create_dir(driver.join("0000:00:0e.0")).expect("mkdir");
    assert_eq!(vmd_bound(&driver), Ok(true));
    let file = dir.path().join("file");
    std::fs::write(&file, "").expect("write");
    assert_eq!(vmd_bound(&file).expect_err("not a directory").id, "unreadable");
}

/// What a fake `systemctl stop` does: whether it says it stopped the unit,
/// and whether the unit then is inactive.
#[derive(Clone, Copy)]
struct Stop {
    says: bool,
    does: bool,
}

const STOPS: Stop = Stop { says: true, does: true };

/// A systemctl in `dir` for which the units of `active` are active, whose
/// `stop` notes the unit in `dir/stopped` and acts as `stop` says.
fn systemctl(dir: &Path, active: &[&str], stop: Stop) -> PathBuf {
    let (units, stopped) = (dir.join("active"), dir.join("stopped"));
    std::fs::write(&units, active.iter().map(|unit| format!("{unit}\n")).collect::<String>())
        .expect("write");
    let body = format!(
        "units='{}'; stopped='{}'\n\
         case \"$1\" in\n\
         list-units) echo 'a.mount loaded active mounted A'\n\
           while read -r u; do echo \"$u loaded active running U\"; done < \"$units\" ;;\n\
         stop) echo \"$2\" >> \"$stopped\"\n\
           if [ {} = true ]; then\n\
             rest=$(while read -r u; do [ \"$u\" = \"$2\" ] || echo \"$u\"; done < \"$units\")\n\
             printf '%s\\n' \"$rest\" > \"$units\"\n\
           fi\n\
           [ {} = true ] ;;\n\
         *) exit 2 ;;\n\
         esac",
        units.display(),
        stopped.display(),
        stop.does,
        stop.says
    );
    tool(dir, "systemctl", &body)
}

/// What `reporters` answers with a systemctl that `active` and `stop`
/// describe, and the units it stopped.
fn reporters_with(
    active: &[&str],
    stop: Stop,
    restrict: &str,
) -> (Result<(), &'static str>, String) {
    let dir = tempfile::tempdir().expect("a directory");
    let tool = systemctl(dir.path(), active, stop);
    let answer = reporters(&tool, restrict, true).map(drop).map_err(|refusal| refusal.id);
    let stopped = std::fs::read_to_string(dir.path().join("stopped")).unwrap_or_default();
    (answer, stopped)
}

#[test]
fn no_crash_reporter_keeps_a_crash_on_the_disk() {
    let dir = tempfile::tempdir().expect("a directory");
    let (open, closed) = (dir.path().join("open"), dir.path().join("closed"));
    std::fs::write(&open, "0\n").expect("write");
    std::fs::write(&closed, "1\n").expect("write");
    let missing = dir.path().join("missing");
    let [open, closed, missing] =
        [&open, &closed, &missing].map(|path| path.to_str().expect("a path").to_string());
    let answer = |active: &[&str], restrict: &str| reporters_with(active, STOPS, restrict).0;
    assert_eq!(reporters_with(&[], STOPS, &open), (Ok(()), String::new()), "nothing runs");
    assert_eq!(answer(&["apport.service"], &closed), Err("crash-reporter"));
    assert_eq!(answer(&["kerneloops.service"], &open), Err("crash-reporter"));
    assert_eq!(answer(&["kerneloops.service"], &missing), Err("crash-reporter"));
    assert_eq!(answer(&["kerneloops.service"], &closed), Ok(()), "a log for root alone");
}

#[test]
fn abrt_is_stopped_or_refuses() {
    let dir = tempfile::tempdir().expect("a directory");
    let restrict = dir.path().join("dmesg_restrict");
    std::fs::write(&restrict, "1\n").expect("write");
    let restrict = restrict.to_str().expect("a path");
    let abrt = ["abrtd.service", "abrt-oops.service"];
    let stopped = "abrtd.service\nabrt-oops.service\n".to_string();
    assert_eq!(reporters_with(&abrt, STOPS, restrict), (Ok(()), stopped));
    for stop in [Stop { says: false, does: false }, Stop { says: true, does: false }] {
        let (answer, stopped) = reporters_with(&abrt, stop, restrict);
        assert_eq!((answer, stopped.as_str()), (Err("crash-reporter"), "abrtd.service\n"));
    }
}

#[test]
fn the_readiness_report_names_a_running_abrt_and_stops_nothing() {
    let dir = tempfile::tempdir().expect("a directory");
    let restrict = dir.path().join("dmesg_restrict");
    std::fs::write(&restrict, "1\n").expect("write");
    let restrict = restrict.to_str().expect("a path");
    let tool = systemctl(dir.path(), &["abrtd.service"], STOPS);
    assert_eq!(reporters(&tool, restrict, false).map_err(|r| r.id), Ok(Some(ABRT_NOTE)));
    assert!(!dir.path().join("stopped").exists(), "nothing stopped");
    assert_eq!(reporters(&tool, restrict, true).map_err(|r| r.id), Ok(None));
    let apport = systemctl(dir.path(), &["apport.service"], STOPS);
    assert_eq!(reporters(&apport, restrict, false).map_err(|r| r.id), Err("crash-reporter"));
}

#[test]
fn the_real_machine_reads_the_cancel_and_zeroes_the_ram_disk() {
    let cancel = Cancel::default();
    let kernel = nails_enter::memfd::create().expect("a memory file");
    let mut initrd = Wiped(nails_enter::memfd::create().expect("a memory file"));
    let held = initrd.try_clone().expect("a second handle");
    (&*initrd).write_all(b"the first archive").expect("write");
    let busctl = Path::new("/nonexistent/busctl");
    let mut machine = Real {
        cancel: &cancel,
        kernel: &kernel,
        initrd: &mut initrd,
        conf: Some(Secret::new(b"the keys".to_vec())),
        cmdline: "",
        busctl,
        systemctl: None,
        guard: None,
        units: None,
    };
    // The keys stay in this process's locked memory until the load, which
    // takes them: a load of no kernel fails after it.
    let keys = |file: &File| {
        let mut bytes = vec![0; 4096];
        let n = file.read_at(&mut bytes, 0).expect("read");
        bytes[..n].windows(8).any(|window| window == b"the keys")
    };
    assert!(!keys(&held), "no key in the RAM disk while the end waits");
    assert!(machine.load().is_err());
    assert!(machine.conf.is_none() && keys(&held));
    assert!(!machine.cancelled());
    cancel.set();
    assert!(machine.cancelled());
    machine.zero_ram_disk();
    assert_eq!(held.metadata().expect("metadata").len(), 0);
}

/// The real machine looks at the guard it started, and with none started
/// the guard counts as gone.
#[test]
fn the_real_machine_looks_at_the_guard_it_started() {
    let (cancel, null) = (Cancel::default(), File::open("/dev/null").expect("/dev/null"));
    let busctl = Path::new("/nonexistent/busctl");
    let mut initrd = Wiped(nails_enter::memfd::create().expect("a memory file"));
    let mut machine = Real {
        cancel: &cancel,
        kernel: &null,
        initrd: &mut initrd,
        conf: None,
        cmdline: "",
        busctl,
        systemctl: None,
        guard: None,
        units: None,
    };
    assert!(!machine.guard_alive(), "no guard started");
    let started = std::process::Command::new("/bin/sh")
        .args(["-c", "exec sleep 30"])
        .spawn()
        .expect("a stand-in guard");
    machine.guard = Some(started);
    assert!(machine.guard_alive(), "it runs");
    let started = machine.guard.as_mut().expect("the stand-in");
    started.kill().expect("killed");
    started.wait().expect("reaped");
    assert!(!machine.guard_alive(), "it ended");
}

/// The RAM disk is overwritten with zeros when it goes out of scope, on a
/// plain way out and while a panic unwinds.
#[test]
fn the_ram_disk_is_zeroed_on_every_way_out_a_panic_included() {
    for unwinds in [false, true] {
        let file = nails_enter::memfd::create().expect("a memory file");
        (&file).write_all(b"nails.conf: crypt THE-VOLUME-KEY").expect("write");
        let seen = file.try_clone().expect("a second descriptor");
        let held = Wiped(file);
        assert_eq!(held.metadata().expect("its size").len(), 32, "it reads through");
        if unwinds {
            let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                let _held = held;
                panic!("a panic in the end");
            }));
            assert!(unwound.is_err());
        } else {
            drop(held);
        }
        assert_eq!(seen.metadata().expect("its size").len(), 0, "unwinds: {unwinds}");
    }
}

/// A volume holding `nails_init` and `hook` (bytes, mode) where nails-init
/// and the power-off hook belong.
fn hooked(nails_init: Option<(&[u8], u32)>, hook: Option<(&[u8], u32)>) -> tempfile::TempDir {
    hooked_at(HOOK, nails_init, hook)
}

fn hooked_at(
    at: &str,
    nails_init: Option<(&[u8], u32)>,
    hook: Option<(&[u8], u32)>,
) -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("a directory");
    for (path, file) in [(NAILS_INIT, nails_init), (at, hook)] {
        let at = dir.path().join(path.trim_start_matches('/'));
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("mkdir");
        if let Some((bytes, mode)) = file {
            std::fs::write(&at, bytes).expect("write");
            std::fs::set_permissions(&at, std::fs::Permissions::from_mode(mode)).expect("chmod");
        }
    }
    dir
}

fn hook_check(dir: &tempfile::TempDir) -> Option<&'static str> {
    let root = kernel::open_root(dir.path()).expect("open the volume");
    check_hook(root.as_fd(), b"init", HOOK).err().map(|refusal| refusal.id)
}

#[test]
fn an_fhs_system_is_checked_for_the_hook_its_systemd_runs() {
    use nails_enter::kernel::{FHS_HOOK, FHS_INIT, PROFILE_INIT, hook_of};
    assert_eq!(hook_of(PROFILE_INIT), HOOK);
    assert_eq!(hook_of(FHS_INIT), FHS_HOOK);
    let good: (&[u8], u32) = (b"init", 0o755);
    let fhs = hooked_at(FHS_HOOK, Some(good), Some(good));
    let root = kernel::open_root(fhs.path()).expect("open the volume");
    assert!(check_hook(root.as_fd(), b"init", FHS_HOOK).is_ok());
    // A hook where only NixOS's systemd-shutdown looks is no hook here.
    let nixos_only = hooked_at(HOOK, Some(good), Some(good));
    let root = kernel::open_root(nixos_only.path()).expect("open the volume");
    let refused = check_hook(root.as_fd(), b"init", FHS_HOOK).err().map(|r| r.id);
    assert_eq!(refused, Some("kernel-hook"));
}

#[test]
fn only_executable_copies_of_this_nails_init_pass_the_hook_check() {
    let good: (&[u8], u32) = (b"init", 0o755);
    assert_eq!(hook_check(&hooked(Some(good), Some(good))), None);
    for hook in
        [None, Some((&b""[..], 0o755)), Some((&b"init"[..], 0o644)), Some((&b"other"[..], 0o755))]
    {
        assert_eq!(hook_check(&hooked(Some(good), hook)), Some("kernel-hook"), "{hook:?}");
        assert_eq!(hook_check(&hooked(hook, Some(good))), Some("kernel-hook"), "{hook:?}");
    }
    let dir = hooked(Some(good), None);
    std::fs::create_dir(dir.path().join(HOOK.trim_start_matches('/'))).expect("mkdir");
    assert_eq!(hook_check(&dir), Some("kernel-hook"), "a directory");
}

/// Every unit that runs this program in the session names its one place.
#[test]
fn the_sessions_units_run_the_program_at_its_one_place() {
    let at = format!("/{}", crate::init_nixos::LINK_TARGET);
    let posture = include_str!("../../nails-init/src/posture.rs");
    let module = include_str!("hidden-module.nix");
    let check = include_str!("init-check.nix");
    assert!(posture.contains(&format!("ExecStop={at} refence\n")));
    assert!(module.contains(&format!("\"{at} listen\"")));
    assert!(check.contains(&format!("\"{at} listen\"")));
    for text in [posture, module, check] {
        assert!(!text.contains("sbin/nails-kexec"), "the old name runs nothing");
    }
}

#[test]
fn nails_init_is_checked_where_nails_init_reads_itself() {
    assert_eq!(NAILS_INIT, nails_init::hook::NAILS_INIT);
}

/// The fixture directory of the golden configuration.
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

/// The bytes a string of lower-case hex digits says.
fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2) && text.bytes().all(|b| b.is_ascii_hexdigit()), "hex");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2).expect("two digits"), 16).expect("hex"))
        .collect()
}

/// A fake sysfs of the inputs' disk (8:0, hardware), its partition (8:3)
/// and the volume's device-mapper device (252:0, `volume`) of `len` sectors.
fn golden_sysfs(
    capacity: u64,
    number: u64,
    start: u64,
    sectors: u64,
    len: u64,
) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    let root = dir.path();
    let nodes = [
        ("pci0/sda", "8:0", capacity, None, None),
        ("pci0/sda/sda3", "8:3", sectors, Some((number, start)), None),
        ("virtual/dm-0", "252:0", len, None, Some("volume")),
    ];
    for dir in ["dev/block", "class/block"] {
        std::fs::create_dir_all(root.join(dir)).expect("mkdir");
    }
    for (path, dev, size, partition, dm) in nodes {
        let at = root.join("devices").join(path);
        std::fs::create_dir_all(&at).expect("mkdir");
        std::fs::write(at.join("dev"), format!("{dev}\n")).expect("write");
        std::fs::write(at.join("size"), format!("{size}\n")).expect("write");
        if path == "pci0/sda" {
            std::fs::create_dir_all(at.join("device")).expect("mkdir");
        }
        if let Some((number, start)) = partition {
            std::fs::write(at.join("partition"), format!("{number}\n")).expect("write");
            std::fs::write(at.join("start"), format!("{start}\n")).expect("write");
        }
        if let Some(name) = dm {
            std::fs::create_dir_all(at.join("dm")).expect("mkdir");
            std::fs::write(at.join("dm/name"), format!("{name}\n")).expect("write");
        }
        std::os::unix::fs::symlink(&at, root.join("dev/block").join(dev)).expect("symlink");
        let name = Path::new(path).file_name().expect("a name");
        std::os::unix::fs::symlink(&at, root.join("class/block").join(name)).expect("symlink");
    }
    dir
}

#[test]
fn the_configuration_equals_the_harness_golden_file_for_the_same_inputs() {
    // The fence lane's harness writes entry.conf from the same inputs
    // (nix/kexec-tests/py/tests/test_conf.py): the two compositions meet in
    // one file.
    let inputs = std::fs::read_to_string(format!("{FIXTURES}/entry-inputs.txt")).expect("inputs");
    let (mut session, mut disk, mut table, mut first) = ([0; 16], Vec::new(), "", Vec::new());
    let mut rtc = 0;
    let mut lists: [Vec<String>; 5] = Default::default();
    for line in inputs.lines().filter(|line| !line.is_empty() && !line.starts_with('#')) {
        let (key, value) = line.split_once(' ').expect("a key and a value");
        match key {
            "session" => session = unhex(value).try_into().expect("16 bytes"),
            "disk" => {
                disk = value.split(' ').map(|n| n.parse::<u64>().expect("a number")).collect()
            }
            "table" => table = value,
            "first" => first = unhex(value),
            "rtc" => rtc = value.parse().expect("seconds"),
            "rtcmodule" => lists[0].push(value.into()),
            "module" => lists[1].push(value.into()),
            "provider" => lists[2].push(value.into()),
            "noprovider" => lists[3].push(value.into()),
            "nobind" => lists[4].push(value.into()),
            _ => panic!("an unknown input line: {key}"),
        }
    }
    let words: Vec<&str> = table.splitn(4, ' ').collect();
    let [start, len, kind, params] = words[..] else { panic!("a table line") };
    let len: u64 = len.parse().expect("a length");
    let [capacity, number, part_start, sectors] = disk[..] else { panic!("a disk line") };
    let dir = golden_sysfs(capacity, number, part_start, sectors, len);
    let sys = Sysfs { root: dir.path().to_path_buf() };
    let volume = nails_fence::sysfs::DevNum::parse("252:0").expect("a device number");
    let read = |dev| {
        assert_eq!(dev, volume, "only the volume is device-mapper");
        Ok(vec![nails_fence::dm::DmTarget {
            start: start.parse().expect("a start"),
            len,
            kind: kind.into(),
            params: Secret::new(params.as_bytes().to_vec()),
        }])
    };
    let stack = stack::read(&sys, read, volume).expect("the stack");
    let start = kernel::PROFILE_INIT.to_string();
    let conf = configuration((session, rtc), stack, first, start, lists);
    let written = conf::write(&conf).expect("the configuration");
    let golden = std::fs::read(format!("{FIXTURES}/entry.conf")).expect("the golden file");
    assert!(
        written.expose() == golden.as_slice(),
        "the entry's configuration differs from the harness's"
    );
}

#[test]
fn a_clock_that_does_not_read_refuses_and_names_a_program_that_holds_it() {
    let busy = clock_unread(&io::Error::from_raw_os_error(libc::EBUSY));
    assert_eq!(busy.id, "clock");
    assert!(busy.text.contains("another program holds the hardware clock open"), "{busy}");
    let invalid = clock_unread(&io::Error::from_raw_os_error(libc::EINVAL));
    assert_eq!(invalid.id, "clock");
    assert!(invalid.text.starts_with("the hardware clock does not read"), "{invalid}");
    let refused = formed(100, Duration::ZERO, Err(io::Error::from_raw_os_error(libc::ENOENT)));
    assert_eq!(refused.expect_err("no reading").id, "clock");
}

#[test]
fn the_formed_reading_must_have_moved_with_the_time_since_the_first() {
    let secs = Duration::from_secs;
    // A clock that kept time, or gained more (a sleep, a correction forward).
    assert_eq!(formed(1000, secs(30), Ok(1030)), Ok(1030));
    assert_eq!(formed(1000, Duration::from_millis(30_999), Ok(1030)), Ok(1030));
    assert_eq!(formed(1000, secs(30), Ok(5000)), Ok(5000));
    // Within the slack of whole seconds dropped and a small correction.
    assert_eq!(formed(1000, secs(30), Ok(1028)), Ok(1028));
    assert_eq!(formed(1000, secs(1), Ok(1000)), Ok(1000));
    assert_eq!(formed(1000, secs(2), Ok(1000)), Ok(1000));
    // A clock that stands, runs slow or was set back refuses.
    for (elapsed, now) in [(30, 1027), (30, 1000), (3, 1000), (0, 999), (30, 0)] {
        let refused = formed(1000, secs(elapsed), Ok(now)).expect_err("behind");
        assert_eq!(refused.id, "clock", "{elapsed} {now}");
        assert!(refused.text.contains(&format!("in {elapsed} s")), "{refused}");
        assert!(refused.text.contains("restart it once"), "{refused}");
    }
    // No overflow at the ends of the range.
    assert_eq!(formed(u64::MAX, secs(u64::MAX), Ok(u64::MAX)).expect_err("behind").id, "clock");
    assert_eq!(formed(0, secs(3), Ok(u64::MAX)), Ok(u64::MAX));
}

/// The body of `enter` in this crate's source, from its line to the next
/// top-level function.
fn enter_source() -> String {
    let source = include_str!("activate.rs");
    let start = source.find("\nfn enter(").expect("enter");
    let rest = source.get(start + 1..).expect("the body");
    let end = rest.find("\n}\n").expect("its end");
    rest.get(..end).expect("the body").to_string()
}

#[test]
fn enter_refuses_an_unread_clock_before_the_mute_and_forms_the_reading_before_the_write() {
    // enter has no unit test of its own (it needs the real machine): this
    // pins that its two clock steps stay where the docs put them.
    let body = enter_source();
    let at = |needle: &str| body.find(needle).unwrap_or_else(|| panic!("enter lost {needle}"));
    let first = at("clock::read(Path::new(clock::RTC)).map_err(|e| clock_unread(&e))?");
    assert!(first < at("mute_crashes()?"), "the first reading comes before the mute");
    assert!(first < at("confirm("), "and before the question");
    let formed_at = at("formed(before, read_at.elapsed(), clock::read(Path::new(clock::RTC)))");
    assert!(at("close::close(") < formed_at, "the second reading comes after the close");
    assert!(formed_at < at("conf::write(&conf)"), "and before the configuration forms");
    assert!(
        body.contains("configuration((session, rtc),"),
        "the configuration carries the formed reading"
    );
}

const RELEASE: &str = "6.12.57+deb13-amd64";
const UTS: &str = "#1 SMP PREEMPT_DYNAMIC Debian 6.12.57-1 (2025-11-05)";
const PROC_VERSION: &str = "Linux version 6.12.57+deb13-amd64 (dk@debian.org) (gcc 14, ld 2.44) #1 SMP PREEMPT_DYNAMIC Debian 6.12.57-1 (2025-11-05)\n";

/// An x86 boot image whose header names `version`.
fn boot_image(version: &str) -> Vec<u8> {
    let mut bytes = vec![0u8; 0x200 + 0x3c0 + version.len() + 64];
    bytes[0x202..0x206].copy_from_slice(b"HdrS");
    bytes[0x20e..0x210].copy_from_slice(&0x3c0u16.to_le_bytes());
    bytes[0x5c0..0x5c0 + version.len()].copy_from_slice(version.as_bytes());
    bytes
}

/// A Debian-like tree: `release`'s modules index, its image in `boot` (if
/// `image`), and systemd.
fn debian(release: &str, image: Option<&str>) -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("a directory");
    let tree = dir.path().join("usr/lib/modules").join(release);
    std::fs::create_dir_all(&tree).expect("mkdir");
    std::fs::write(tree.join("modules.dep"), "").expect("write");
    std::fs::create_dir_all(dir.path().join("boot")).expect("mkdir");
    if let Some(version) = image {
        let at = dir.path().join(format!("boot/vmlinuz-{release}"));
        std::fs::write(at, boot_image(version)).expect("write");
    }
    let systemd = dir.path().join("usr/lib/systemd/systemd");
    std::fs::create_dir_all(systemd.parent().expect("a parent")).expect("mkdir");
    std::fs::write(&systemd, "").expect("write");
    std::fs::set_permissions(&systemd, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    dir
}

fn opened(dir: &tempfile::TempDir) -> File {
    File::from(kernel::open_root(dir.path()).expect("open"))
}

#[test]
fn under_lockdown_only_the_running_release_can_boot() {
    let decoy = debian(RELEASE, Some(&format!("{RELEASE} (dk@debian.org) {UTS}")));
    let found = running_kernel_in(opened(&decoy), RELEASE, UTS, PROC_VERSION, None);
    assert_eq!(found.expect("the running kernel").0.release, RELEASE);
    let same = running_kernel_in(opened(&decoy), RELEASE, UTS, PROC_VERSION, Some(RELEASE));
    assert!(same.is_ok());
    let other = running_kernel_in(opened(&decoy), RELEASE, UTS, PROC_VERSION, Some("6.12.58"));
    assert_eq!(other.err().map(|r| r.id), Some("kernel-release"));
}

#[test]
fn under_lockdown_the_decoys_kernel_boots_the_volumes_system() {
    let decoy = debian(RELEASE, Some(&format!("{RELEASE} (dk@debian.org) {UTS}")));
    // The volume has its own, older kernel, which must not be the one taken.
    let volume = debian(RELEASE, None);
    let older = volume.path().join("usr/lib/modules/6.12.48+deb13-amd64");
    std::fs::create_dir_all(&older).expect("mkdir");
    std::fs::write(older.join("modules.dep"), "").expect("write");
    std::fs::write(
        volume.path().join("boot/vmlinuz-6.12.48+deb13-amd64"),
        boot_image("6.12.48+deb13-amd64 #1"),
    )
    .expect("write");
    let running = |wanted: Option<&str>| {
        running_kernel_in(opened(&decoy), RELEASE, UTS, PROC_VERSION, wanted)
    };
    let (k, start, view) = pick(&opened(&volume), true, None, running).expect("picked");
    assert_eq!(k.release, RELEASE);
    assert_eq!(start, kernel::FHS_INIT);
    assert!(view.is_some(), "the modules are read through the decoy's copy");
    let (k, _, view) = pick(&opened(&volume), false, None, |_| unreachable!()).expect("picked");
    assert_eq!(k.release, "6.12.48+deb13-amd64", "without lockdown the volume's own");
    assert!(view.is_none());
}

#[test]
fn under_lockdown_a_volume_without_the_running_release_is_refused() {
    let decoy = debian(RELEASE, Some(&format!("{RELEASE} (dk@debian.org) {UTS}")));
    let volume = debian("6.12.48+deb13-amd64", None);
    let running = |wanted: Option<&str>| {
        running_kernel_in(opened(&decoy), RELEASE, UTS, PROC_VERSION, wanted)
    };
    let refused = pick(&opened(&volume), true, None, running).err().map(|r| r.id);
    assert_eq!(refused, Some("kernel-modules"));
}

#[test]
fn securityfs_is_told_by_its_file_system_type() {
    let dir = tempfile::tempdir().expect("a directory");
    assert!(!securityfs_at(dir.path()));
    assert!(!securityfs_at(Path::new("/proc")));
    assert!(!securityfs_at(&dir.path().join("missing")));
    // The mount table, read on its own, says where it is mounted.
    let mounts = std::fs::read_to_string("/proc/self/mounts").expect("the mount table");
    let listed = mounts.lines().any(|line| {
        let fields: Vec<&str> = line.split(' ').collect();
        fields.get(1) == Some(&"/sys/kernel/security") && fields.get(2) == Some(&"securityfs")
    });
    assert_eq!(securityfs_at(Path::new("/sys/kernel/security")), listed);
}

#[test]
fn the_attached_storage_is_judged_before_the_question_and_again_after_it() {
    let source = include_str!("activate.rs");
    let enter = source.find("fn enter(").expect("enter");
    let body = &source[enter..];
    let calls: Vec<usize> = body.match_indices("attached::check(").map(|(at, _)| at).collect();
    let at = |call: &str| body.find(call).expect(call);
    let [before, after] = calls.as_slice() else { panic!("two calls: {calls:?}") };
    assert!(*before < at("confirm(&decoy"));
    assert!(at("confirm(&decoy") < *after);
    assert!(*after < at("close::close("));
}

#[test]
fn the_graphics_are_judged_before_the_question_and_the_close() {
    let source = include_str!("activate.rs");
    let enter = source.find("fn enter(").expect("enter");
    let at = |call: &str| enter + source[enter..].find(call).expect(call);
    assert!(at("gpu::check(") < at("confirm(&decoy"));
    assert!(at("gpu::check(") < at("close::close("));
}

#[test]
fn the_firmware_is_judged_before_the_question_and_the_close() {
    let source = include_str!("activate.rs");
    let enter = source.find("fn enter(").expect("enter");
    let at = |call: &str| enter + source[enter..].find(call).expect(call);
    assert!(at("firmware::check(") < at("confirm(&decoy"));
    assert!(at("firmware::check(") < at("close::close("));
}

#[test]
fn the_header_is_judged_on_the_volume_partition_before_the_question_and_the_close() {
    let source = include_str!("activate.rs");
    let enter = source.find("fn enter(").expect("enter");
    let at = |call: &str| enter + source[enter..].find(call).expect(call);
    let call = "accepts.refuse(&volume.root, say)?";
    let judged = "to_accept(&sys, (stack.disk, stack.range.partition), &root)?";
    assert!(at(judged) < at(call));
    assert!(at("let text = volume::settings(root.as_fd())?;") < at(call));
    assert!(at(call) < at("confirm(&decoy"));
    assert!(at(call) < at("close::close("));
}

#[test]
fn the_settings_are_read_whole_and_the_network_mode_judged_before_the_question() {
    let source = include_str!("activate.rs");
    let enter = source.find("fn enter(").expect("enter");
    let at = |call: &str| enter + source[enter..].find(call).expect(call);
    let read = "let settings = settings::read(&text)?;";
    let fits = "network::check(root.as_fd(), settings.network, &start)?";
    assert!(at("let text = volume::settings(root.as_fd())?;") < at(read));
    assert!(at(read) < at("to_accept(&sys, (stack.disk, stack.range.partition), &root)?"));
    assert!(at("pick(&root, locked, wanted, running_kernel)?") < at(fits));
    assert!(at(fits) < at("confirm(&decoy"));
    assert!(at(fits) < at("close::close("));
}

/// A fake cryptsetup in a directory of its own: it exits 0 when the shell's
/// test `want` holds, and 1 otherwise. It runs no other program, since the
/// `PATH` it gets need not lead to one here.
fn fake_cryptsetup(want: &str) -> (tempfile::TempDir, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("a directory");
    let fake = dir.path().join("cryptsetup");
    let body = format!(
        "#!/bin/sh\n[ \"$*\" = 'refresh --disable-keyring -- data' ] || exit 2\n\
         {want} || exit 1\n"
    );
    std::fs::write(&fake, body).expect("the fake");
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).expect("its mode");
    (dir, fake)
}

/// Run the fake to its end. A fork in a test running beside this one can
/// hold the fake's write descriptor for a moment (ETXTBSY): run it again then.
fn ran(command: &mut std::process::Command) -> bool {
    for _ in 0..100 {
        match command.status() {
            Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(Duration::from_millis(20));
            }
            status => return status.expect("it ran").success(),
        }
    }
    panic!("the fake stayed busy")
}

/// A pseudo-terminal's other end, as a terminal stands in for the operator's.
#[allow(unsafe_code)]
fn terminal() -> std::fs::File {
    // SAFETY: plain libc calls on a descriptor this test owns; ptsname's
    // buffer is copied before any other call.
    unsafe {
        let master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(master >= 0, "no pseudo-terminal");
        assert_eq!(libc::grantpt(master), 0);
        assert_eq!(libc::unlockpt(master), 0);
        let name = std::ffi::CStr::from_ptr(libc::ptsname(master)).to_owned();
        // The master stays open for the test's life: the other end lives.
        std::mem::forget(std::os::fd::OwnedFd::from_raw_fd(master));
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(std::path::Path::new(std::ffi::OsStr::from_bytes(name.as_bytes())))
            .expect("the terminal's end")
    }
}

/// From a pipe (the window's helper, `printf yes |`) cryptsetup reads
/// `/dev/null`, never the answer meant for the question.
#[test]
fn the_keyring_refresh_reads_no_passphrase_from_a_pipe() {
    let (_dir, fake) = fake_cryptsetup("[ /proc/$$/fd/0 -ef /dev/null ]");
    let (reader, mut writer) = std::io::pipe().expect("a pipe");
    writer.write_all(b"yes\n").expect("the answer");
    let (mut command, terminal) = refresh_command(&fake, "data", reader.into());
    assert!(!terminal);
    assert!(ran(&mut command), "cryptsetup read the pipe");
}

/// On the operator's terminal cryptsetup asks there.
#[test]
fn the_keyring_refresh_asks_on_a_terminal() {
    let (_dir, fake) = fake_cryptsetup("[ -t 0 ]");
    let (mut command, terminal) = refresh_command(&fake, "data", terminal().into());
    assert!(terminal);
    assert!(ran(&mut command), "cryptsetup did not get the terminal");
}

/// cryptsetup reads the passphrase, so nothing of the caller's environment
/// (`sudo -E`, a root shell) reaches it. Cargo gives every test the variable
/// looked for here.
#[test]
fn the_keyring_refresh_hands_over_no_environment() {
    assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
    let clean = "[ \"$PATH $LC_ALL ${CARGO_MANIFEST_DIR-none}\" = '/usr/sbin:/usr/bin C none' ]";
    let (_dir, fake) = fake_cryptsetup(clean);
    let input = std::fs::File::open("/dev/null").expect("no input");
    let (mut command, _) = refresh_command(&fake, "data", input.into());
    assert!(ran(&mut command), "cryptsetup got the caller's environment");
}

#[test]
fn a_kernel_that_builds_in_a_kept_out_module_is_refused_as_its_tree_is_read() {
    let tree = |listed: &'static str| {
        move |name: &str| -> Result<String, Refusal> {
            assert_eq!(name, "modules.builtin");
            Ok(listed.to_string())
        }
    };
    assert!(builtin_of(tree("kernel/fs/ext4/ext4.ko\n")).is_ok());
    let refused = builtin_of(tree("kernel/drivers/firmware/google/gsmi.ko\n")).unwrap_err();
    assert_eq!(refused.id, "platform");
}

/// A kernel without `pci_stub`, such as Ubuntu's 6.8 with no
/// `linux-modules-extra`, has to be refused: the closure of the needed modules
/// refuses one that is missing only where it is marked as required.
#[test]
fn the_stub_is_a_module_the_entry_cannot_do_without() {
    let source = include_str!("activate.rs");
    let resolve = source.find("fn resolve(").expect("resolve");
    let at = |text: &str| resolve + source[resolve..].find(text).expect(text);
    let needs = at("let mut needs = vec![(\"pci_stub\".to_string(), true)];");
    assert!(needs < at("let needed = index.closure(&needs)?;"));
}

#[test]
fn the_session_posture_is_checked_before_the_question_and_the_close() {
    let source = include_str!("activate.rs");
    let enter = source.find("fn enter(").expect("enter");
    let at = |call: &str| enter + source[enter..].find(call).expect(call);
    assert!(at("platform::check_posture(") < at("confirm(&decoy"));
    assert!(at("platform::check_posture(") < at("close::close("));
    assert!(at("report::notices(") < at("confirm(&decoy"));
}

#[test]
fn the_decoys_clock_convention_is_read_from_adjtime_and_localtime() {
    let local = "0.0 0 0.0\n0\nLOCAL\n";
    let clock = clock_from(Some(local), Some("/usr/share/zoneinfo/Europe/Zurich"));
    assert_eq!(clock, "local Europe/Zurich\n");
    let clock = clock_from(Some("0.0 0 0.0\n0\nUTC\n"), Some("../usr/share/zoneinfo/Etc/UTC"));
    assert_eq!(clock, "utc Etc/UTC\n");
    assert_eq!(clock_from(None, None), "utc\n", "no adjtime is UTC, as hwclock reads it");
    assert_eq!(clock_from(Some("0\n0\n"), Some("/etc/zoneinfo/../../x")), "utc\n");
    assert_eq!(clock_from(None, Some("/somewhere/else")), "utc\n");
    assert_eq!(clock_from(None, Some("/usr/share/zoneinfo/Bad Zone")), "utc\n");
}

#[test]
fn only_a_system_that_is_not_nixos_gets_the_decoys_clock() {
    let decoy = || Ok("local\n".to_string());
    assert_eq!(clock_for(kernel::PROFILE_INIT, || panic!("not read for NixOS")).ok(), Some(None));
    let fhs = clock_for(kernel::FHS_INIT, decoy).expect("read");
    assert_eq!(fhs.as_deref(), Some("local\n"));
    let refused = clock_for(kernel::FHS_INIT, || Err(Refusal::new("unreadable", "x")));
    assert_eq!(refused.err().map(|r| r.id), Some("unreadable"));
}

#[test]
fn the_clock_is_read_from_an_etc_directory() {
    use std::os::unix::fs::symlink;
    let etc = tempfile::tempdir().expect("a directory");
    std::fs::write(etc.path().join("adjtime"), "0.0 0 0.0\n0\nLOCAL\n").expect("write");
    symlink("/usr/share/zoneinfo/Asia/Tokyo", etc.path().join("localtime")).expect("symlink");
    let dir = File::open(etc.path()).expect("open");
    assert_eq!(clock_in(dir.as_fd()).expect("read"), "local Asia/Tokyo\n");
    // A linked adjtime (NixOS's) or a FIFO is not read.
    std::fs::remove_file(etc.path().join("adjtime")).expect("unlink");
    symlink("static/adjtime", etc.path().join("adjtime")).expect("symlink");
    assert!(clock_in(dir.as_fd()).is_err());
    std::fs::remove_file(etc.path().join("adjtime")).expect("unlink");
    let mode = rustix::fs::Mode::from_raw_mode(0o600);
    rustix::fs::mknodat(
        rustix::fs::CWD,
        etc.path().join("adjtime"),
        rustix::fs::FileType::Fifo,
        mode,
        0,
    )
    .expect("mkfifo");
    assert!(clock_in(dir.as_fd()).is_err());
    std::fs::remove_file(etc.path().join("adjtime")).expect("unlink");
    std::fs::remove_file(etc.path().join("localtime")).expect("unlink");
    assert_eq!(clock_in(dir.as_fd()).expect("read"), "utc\n");
}

#[test]
fn the_entrys_zone_names_are_the_ones_nails_init_takes() {
    for name in ["UTC", "Europe/Zurich", "Etc/GMT+5", "", "/UTC", "a//b", "..", "a b", "Zürich"] {
        assert_eq!(zone_name(name), nails_init::zone::zone_name(name), "{name:?}");
    }
    assert_eq!(nails_init::zone::FILE, CLOCK_FILE);
}

/// A clone's kernel whose configuration would not start the lockdown module
/// is refused on a decoy not in lockdown, and only there and only for a
/// clone: under lockdown the running kernel boots, and a Nix profile boots
/// without the word.
#[test]
fn a_clone_kernel_without_the_lockdown_module_is_refused_early() {
    let volume = debian(RELEASE, Some(&format!("{RELEASE} (dk@debian.org) {UTS}")));
    let config = volume.path().join(format!("boot/config-{RELEASE}"));
    std::fs::write(&config, "# CONFIG_SECURITY_LOCKDOWN_LSM is not set\n").expect("write");
    let (k, start, _) = pick(&opened(&volume), false, None, |_| unreachable!()).expect("picked");
    let root = opened(&volume);
    let refused = clone_lockdown(root.as_fd(), &k, &start, false).err().map(|r| r.id);
    assert_eq!(refused, Some("kernel-lockdown-lsm"));
    assert!(clone_lockdown(root.as_fd(), &k, &start, true).is_ok());
    assert!(clone_lockdown(root.as_fd(), &k, kernel::PROFILE_INIT, false).is_ok());
    std::fs::write(&config, "CONFIG_SECURITY_LOCKDOWN_LSM=y\nCONFIG_LSM=\"lockdown,yama\"\n")
        .expect("write");
    assert!(clone_lockdown(root.as_fd(), &k, &start, false).is_ok());
}

/// The early lockdown refusal is called in `enter` right after the kernel
/// is picked, before the question and the close, and the command line is
/// composed for the init that kernel starts, not for a fixed one.
#[test]
fn the_clone_lockdown_check_runs_before_the_question_and_the_close() {
    let source = include_str!("activate.rs");
    let enter = source.find("fn enter(").expect("enter");
    let at = |call: &str| enter + source[enter..].find(call).expect(call);
    let call = at("clone_lockdown(root.as_fd(), &k, &start, locked)?;");
    assert!(at("pick(&root, locked") < call);
    assert!(call < at("confirm(&decoy"));
    assert!(call < at("close::close("));
    let compose = &source[at("nails_fence::cmdline::compose(")..];
    let compose = &compose[..compose.find(");").expect("its end")];
    assert!(compose.ends_with("&start"), "{compose:?}");
}

/// A `/sys/class/nvme` of controllers `(name, PCI address, vendor, device)`.
fn nvme_class(controllers: &[(&str, &str, &str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    let class = dir.path().join("class/nvme");
    std::fs::create_dir_all(&class).expect("mkdir");
    for (name, address, vendor, device) in controllers {
        let function = dir.path().join("devices/pci0000:00").join(address);
        std::fs::create_dir_all(function.join(name)).expect("mkdir");
        std::fs::write(function.join("vendor"), format!("{vendor}\n")).expect("write");
        std::fs::write(function.join("device"), format!("{device}\n")).expect("write");
        std::fs::create_dir_all(class.join(name)).expect("mkdir");
        std::os::unix::fs::symlink(&function, class.join(name).join("device")).expect("link");
    }
    dir
}

#[test]
fn every_other_nvme_controller_becomes_a_nobind_line() {
    let dir = nvme_class(&[
        ("nvme0", "0000:00:04.0", "0x1b36", "0x0010"),
        ("nvme1", "0000:00:05.0", "0x1b36", "0x0010"),
        ("nvme2", "0000:03:00.0", "0x144d", "0xa808"),
    ]);
    let class = dir.path().join("class/nvme");
    assert_eq!(
        others(&class, "nvme0").expect("read"),
        ["0000:00:05.0 1b36:0010", "0000:03:00.0 144d:a808"]
    );
    let alone = nvme_class(&[("nvme0", "0000:00:04.0", "0x1b36", "0x0010")]);
    assert!(others(&alone.path().join("class/nvme"), "nvme0").expect("read").is_empty());
}

#[test]
fn an_nvme_controller_that_cannot_be_kept_unbound_refuses() {
    // Two controllers on one PCI function: keeping one from its driver
    // keeps both.
    let dir = nvme_class(&[("nvme0", "0000:00:04.0", "0x1b36", "0x0010")]);
    let class = dir.path().join("class/nvme");
    std::fs::create_dir_all(class.join("nvme1")).expect("mkdir");
    let function = dir.path().join("devices/pci0000:00/0000:00:04.0");
    std::os::unix::fs::symlink(&function, class.join("nvme1/device")).expect("link");
    assert_eq!(others(&class, "nvme0").expect_err("refused").id, "nvme-other");
    // A controller that is no PCI function (a fabrics one).
    let dir = nvme_class(&[("nvme0", "0000:00:04.0", "0x1b36", "0x0010")]);
    let class = dir.path().join("class/nvme");
    let fabrics = dir.path().join("devices/virtual/nvme-fabrics/ctl");
    std::fs::create_dir_all(&fabrics).expect("mkdir");
    std::fs::create_dir_all(class.join("nvme1")).expect("mkdir");
    std::os::unix::fs::symlink(&fabrics, class.join("nvme1/device")).expect("link");
    assert_eq!(others(&class, "nvme0").expect_err("refused").id, "nvme-other");
    // A vendor that does not read, a device link that is gone, no class.
    let dir = nvme_class(&[
        ("nvme0", "0000:00:04.0", "0x1b36", "0x0010"),
        ("nvme1", "0000:00:05.0", "0x1b36", "0x0010"),
    ]);
    let class = dir.path().join("class/nvme");
    std::fs::remove_file(dir.path().join("devices/pci0000:00/0000:00:05.0/vendor")).expect("rm");
    assert_eq!(others(&class, "nvme0").expect_err("refused").id, "nvme-other");
    std::fs::remove_file(class.join("nvme1/device")).expect("rm");
    assert_eq!(others(&class, "nvme0").expect_err("refused").id, "nvme-other");
    let none = tempfile::tempdir().expect("a directory");
    assert_eq!(others(&none.path().join("class/nvme"), "nvme0").expect_err("no").id, "nvme-other");
}

#[test]
fn another_nvme_controller_behind_vmd_refuses_before_the_close() {
    let dir = nvme_class(&[
        ("nvme0", "0000:00:04.0", "0x1b36", "0x0010"),
        ("nvme1", "10000:e2:00.0", "0x144d", "0xa808"),
    ]);
    let class = dir.path().join("class/nvme");
    let refused = others(&class, "nvme0").expect_err("refused");
    assert_eq!(refused.id, "nvme-other");
    assert!(refused.text.contains("VMD"), "{}", refused.text);
    // The volume's own controller behind VMD is not this refusal's.
    let own = nvme_class(&[("nvme0", "10000:e2:00.0", "0x144d", "0xa808")]);
    assert!(others(&own.path().join("class/nvme"), "nvme0").expect("read").is_empty());
}

/// A `/sys` whose `bus/pci/devices` holds the functions `(address, vendor,
/// class, device)`.
fn pci_functions(functions: &[(&str, &str, &str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    for (address, vendor, class, device) in functions {
        let function = dir.path().join("bus/pci/devices").join(address);
        std::fs::create_dir_all(&function).expect("mkdir");
        for (name, value) in [("vendor", vendor), ("class", class), ("device", device)] {
            std::fs::write(function.join(name), format!("{value}\n")).expect("write");
        }
    }
    dir
}

#[test]
fn every_nvidia_display_function_and_its_slots_audio_become_nobind_lines() {
    let dir = pci_functions(&[
        ("0000:00:02.0", "0x8086", "0x030000", "0x9bc4"),
        ("0000:00:1f.3", "0x8086", "0x040380", "0x06c8"),
        ("0000:01:00.0", "0x10de", "0x030200", "0x1f91"),
        ("0000:01:00.1", "0x10de", "0x040300", "0x10fa"),
        // USB-C on the GPU's slot, and NVIDIA audio on a slot of its own.
        ("0000:01:00.2", "0x10de", "0x0c0330", "0x1ad8"),
        ("0000:02:00.1", "0x10de", "0x040300", "0x10fa"),
        ("0000:03:00.0", "0x10de", "0x030000", "0x2504"),
    ]);
    assert_eq!(
        nvidia(dir.path()).expect("read"),
        ["0000:01:00.0 10de:1f91", "0000:01:00.1 10de:10fa", "0000:03:00.0 10de:2504"]
    );
    let none = pci_functions(&[("0000:00:02.0", "0x8086", "0x030000", "0x9bc4")]);
    assert!(nvidia(none.path()).expect("read").is_empty());
}

#[test]
fn an_nvidia_function_that_does_not_read_refuses() {
    for missing in ["vendor", "class", "device"] {
        let dir = pci_functions(&[("0000:01:00.0", "0x10de", "0x030200", "0x1f91")]);
        std::fs::remove_file(dir.path().join("bus/pci/devices/0000:01:00.0").join(missing))
            .expect("rm");
        assert_eq!(nvidia(dir.path()).expect_err(missing).id, "unreadable", "{missing}");
    }
    // An NVIDIA function under a name that is no PCI address.
    let dir = pci_functions(&[("01:00.0", "0x10de", "0x030200", "0x1f91")]);
    assert_eq!(nvidia(dir.path()).expect_err("no address").id, "unreadable");
    let none = tempfile::tempdir().expect("a directory");
    assert_eq!(nvidia(none.path()).expect_err("no bus").id, "unreadable");
}

/// The listing reads the decoy's own command line: the composed hidden
/// line has already dropped every word the listing must show.
#[test]
fn the_listing_names_the_decoys_dropped_words() {
    let source = include_str!("activate.rs");
    let enter = source.find("fn enter(").expect("enter");
    let at = |call: &str| enter + source[enter..].find(call).expect(call);
    assert!(
        at("let decoy = read(\"/proc/cmdline\")?;")
            < at("confirm(&decoy, &listed, &MODPROBE_DIRS, update)?;")
    );
    let decoy = "quiet mitigations=off nvme_core.io_timeout=30 i8042.debug=1";
    let hidden =
        nails_fence::cmdline::compose(decoy, ",nvme,vmd", nails_fence::cmdline::PROFILE_INIT);
    assert_eq!(words::dropped_words(decoy), ["mitigations=off", "i8042.debug=1"]);
    assert!(words::dropped_words(&hidden).iter().all(|w| !w.contains("i8042")));
}

/// Real mounts in a user and mount namespace (the kernel lane).
mod kernel_tests {
    use super::*;
    use nails_core::test_support::{Rerun, ScratchTmpfs};

    #[test]
    fn a_volume_mounted_read_only_refuses_the_entry_at_its_attempt() {
        let _ = Rerun::new(nails_core::test_path!(
            a_volume_mounted_read_only_refuses_the_entry_at_its_attempt
        ))
        .in_user_mount_ns()
        .run(|| {
            let volume = ScratchTmpfs::new("");
            let key = journal::Key {
                running: "6.12.41".into(),
                entered: "6.18.2".into(),
                firmware: "1.31.0".into(),
            };
            // Writable, the attempt is taken.
            let root = File::open(volume.path()).expect("open the volume");
            journal::write_attempt(root.as_fd(), &key)
                .expect("a writable volume takes the attempt");
            drop(root);
            nix::mount::mount(
                None::<&str>,
                volume.path(),
                None::<&str>,
                nix::mount::MsFlags::MS_REMOUNT | nix::mount::MsFlags::MS_RDONLY,
                None::<&str>,
            )
            .expect("remount the volume read-only");
            let root = File::open(volume.path()).expect("open the volume");
            let refusal = journal::write_attempt(root.as_fd(), &key).unwrap_err();
            assert_eq!(refusal.id, "journal-write", "{}", refusal.text);
            assert!(refusal.text.contains("entry journal"), "{}", refusal.text);
            // Nothing was added to the journal.
            let (past, _) = journal::read(root.as_fd()).expect("read the journal");
            assert_eq!(past.matches("attempted").count(), 1, "{past}");
        });
    }
}

#[test]
fn the_window_before_the_entry_is_judged_in_the_checks_and_the_marks_again_before_the_close() {
    let source = include_str!("activate.rs");
    let check = source.find("\nfn check(").expect("check");
    let check_body = &source[check..check + source[check..].find("\n}\n").expect("its end")];
    assert!(
        check_body
            .contains("refused.extend(pre_entry::check(pre_entry::target(root, volume.dev)?)?);")
    );
    let enter = source.find("fn enter(").expect("enter");
    let at = |call: &str| enter + source[enter..].find(call).expect(call);
    assert!(at("check(&volume)?") < at("mute_crashes()?"), "every refusal before the mute");
    assert!(at("check(&volume)?") < at("confirm(&decoy"));
    let marks = at("pre_entry::marks(target)?");
    assert!(at("confirm(&decoy") < marks, "the marks again after the question");
    assert!(marks < at("close::close("), "and before the close");
}

/// A close that fails takes the attempt back, which was made before it.
#[test]
fn a_close_that_fails_takes_the_attempt_back() {
    let body = include_str!("activate.rs").split_once("\nfn enter(").expect("enter").1;
    let line = body.lines().find(|line| line.contains("close::close(")).expect("the close");
    assert!(line.contains(".map_err(|e| journal::take_back(&volume, e))?;"), "{line}");
    let at = |piece: &str| body.find(piece).unwrap_or_else(|| panic!("no {piece}"));
    assert!(at("write_attempt(root.as_fd(), &key)?") < at("close::close("));
}

/// The copy of the mounts every read before the close goes through holds the
/// volume's mount too: it is taken before the first look at this system, and
/// gone before the close, whose device would stay in use otherwise.
#[test]
fn the_quiet_copy_covers_every_read_and_is_gone_before_the_close() {
    let source = include_str!("activate.rs");
    let body = source.split_once("\nfn enter(").expect("enter").1;
    let at = |piece: &str| body.find(piece).unwrap_or_else(|| panic!("no {piece}"));
    assert!(at("let quiet = quiet()?;") < at("volume::of_program(origin)?"));
    assert!(at("confirm(&decoy") < at("drop(quiet);"));
    assert!(at("drop(quiet);") < at("close::close("));
}
