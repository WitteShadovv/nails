// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

const HELD: &str = "sysinit.target loaded active active System Initialization\n\
    systemd-resolved.service loaded active running Network Name Resolution\n\
    systemd-networkd.service not-found inactive dead systemd-networkd.service\n";

#[test]
fn the_first_unit_stops_after_what_systemd_holds_and_names_nothing_else() {
    assert_eq!(before(HELD), ["shutdown.target", "sysinit.target", "systemd-resolved.service"]);
    let mapped = "systemd-cryptsetup@a\\x2db.service loaded active exited x\n\
        systemd-cryptsetup@old.service not-found inactive dead x\n\
        blk-availability.service loaded active exited x\n\
        cryptsetup.target loaded active active x\n";
    assert_eq!(
        before(mapped).get(2..),
        Some(&["systemd-cryptsetup@a\\x2db.service", "blk-availability.service"][..])
    );
    assert_eq!(before(""), ["shutdown.target", "sysinit.target"]);
}

/// Every unit that manages a card and has no default dependencies ends before
/// the card goes, or a server on the network misses its last word.
#[test]
fn the_first_unit_stops_after_every_early_manager_of_a_card() {
    let managers = [
        "systemd-networkd.service",
        "connman.service",
        "networking.service",
        "ifup@enp1s0.service",
        "netscript.service",
        "netscript@eth0.service",
    ];
    let held: String =
        managers.iter().map(|unit| format!("{unit} loaded active exited x\n")).collect();
    assert_eq!(before(&held).get(2..), Some(&managers[..]));
}

/// The whole call, word for word: `busctl` reads each value by its type.
#[test]
fn the_call_starts_the_first_unit_and_holds_the_second() {
    let names = Units::of(0x2a);
    assert_eq!(names.first, "run-0000002a.service");
    let args =
        start_args(&names, "/proc/7/exe", &["copy", VERB, "7", "/s", "/b"], &["shutdown.target"]);
    let said = args.join(" ");
    let call = "call org.freedesktop.systemd1 /org/freedesktop/systemd1 \
                org.freedesktop.systemd1.Manager StartTransientUnit ssa(sv)a(sa(sv)) ";
    let first = "run-0000002a.service fail 9 Type s notify \
                 ExecStart a(sasb) 1 /proc/7/exe 5 copy let-go 7 /s /b false \
                 TimeoutStartUSec t 5000000 TimeoutStopUSec t 20000000 \
                 CollectMode s inactive-or-failed DefaultDependencies b false \
                 Conflicts as 1 shutdown.target Before as 1 shutdown.target \
                 OnSuccess as 1 run-0000002a-1.service ";
    let last = "1 run-0000002a-1.service 6 Type s oneshot \
                CollectMode s inactive-or-failed DefaultDependencies b false \
                Requires as 1 systemd-poweroff.service After as 1 systemd-poweroff.service \
                SuccessAction s kexec-force";
    assert_eq!(said, format!("{call}{first}{last}"));
    assert!(!said.contains("kexec.target") && !said.contains("systemd-kexec"));
}

const UDEV: &str = "systemd-udevd.service loaded active running x\n\
    systemd-udevd-control.socket loaded active running x\n\
    systemd-udevd-varlink.socket loaded inactive dead x\n\
    systemd-udev-trigger.service loaded active exited x\n";

/// Its sockets go first, and what does not run is not asked for.
#[test]
fn systemd_udevd_is_stopped_with_its_sockets() {
    assert_eq!(udevd(UDEV), ["systemd-udevd-control.socket", "systemd-udevd.service"]);
    assert!(udevd(HELD).is_empty());
}

/// The card goes only after systemd-udevd: a systemd that does not list its
/// units, one that cannot be asked and a systemd-udevd that still runs are
/// errors, and the power-off stays an ordinary one. No tool but `systemctl`
/// is there to run: the message bus may be gone.
#[test]
fn a_udevd_that_may_still_run_is_an_error() {
    let dir = tempfile::tempdir().expect("a directory");
    let gone = dir.path().join("gone");
    let list = format!(
        "[ $1 = list-units ] || exit 1; [ -e {} ] && echo 'a.mount loaded active x' || printf '{UDEV}'",
        gone.display()
    );
    let lists = crate::tests_child::tool(dir.path(), "systemctl", &list);
    let mute = crate::tests_child::tool(dir.path(), "mute", "exit 0");
    let nowhere = dir.path().join("nowhere");
    let error = quiet(&mute, &nowhere).expect_err("no list");
    assert!(error.to_string().contains("which units it holds"), "{error}");
    assert!(quiet(&lists, &nowhere).is_err(), "nobody to ask");

    let socket = dir.path().join("private");
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("a socket");
    let server = std::thread::spawn({
        let gone = gone.clone();
        move || {
            // The first caller's systemd-udevd stays, the second's goes.
            for stops in [false, true] {
                let (mut stream, _) = listener.accept().expect("a caller");
                io::Write::write_all(&mut stream, b"OK 0\r\n").expect("greeted");
                let (mut said, mut read) = (Vec::new(), [0u8; 4096]);
                while let Ok(size @ 1..) = io::Read::read(&mut stream, &mut read) {
                    said.extend(read.iter().take(size));
                    let said = String::from_utf8_lossy(&said);
                    let control = said.find("systemd-udevd-control.socket");
                    let service = said.find("systemd-udevd.service");
                    if let (true, Some(control), Some(service)) = (stops, control, service) {
                        assert!(control < service, "the socket first");
                        std::fs::write(&gone, "").expect("gone");
                    }
                }
            }
        }
    });
    let error = quiet(&lists, &socket).expect_err("it stays");
    assert!(error.to_string().contains("did not stop"), "{error}");
    quiet(&lists, &socket).expect("stopped");
    server.join().expect("the server");
    quiet(&lists, &nowhere).expect("nothing runs, so nobody is asked");
}

#[test]
fn only_a_power_off_with_a_kernel_loaded_lets_the_network_go() {
    let off = "12 poweroff.target start waiting\n13 a.service stop running\n";
    let again = "12 reboot.target start waiting\n14 systemd-poweroff.service start waiting\n";
    assert!(powers_off(off));
    assert!(!powers_off(again));
    assert!(!powers_off("12 poweroff.target stop waiting\n"));
    assert!(!powers_off(""));
    let unread = || Err(io::Error::other("unread"));
    assert_eq!(stopped(true, Some(off), &Ok(true)), Stopped::LetGo);
    assert_eq!(stopped(true, Some(off), &Ok(false)), Stopped::Fail, "a plain restart would follow");
    assert_eq!(stopped(true, Some(off), &unread()), Stopped::Fail, "the power-off goes on");
    // Not armed, a power-off is somebody else's and gets no kexec either.
    let cases = [Some(again), Some(""), None].map(|jobs| (true, jobs));
    let unarmed = [Some(off), Some(again), Some(""), None].map(|jobs| (false, jobs));
    for (armed, jobs) in cases.into_iter().chain(unarmed) {
        let what = format!("armed {armed}, {jobs:?}");
        assert_eq!(stopped(armed, jobs, &Ok(true)), Stopped::PowerOff, "{what}: the keys stay");
        assert_eq!(stopped(armed, jobs, &unread()), Stopped::PowerOff, "{what}");
        assert_eq!(stopped(armed, jobs, &Ok(false)), Stopped::Fail, "{what}: nothing is loaded");
    }
}

/// An announcement counts for the guard's limit with no question asked. Then
/// it is kept while a shutdown is under way, and forgotten when none is or when
/// nobody answers.
#[test]
fn an_announcement_is_forgotten_after_the_guards_limit_unless_a_shutdown_is_under_way() {
    let at = Duration::from_secs(7);
    let none = || -> Option<bool> { panic!("logind is not asked") };
    let young = at + ARM_WITHIN - Duration::from_millis(1);
    for now in [at, young] {
        let kept = told(Told::At(at), false, now, || panic!("systemd is not asked"), none);
        assert_eq!(kept, Told::At(at), "{now:?}");
    }
    let old = at + ARM_WITHIN;
    let says = |state: Option<&str>| state.map(String::from);
    let ask = |state, logind| told(Told::At(at), false, old, || says(state), || logind);
    assert_eq!(ask(Some("running\n"), Some(false)), Told::Nothing);
    assert_eq!(ask(Some("degraded\n"), None), Told::Nothing, "no answer of logind");
    assert_eq!(ask(None, None), Told::Nothing, "no answer at all");
    assert_eq!(told(Told::At(at), false, old, || says(Some("stopping\n")), none), Told::Stopping);
    // A delay inhibitor holds the entry's shutdown for longer than the limit.
    assert_eq!(ask(Some("running\n"), Some(true)), Told::At(old));
    assert_eq!(ask(None, Some(true)), Told::At(old));
}

/// A system that was stopping is not asked again, however long that takes, and
/// a program that was told nothing asks nobody. A new signal counts anew after
/// one that was forgotten.
#[test]
fn a_stopping_system_keeps_the_announcement_and_a_new_signal_counts_anew() {
    let quiet = |was, signal, now| {
        told(was, signal, now, || panic!("systemd is not asked"), || panic!("nor is logind"))
    };
    let later = ARM_WITHIN * 100;
    assert_eq!(quiet(Told::Stopping, false, later), Told::Stopping);
    assert_eq!(quiet(Told::Nothing, false, later), Told::Nothing);
    assert_eq!(quiet(Told::Nothing, true, later), Told::At(later));
    let young = later + ARM_WITHIN / 2;
    assert_eq!(quiet(Told::At(later), false, young), Told::At(later), "a whole limit of its own");
    assert_eq!(quiet(Told::At(later), true, young), Told::At(young));
}

#[test]
fn systemd_names_the_first_units_program() {
    let path = "/org/freedesktop/systemd1/unit/run_2d1a2b3c4d_2eservice";
    assert_eq!(object("run-1a2b3c4d.service"), path);
    assert_eq!(main_pid("u 1234\n"), Some(1234));
    for said in ["u 0\n", "", "1234", "s \"1234\"", "u -1"] {
        assert_eq!(main_pid(said), None, "{said:?}");
    }
}

#[test]
fn the_program_waits_for_its_stop_and_leaves_with_an_entry_that_loaded_nothing() {
    let unread = || Err(io::Error::other("unread"));
    assert_eq!(next(false, true, || panic!("not asked")), Next::Wait);
    assert_eq!(next(false, false, || Ok(true)), Next::Wait, "the restart was asked for");
    assert_eq!(next(false, false, unread), Next::Wait);
    assert_eq!(next(false, false, || Ok(false)), Next::Leave);
    assert_eq!(next(true, false, || Ok(false)), Next::Stop);
}

#[test]
fn the_program_reports_in_over_the_socket_systemd_names() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("notify");
    let socket = std::os::unix::net::UnixDatagram::bind(&path).expect("a socket");
    report_in(path.as_os_str()).expect("reported");
    let mut said = [0u8; 16];
    let read = socket.recv(&mut said).expect("the report");
    assert_eq!(said.get(..read), Some(&b"READY=1"[..]));
    assert!(report_in(dir.path().join("none").as_os_str()).is_err());
}

/// Each way the start can fail is an error, on which the entry refuses with
/// nothing loaded: a systemd that does not list its units, one that does not
/// take the call, and a unit that never becomes active. One that is active,
/// with the second held, goes on.
#[test]
fn a_start_that_does_not_come_up_is_an_error() {
    let dir = tempfile::tempdir().expect("a directory");
    let tool = |name: &str, body: &str| crate::tests_child::tool(dir.path(), name, body);
    let (takes, refuses) = (tool("takes", "exit 0"), tool("refuses", "exit 1"));
    let error = start(&takes, Some(&refuses)).expect_err("no list");
    assert!(error.to_string().contains("which units it holds"), "{error}");
    let quiet = tool("quiet", "echo sysinit.target loaded active active S");
    let error = start(&refuses, Some(&quiet)).expect_err("not taken");
    assert!(error.to_string().contains("did not take it"), "{error}");
    let error = start(&takes, Some(&quiet)).expect_err("never active");
    assert!(error.to_string().contains("did not report in"), "{error}");
    assert!(start(&takes, None).is_err(), "no systemctl");
}

/// With a command in `systemd-poweroff.service` the power-off would win: the
/// entry refuses it with nothing loaded, and an answer that does not come too.
#[test]
fn a_power_off_that_runs_a_command_is_an_error() {
    let dir = tempfile::tempdir().expect("a directory");
    let tool = |name: &str, body: &str| crate::tests_child::tool(dir.path(), name, body);
    let units = dir.path().join("units");
    // The names are random: the call tells them.
    let note = format!(
        "for w; do case $w in run-*-1.service) echo $w loaded inactive dead x;; \
         run-*.service) echo $w loaded active running x;; esac; done > {}",
        units.display()
    );
    let list = format!(
        "echo sysinit.target loaded active active S; cat {} 2>/dev/null; exit 0",
        units.display()
    );
    let lists = tool("systemctl", &list);
    let pid = std::process::id();
    let bus = |name: &str, answer: &str| {
        let body = format!(
            "case \"$*\" in get-property*MainPID) echo u {pid};; get-property*) {answer};; \
             *) {note};; esac"
        );
        tool(name, &body)
    };
    let none = "a(sasbttttuii) 0\\n";
    let held = start(&bus("none", &format!("printf '{}'", none.repeat(6))), Some(&lists));
    let held = held.expect("held");
    assert!(held.names.last.ends_with("-1.service"));
    assert_eq!(held.program.pid(), pid);
    // A unit that takes a moment to come up is waited for.
    let looks = dir.path().join("looks");
    let late = format!(
        "echo x >> {0}; echo sysinit.target loaded active active S; \
         [ $(wc -l < {0}) -lt 3 ] || cat {1}",
        looks.display(),
        units.display()
    );
    let late = tool("late", &late);
    start(&bus("later", &format!("printf '{}'", none.repeat(6))), Some(&late)).expect("held");
    let nobody = tool("nobody", &format!("case $1 in get-property) echo u 0;; *) {note};; esac"));
    let error = start(&nobody, Some(&lists)).expect_err("no program").to_string();
    assert!(error.contains("did not name its program"), "{error}");
    let one = format!("printf '{}a(sasbttttuii) 1 \"/x\" 1 \"/x\"\\n'", none.repeat(5));
    for (name, answer) in [("one", one), ("five", format!("printf '{}'", none.repeat(5)))] {
        let error = start(&bus(name, &answer), Some(&lists)).expect_err(name).to_string();
        assert!(error.contains("runs a command"), "{name}: {error}");
    }
    let error = start(&bus("mute", "exit 1"), Some(&lists)).expect_err("no answer");
    assert!(error.to_string().contains("did not say what"), "{error}");
}

/// Being told ends a program that does not wait for it, which shows here that
/// the signal arrived, and that nobody else got it.
#[test]
fn arming_signals_the_units_program_and_fails_once_it_has_ended() {
    use std::os::unix::process::ExitStatusExt;
    let mut child = std::process::Command::new("sleep").arg("60").spawn().expect("a program");
    let program = ProcessHandle::open(child.id()).expect("its handle");
    let held = Held { names: Units::of(7), program };
    assert!(arm(&held));
    let ended = child.wait().expect("its end");
    assert_eq!(ended.signal(), Some(signal_hook::consts::SIGUSR1));
    assert!(!arm(&held), "nobody is there to be told");
}

#[test]
fn the_restart_is_held_only_while_the_first_unit_runs_and_the_second_is_loaded() {
    let dir = tempfile::tempdir().expect("a directory");
    let names = Units::of(7);
    let held = |list: &str| {
        let body = format!("printf '{list}'");
        alive(Some(&crate::tests_child::tool(dir.path(), "systemctl", &body)), &names)
    };
    let last = "run-00000007-1.service loaded inactive dead x\\n";
    assert!(held(&format!("run-00000007.service loaded active running x\\n{last}")));
    assert!(!held("run-00000007.service loaded active running x\\n"), "no second unit");
    for state in ["activating", "deactivating", "failed"] {
        assert!(!held(&format!("run-00000007.service loaded {state} x x\\n{last}")), "{state}");
    }
    assert!(!held(last));
}
