// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::Cancel;
use crate::finish::{Ended, Machine, finish};
use crate::tests_child::{child, is_child, tool};
use nails_enter::guard::{ARM_WITHIN, Act, POLL, decide, watch};
use nails_fence::limit::Limited;
use nails_sys::tools::Outcome;
use rustix::process::{Signal, getpid, kill_process, kill_process_group, setpgid};
use std::cell::{Cell, RefCell};

fn never() -> Option<bool> {
    panic!("logind is asked only while systemd is not stopping and no SIGTERM came")
}

#[test]
fn a_stopping_system_is_a_shutdown_under_way_whatever_logind_answers() {
    assert_eq!(seen(false, Some("stopping\n"), never), Seen::Preparing(true));
    assert_eq!(seen(true, Some("stopping\n"), never), Seen::TermWhileStopping);
    assert_eq!(seen(true, Some("  stopping  "), never), Seen::TermWhileStopping);
}

#[test]
fn otherwise_a_sigterm_counts_then_logind() {
    assert_eq!(seen(true, Some("running\n"), never), Seen::Term);
    assert_eq!(seen(true, Some("stoppingx"), never), Seen::Term);
    assert_eq!(seen(true, None, never), Seen::Term);
    assert_eq!(seen(false, Some("degraded"), || Some(true)), Seen::Preparing(true));
    assert_eq!(seen(false, Some("running"), || Some(false)), Seen::Preparing(false));
    assert_eq!(seen(false, None, || None), Seen::NoAnswer);
}

/// More looks than any test needs: a guard still looking then never ends.
const LOOKS: usize = 10_000;

/// What one look finds: a SIGTERM so far, systemd's state, logind's answer.
type Look = (bool, Option<&'static str>, Option<bool>);

/// Run the guard over the looks of `script`, one per [`POLL`], through
/// [`seen`] and the guard's own [`watch`], with `loaded` for what
/// `kexec_loaded` reads when the guard stops. Past the script, logind does
/// not answer; past [`LOOKS`] looks, the test fails.
fn watched(script: &[Look], loaded: io::Result<bool>) -> (End, usize) {
    let at = Cell::new(0usize);
    let end = watch(
        || {
            assert!(at.get() < LOOKS, "the guard never ended");
            let (term, state, logind) =
                script.get(at.get()).copied().unwrap_or((false, None, None));
            at.set(at.get() + 1);
            seen(term, state, || logind)
        },
        || loaded,
        || POLL * u32::try_from(at.get()).expect("a count"),
        || {},
    );
    (end, at.get())
}

const RUNNING: Look = (false, Some("running"), Some(false));
const STOPPING: Look = (false, Some("stopping"), None);
const STOPPING_TERM: Look = (true, Some("stopping"), None);

/// The race the flow cell met: the reboot asked, logind stopped before the
/// guard looked, then the session's SIGTERM. The guard arms on systemd's
/// state and leaves on the SIGTERM, however late it looks, and never
/// stops, though the image is loaded.
#[test]
fn a_shutdown_that_stops_logind_before_the_first_look_keeps_the_image() {
    let early = Duration::from_millis(300);
    let (armed, act) = decide(false, early, seen(false, Some("stopping"), || None));
    assert_eq!((armed, act), (true, Act::Wait));
    assert_eq!(decide(armed, early, seen(true, Some("stopping"), never)), (true, Act::Leave));
    let late = ARM_WITHIN + Duration::from_secs(5);
    assert_eq!(decide(armed, late, seen(true, Some("stopping"), never)), (true, Act::Leave));
    // Read alone, logind's silence and the SIGTERM would have stopped it,
    // and with the image loaded the machine would have powered off.
    assert_eq!(decide(false, late, Seen::NoAnswer), (false, Act::Stop));
    assert_eq!(decide(false, early, Seen::Term), (false, Act::Stop));
    assert_eq!(watched(&[RUNNING, STOPPING, STOPPING_TERM], Ok(true)), (End::Left, 3));
}

/// The session's SIGTERM, and systemd stopping, both before the guard's
/// first look: it arms and leaves in that one look, early or late.
#[test]
fn the_sessions_sigterm_during_the_shutdown_leaves_at_once() {
    assert_eq!(watched(&[STOPPING_TERM], Ok(true)), (End::Left, 1));
    for elapsed in [Duration::ZERO, ARM_WITHIN, ARM_WITHIN * 3] {
        let decided = decide(false, elapsed, seen(true, Some("stopping"), never));
        assert_eq!(decided, (true, Act::Leave), "{elapsed:?}");
    }
    let waiting = vec![STOPPING; 150];
    let script = [waiting.as_slice(), &[STOPPING_TERM]].concat();
    assert_eq!(watched(&script, Ok(true)), (End::Left, 151));
}

/// A SIGTERM while systemd is not stopping and the guard is not armed
/// stops the guard, whatever logind would have said, and so does no arming
/// in time: with no image loaded it ends, with one loaded it powers off.
#[test]
fn before_the_shutdown_a_sigterm_or_no_arming_stops() {
    assert_eq!(decide(false, Duration::ZERO, seen(true, Some("running"), never)).1, Act::Stop);
    let late = ARM_WITHIN;
    assert_eq!(decide(false, late, seen(false, Some("running"), || Some(false))).1, Act::Stop);
    for state in [Some("running"), Some("degraded"), Some("starting"), None] {
        let script = [RUNNING, (true, state, Some(true))];
        assert_eq!(watched(&script, Ok(false)), (End::Clean, 2), "{state:?}");
        assert_eq!(watched(&script, Ok(true)), (End::PowerOff, 2), "{state:?}");
    }
    let script = vec![RUNNING; 400];
    assert_eq!(watched(&script, Ok(false)), (End::Clean, 301));
    assert_eq!(watched(&script, Ok(true)), (End::PowerOff, 301));
}

/// Armed by a stopping system, the guard stops once systemd no longer
/// reports stopping and logind reports no shutdown: the shutdown was
/// cancelled or failed, and the image it would have booted is still loaded,
/// so the machine powers off.
#[test]
fn an_armed_guard_powers_off_when_logind_reports_the_shutdown_gone() {
    let script = [STOPPING, STOPPING, (false, Some("running"), Some(false))];
    assert_eq!(watched(&script, Ok(true)), (End::PowerOff, 3));
    assert_eq!(watched(&script, Ok(false)), (End::Clean, 3));
    let script = [(false, Some("running"), Some(true)), (false, Some("degraded"), Some(false))];
    assert_eq!(watched(&script, Ok(true)), (End::PowerOff, 2));
}

/// Every way to a stop powers off when the guard cannot read whether a
/// kernel is loaded.
#[test]
fn a_stop_that_cannot_read_the_loaded_flag_powers_off() {
    let cancelled = vec![STOPPING, (false, Some("running"), Some(false))];
    let sigterm = vec![(true, Some("running"), None)];
    for script in [cancelled, sigterm, vec![RUNNING; 301]] {
        let unreadable = watched(&script, Err(io::Error::other("unreadable")));
        assert_eq!(unreadable, (End::PowerOff, script.len()), "{script:?}");
    }
}

/// The guard's read of whether a kernel is loaded is the kernel's own flag,
/// read as nails-enter's `load` reads it, and nothing else: a read of a
/// file, with no kexec call. On a test machine nothing is loaded, so the
/// read says so.
#[test]
fn the_guards_read_says_what_kexec_loaded_says() {
    let flag = load::loaded(Path::new(load::KEXEC_LOADED));
    assert_eq!(image().ok(), flag.ok());
}

/// A machine that records its power-off, for [`ended`].
#[derive(Clone, Default)]
struct Off(Arc<std::sync::Mutex<Vec<&'static str>>>);

impl Off {
    fn acts(&self) -> Vec<&'static str> {
        self.0.lock().expect("the acts").clone()
    }
}

impl Power for Off {
    fn sync(&self) {
        self.0.lock().expect("the acts").push("sync");
    }
    fn power_off(&self) -> io::Error {
        self.0.lock().expect("the acts").push("power-off");
        io::Error::other("fake")
    }
    fn clear_alarm(&self) {}
    fn limit(&self) -> Limited {
        std::sync::mpsc::channel().0
    }
}

/// The guard powers off for [`End::PowerOff`] alone, and sends its unload
/// only after a power-off that returned: never before it, and never for
/// another end.
#[test]
fn the_guard_powers_off_first_and_unloads_only_when_that_returned() {
    for end in [End::Left, End::Clean] {
        let off = Off::default();
        let acts = off.0.clone();
        let unload = move || {
            acts.lock().expect("the acts").push("unload");
            Ok(())
        };
        assert_eq!(ended(end, &off, unload), end);
        assert!(off.acts().is_empty(), "{end:?}: {:?}", off.acts());
    }
    let off = Off::default();
    let acts = off.0.clone();
    let unload = move || {
        acts.lock().expect("the acts").push("unload");
        Err(io::Error::other("busy"))
    };
    assert_eq!(ended(End::PowerOff, &off, unload), End::PowerOff);
    assert_eq!(off.acts(), ["sync", "power-off", "unload"]);
}

#[test]
fn a_look_reads_the_flag_then_the_state_then_logind() {
    let order = RefCell::new(Vec::new());
    let step = |name: &'static str| order.borrow_mut().push(name);
    let looked = |term: bool, state: &str| {
        order.borrow_mut().clear();
        let seen = look(
            || {
                step("flag");
                term
            },
            || {
                step("state");
                Some(state.to_string())
            },
            || {
                step("logind");
                Some(false)
            },
        );
        (seen, order.borrow().clone())
    };
    assert_eq!(looked(false, "running"), (Seen::Preparing(false), vec!["flag", "state", "logind"]));
    assert_eq!(looked(true, "running"), (Seen::Term, vec!["flag", "state"]));
    assert_eq!(looked(false, "stopping\n"), (Seen::Preparing(true), vec!["flag", "state"]));
    assert_eq!(looked(true, "stopping\n"), (Seen::TermWhileStopping, vec!["flag", "state"]));
    assert_eq!(look(|| false, || None, || None), Seen::NoAnswer);
}

/// A guard whose first state query answers `first` and, while `systemctl`
/// is still running, gets the shutdown's SIGTERM; every later query answers
/// `stopping`. The image is loaded. `state_first` reads the flag after the
/// state, as the guard once did. Returns how it ended and how many state
/// queries it made.
fn sigterm_during_the_query(first: &str, logind: Option<bool>, state_first: bool) -> (End, usize) {
    let term = Cell::new(false);
    let queries = Cell::new(0usize);
    let paused = Cell::new(0u32);
    let state = || {
        assert!(queries.get() < LOOKS, "the guard never ended");
        queries.set(queries.get() + 1);
        if queries.get() == 1 {
            term.set(true);
            return Some(first.to_string());
        }
        Some("stopping".to_string())
    };
    let end = watch(
        || {
            if state_first {
                let state = state();
                seen(term.get(), state.as_deref(), || logind)
            } else {
                look(|| term.get(), state, || logind)
            }
        },
        || Ok(true),
        || POLL * paused.get(),
        || paused.set(paused.get() + 1),
    );
    (end, queries.get())
}

/// The shutdown begins during a look: PID 1 answers, and the session's
/// SIGTERM lands before `systemctl` has ended. The flag, read before the
/// query, is still clear: the guard waits (armed when the answer was
/// `stopping` or logind's `true`), sees the SIGTERM with `stopping` in the
/// next look, and leaves. Whatever PID 1 and logind answered, it never
/// stops.
#[test]
fn a_sigterm_that_lands_during_the_state_query_never_stops_the_guard() {
    for first in ["stopping", "running", "degraded"] {
        for logind in [None, Some(true), Some(false)] {
            let ended = sigterm_during_the_query(first, logind, false);
            assert_eq!(ended, (End::Left, 2), "{first} {logind:?}");
        }
    }
}

/// Why the flag comes first: read after the state, the same SIGTERM meets
/// the `running` PID 1 answered before the shutdown began, and the guard
/// stops and powers off the machine the shutdown is about to take into the
/// image.
#[test]
fn read_after_the_state_the_same_sigterm_would_have_powered_off() {
    for logind in [None, Some(true), Some(false)] {
        let ended = sigterm_during_the_query("running", logind, true);
        assert_eq!(ended, (End::PowerOff, 1), "{logind:?}");
    }
    assert_eq!(sigterm_during_the_query("stopping", None, true), (End::Left, 1));
}

/// A fake guard: the shell script `body`, in a directory of its own.
fn fake(body: &str) -> (tempfile::TempDir, Command) {
    let dir = tempfile::tempdir().expect("a directory");
    let path = tool(dir.path(), "guard", body);
    (dir, Command::new(path))
}

/// Start the fake guard `body`, waiting up to `within`: how it went, and
/// how long it took.
fn started(body: &str, within: Duration) -> (io::Result<Child>, Duration) {
    let (_dir, guard) = fake(body);
    let begun = Instant::now();
    let started = start(guard, within);
    (started, begun.elapsed())
}

/// The fake guard's report, as a line of shell.
fn ready() -> String {
    format!("printf '{}'", char::from(READY))
}

/// The guard gets the two tools `activate` found, and looks for none itself:
/// a lookup after the question would stamp the links on the way.
#[test]
fn the_guard_is_handed_its_tools_and_looks_for_none() {
    let vars = |guard: &Command| -> Vec<(String, String)> {
        let text = |s: &std::ffi::OsStr| s.to_str().expect("text").to_string();
        guard.get_envs().map(|(k, v)| (text(k), text(v.expect("a value")))).collect()
    };
    let (busctl, systemctl) = (Path::new("/x/busctl"), Path::new("/x/systemctl"));
    let pair = |name: &str, path: &Path| (name.to_string(), path.display().to_string());
    let both = [pair("BUSCTL", busctl), pair("SYSTEMCTL", systemctl)];
    assert_eq!(vars(&command(busctl, Some(systemctl))), both);
    assert_eq!(vars(&command(busctl, None)), both[..1]);
    assert!(!include_str!("guard.rs").contains("tools::find("));
}

/// End a started fake guard.
fn end(mut guard: Child) {
    guard.kill().expect("the guard ended");
    guard.wait().expect("the guard reaped");
}

#[test]
fn a_guard_that_reports_in_is_started_and_still_runs() {
    let (started, took) = started(&format!("{}; exec sleep 5 >/dev/null", ready()), REPORT_WITHIN);
    let mut guard = started.expect("it reported in");
    assert!(took < REPORT_WITHIN, "{took:?}");
    assert_eq!(guard.try_wait().expect("its status"), None, "it still runs");
    end(guard);
}

/// The guard runs in a process group of its own, with `/dev/null` for its
/// standard input and error, a pipe for its standard output, in `/`: the
/// fake reports in only when it finds all of that.
#[test]
fn the_guard_starts_in_its_own_group_with_null_streams_and_the_report_pipe() {
    let body = format!(
        "[ \"$(cut -d' ' -f5 /proc/$$/stat)\" = \"$$\" ] || exit 1\n\
         [ \"$(readlink /proc/$$/fd/0)\" = /dev/null ] || exit 1\n\
         [ \"$(readlink /proc/$$/fd/2)\" = /dev/null ] || exit 1\n\
         case \"$(readlink /proc/$$/fd/1)\" in pipe:*) ;; *) exit 1 ;; esac\n\
         [ \"$(readlink /proc/$$/cwd)\" = / ] || exit 1\n{}",
        ready()
    );
    let (started, _) = started(&body, REPORT_WITHIN);
    started.expect("it found its group, streams and directory").wait().expect("it ended");
}

/// A guard that dies before it reports in, of a hangup or otherwise, is
/// refused at once: the pipe ends, and the wait does not run out.
#[test]
fn a_guard_that_dies_before_it_reports_in_is_refused_at_once() {
    for body in ["exit 0", "kill -HUP $$; kill -KILL $$", "exec true"] {
        let (started, took) = started(body, REPORT_WITHIN);
        let error = started.expect_err(body);
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{body}: {error}");
        assert_eq!(error.to_string(), "it ended before it reported in", "{body}");
        assert!(took < Duration::from_secs(2), "{body}: {took:?}");
    }
}

#[test]
fn a_guard_that_never_reports_in_is_refused_once_the_wait_runs_out() {
    let within = Duration::from_millis(300);
    let (started, took) = started("exec sleep 3", within);
    let error = started.expect_err("no report");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
    assert!(took >= within && took < Duration::from_secs(2), "{took:?}");
}

#[test]
fn a_guard_that_writes_another_byte_or_cannot_start_is_refused() {
    let (started, _) = started("printf 'x'", REPORT_WITHIN);
    assert_eq!(started.expect_err("another byte").kind(), io::ErrorKind::InvalidData);
    let missing = Command::new("/nonexistent/guard");
    assert_eq!(
        start(missing, REPORT_WITHIN).expect_err("no program").kind(),
        io::ErrorKind::NotFound
    );
}

/// A guard that could not take Ctrl+Alt+Del from systemd is refused with
/// nothing loaded, and the refusal names the keys.
#[test]
fn a_guard_that_could_not_take_the_keys_is_refused_and_says_why() {
    let (started, _) = started(&format!("printf '{}'", char::from(NO_KEYS)), REPORT_WITHIN);
    let error = started.expect_err("no keys").to_string();
    assert!(error.contains("Ctrl+Alt+Del") && error.contains("cad_pid"), "{error}");
    assert_eq!(report_of(&Ok(())), READY);
    assert_eq!(report_of(&Err(io::Error::other("read-only"))), NO_KEYS);
}

/// The kernel is told to send Ctrl+Alt+Del to the guard. A file that is
/// not there is not made, and one that takes no write is an error: the
/// guard then reports no [`READY`].
#[test]
fn the_guard_takes_ctrl_alt_del_from_pid_1() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join("cad_pid");
    std::fs::write(&file, "1\n").expect("the kernel's file");
    take_keys(&file, 4242).expect("taken");
    assert!(std::fs::read_to_string(&file).expect("read").starts_with("4242"));
    take_keys(&dir.path().join("none"), 4242).expect_err("no such file");
    assert_eq!(std::fs::read_dir(dir.path()).expect("listed").count(), 1, "nothing was made");
    take_keys(dir.path(), 4242).expect_err("a directory takes no write");
}

/// The keys go back to PID 1 only when the guard stops with no kernel
/// loaded, where this system runs on, and only while the kernel still names
/// this guard. A guard that leaves for the shutdown keeps them, or a press
/// late in the shutdown would reach systemd again, and so does one that
/// powers off. The guard of a later entry that holds them by now keeps them.
#[test]
fn the_keys_go_back_only_when_the_guard_stops_with_nothing_loaded() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join("cad_pid");
    for (end, named, left) in [
        (End::Left, "4242\n", "4242\n"),
        (End::PowerOff, "4242\n", "4242\n"),
        (End::Clean, "4243\n", "4243\n"),
        (End::Clean, "14242\n", "14242\n"),
        (End::Clean, "4242\n", "1"),
    ] {
        std::fs::write(&file, named).expect("the kernel's file");
        give_back(end, &file, 4242);
        assert_eq!(std::fs::read_to_string(&file).expect("read"), left, "{end:?} {named:?}");
    }
    // A file that does not read is let go: the stop goes on.
    give_back(End::Clean, &dir.path().join("none"), 4242);
    assert_eq!(std::fs::read_dir(dir.path()).expect("listed").count(), 1, "nothing was made");
}

/// A refusal before the load does not stop the guard. It ends at its own
/// limit with nothing loaded and no shutdown seen, and gives the keys back.
#[test]
fn a_refused_entry_gets_the_keys_back_at_the_guards_limit() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join("cad_pid");
    std::fs::write(&file, "4242\n").expect("the kernel's file");
    let now = Cell::new(Duration::ZERO);
    let pause = || now.set(now.get() + POLL);
    let end = watch(|| Seen::Preparing(false), || Ok(false), || now.get(), pause);
    assert_eq!(now.get(), ARM_WITHIN);
    give_back(end, &file, 4242);
    assert_eq!(std::fs::read_to_string(&file).expect("read"), "1", "{end:?}");
}

/// Wait until `guard` is in the state `what` names, without taking that
/// state from it.
fn wait_until(guard: &Child, what: WaitIdOptions) {
    let pid = WaitId::Pid(Pid::from_child(guard));
    let seen = waitid(pid, what | WaitIdOptions::NOWAIT).expect("its state");
    assert!(seen.is_some(), "{what:?}");
}

/// Send `signal` to the started `guard` alone.
fn signal(guard: &Child, signal: Signal) {
    kill_process(Pid::from_child(guard), signal).expect("the signal sent");
}

/// A started guard is alive while it runs, gone while it is stopped (and
/// alive again once continued), and gone once it ended: as a zombie, which
/// the look reaps, and after that.
#[test]
fn a_guard_that_ended_or_is_stopped_is_not_alive() {
    let (_dir, guard) = fake(&format!("{}; exec sleep 30 >/dev/null", ready()));
    let mut guard = start(guard, REPORT_WITHIN).expect("it reported in");
    assert!(alive(&mut guard), "it runs");
    signal(&guard, Signal::STOP);
    wait_until(&guard, WaitIdOptions::STOPPED);
    assert!(!alive(&mut guard), "a stopped guard cannot unload");
    assert!(!alive(&mut guard), "the look leaves the stop to be seen again");
    signal(&guard, Signal::CONT);
    wait_until(&guard, WaitIdOptions::CONTINUED);
    assert!(alive(&mut guard), "a continued guard runs again");
    signal(&guard, Signal::KILL);
    wait_until(&guard, WaitIdOptions::EXITED);
    assert!(!alive(&mut guard), "a zombie is gone");
    // The look reaped it: no child of that pid is left to wait for.
    let pid = WaitId::Pid(Pid::from_child(&guard));
    let left = waitid(pid, WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT);
    assert_eq!(left.map(|found| found.is_some()), Err(rustix::io::Errno::CHILD), "not reaped");
    assert!(!alive(&mut guard), "and stays gone once the look reaped it");
}

/// The look for a stop: none found reads as running; a stop found, or any
/// error, as gone.
#[test]
fn a_stop_or_an_error_of_the_look_reads_as_gone() {
    use rustix::io::Errno;
    assert!(unstopped::<(), Errno>(Ok(None)));
    assert!(!unstopped::<(), Errno>(Ok(Some(()))));
    for error in [Errno::CHILD, Errno::INTR, Errno::INVAL] {
        assert!(!unstopped::<(), _>(Err(error)), "{error:?}");
    }
}

/// A guard that ends of itself right after its report is gone too.
#[test]
fn a_guard_that_ends_after_its_report_is_not_alive() {
    let (_dir, guard) = fake(&ready());
    let mut guard = start(guard, REPORT_WITHIN).expect("it reported in");
    wait_until(&guard, WaitIdOptions::EXITED);
    assert!(!alive(&mut guard));
}

#[test]
fn the_report_comes_only_from_a_group_of_its_own_and_ends_the_pipe() {
    let output = child("guard::tests::child_reports_in", "");
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout.iter().filter(|&&byte| byte == READY).count(), 1, "{output:?}");
    assert_eq!(output.stdout.last(), Some(&READY), "nothing after the report: {output:?}");
    let output = child("guard::tests::child_does_not_report_in", "");
    assert!(output.status.success(), "{output:?}");
    assert!(!output.stdout.contains(&READY), "{output:?}");
}

/// The standard output is `/dev/null` now.
fn out_is_null() {
    let out = std::fs::read_link("/proc/self/fd/1").expect("the standard output");
    assert_eq!(out, Path::new("/dev/null"));
}

#[test]
#[ignore = "the_report_comes_only_from_a_group_of_its_own_and_ends_the_pipe runs it in a child"]
fn child_reports_in() {
    if is_child() {
        setpgid(None, None).expect("a group of its own");
        report_in(READY).expect("reported");
        out_is_null();
    }
}

#[test]
#[ignore = "the_report_comes_only_from_a_group_of_its_own_and_ends_the_pipe runs it in a child"]
fn child_does_not_report_in() {
    if is_child() {
        report_in(READY).expect_err("in the test program's group");
        out_is_null();
    }
}

#[test]
fn the_guard_ignores_a_hangup_and_an_interrupt_and_reads_sigterm() {
    let output = child("guard::tests::child_signals", "");
    assert!(output.status.success(), "{output:?}");
}

/// Whether a shell started now outlives a SIGHUP and a SIGINT it sends
/// itself: whether it inherited both as ignored.
fn a_child_ignores_hangups() -> bool {
    let output = Command::new("/bin/sh")
        .args(["-c", "kill -HUP $$; kill -INT $$; echo alive"])
        .output()
        .expect("the shell ran");
    output.stdout == b"alive\n"
}

#[test]
#[ignore = "the_guard_ignores_a_hangup_and_an_interrupt_and_reads_sigterm runs it in a child"]
fn child_signals() {
    if is_child() {
        use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
        let term = signals().expect("the guard's signals");
        for signal in [SIGHUP, SIGINT] {
            signal_hook::low_level::raise(signal).expect("raised");
        }
        assert!(!term.load(Ordering::SeqCst), "a hangup or an interrupt is no SIGTERM");
        assert!(a_child_ignores_hangups(), "a tool the guard starts ignores both too");
        signal_hook::low_level::raise(SIGTERM).expect("raised");
        assert!(term.load(Ordering::SeqCst));
    }
}

/// The end of `activate` with the guard a fake started for real ([`start`])
/// and looked at for real ([`alive`]), and every other act recorded only.
/// The fake marks a file and reports in; the load checks that the guard
/// reported in and still runs. With `ending`, the act named there sends the
/// guard that signal and waits until it took it.
struct Race<'a> {
    cancel: &'a Cancel,
    guard: &'a Path,
    mark: &'a Path,
    started: Option<Child>,
    acts: Vec<&'static str>,
    ending: Option<(&'static str, Signal)>,
}

impl Race<'_> {
    fn act(&mut self, act: &'static str) {
        self.acts.push(act);
        let Some((at, sent)) = self.ending else { return };
        let Some(guard) = self.started.as_ref().filter(|_| at == act) else { return };
        signal(guard, sent);
        let what =
            if sent == Signal::STOP { WaitIdOptions::STOPPED } else { WaitIdOptions::EXITED };
        wait_until(guard, what);
        self.ending = None;
    }
}

impl Machine for Race<'_> {
    fn cancelled(&self) -> bool {
        self.cancel.is_set()
    }
    fn kill_shells(&mut self) {
        self.act("kill");
    }
    fn start_guard(&mut self) -> io::Result<()> {
        self.acts.push("guard");
        let mut guard = Command::new(self.guard);
        guard.arg(self.mark);
        self.started = Some(start(guard, REPORT_WITHIN)?);
        Ok(())
    }
    fn guard_alive(&mut self) -> bool {
        self.acts.push("alive");
        self.started.as_mut().is_some_and(alive)
    }
    fn load(&mut self) -> io::Result<()> {
        let runs = self.started.as_mut().map(|guard| guard.try_wait().expect("its status"));
        assert_eq!(runs, Some(None), "a load with no guard running");
        assert!(self.mark.exists(), "a load before the guard reported in");
        self.acts.push("load");
        Ok(())
    }
    fn zero_ram_disk(&mut self) {
        self.act("zero");
    }
    fn hold_restart(&mut self) -> io::Result<()> {
        self.acts.push("hold");
        Ok(())
    }
    fn restart_held(&mut self) -> bool {
        self.acts.push("held");
        true
    }
    fn arm_restart(&mut self) -> bool {
        self.acts.push("arm");
        true
    }
    fn ask_power_off(&mut self) -> Outcome {
        self.acts.push("reboot");
        Outcome::Done
    }
    fn unload(&mut self) -> io::Result<bool> {
        self.acts.push("unload");
        Ok(false)
    }
}

/// How many ends each race runs.
const RACES: usize = 40;

/// In a process group of its own, send SIGHUP to that group without pause,
/// as the terminal's hangup reaches `activate`'s, while `RACES` ends start
/// their guards. Returns how many ends were handed and how many refused.
fn race(cancel: &Cancel) -> (usize, usize) {
    setpgid(None, None).expect("a group of its own");
    let group = getpid();
    let dir = tempfile::tempdir().expect("a directory");
    let body = format!(": > \"$1\" && {} && exec sleep 5 >/dev/null", ready());
    let guard = tool(dir.path(), "guard", &body);
    let stop = Arc::new(AtomicBool::new(false));
    let hammer = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut sent = 0usize;
            while !stop.load(Ordering::SeqCst) {
                kill_process_group(group, Signal::HUP).expect("a hangup sent");
                sent += 1;
                std::thread::yield_now();
            }
            sent
        })
    };
    let (mut handed, mut refused) = (0, 0);
    for at in 0..RACES {
        let mark = dir.path().join(format!("reported-{at}"));
        let mut m = Race {
            cancel,
            guard: &guard,
            mark: &mark,
            started: None,
            acts: Vec::new(),
            ending: None,
        };
        match finish(&mut m) {
            Ended::Handed => handed += 1,
            Ended::Refused(why) => {
                assert_eq!(m.acts, ["hold", "guard", "zero", "unload"], "{}", why.text);
                assert!(why.text.contains("did not report in"), "{}", why.text);
                refused += 1;
            }
            Ended::PowerOff(why) => panic!("a power-off: {}", why.text),
        }
        if let Some(guard) = m.started {
            end(guard);
        }
    }
    stop.store(true, Ordering::SeqCst);
    assert!(hammer.join().expect("the hangups") > 0);
    assert!(!cancel.is_set(), "a hangup is no cancel");
    eprintln!("races: {handed} handed, {refused} refused");
    (handed, refused)
}

/// The race of the first shell kill's hangup with the guard's start: a
/// hangup that reaches `activate`'s process group while the guard is being
/// spawned, still in that group. With SIGHUP ignored, as `activate` sets
/// it, every guard lives and every end goes on with it; with SIGHUP handled,
/// as it once was, a hangup can end the guard before its `exec`, and that
/// end refuses with nothing loaded. In neither does a load happen without
/// a guard that reported in and runs.
#[test]
fn a_hangup_during_the_guards_start_never_leaves_a_load_without_a_live_guard() {
    for name in ["child_races_with_the_hangup_ignored", "child_races_with_the_hangup_handled"] {
        let output = child(&format!("guard::tests::{name}"), "");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{name}: {output:?}");
        let races = said.lines().find(|line| line.starts_with("races: "));
        eprintln!("{name}: {}", races.expect("the child's count"));
    }
}

#[test]
#[ignore = "a_hangup_during_the_guards_start_never_leaves_a_load_without_a_live_guard runs it in a child"]
fn child_races_with_the_hangup_ignored() {
    if is_child() {
        let cancel = Cancel::install().expect("the cancel");
        assert_eq!(race(&cancel), (RACES, 0), "an ignored hangup ends no guard");
    }
}

#[test]
#[ignore = "a_hangup_during_the_guards_start_never_leaves_a_load_without_a_live_guard runs it in a child"]
fn child_races_with_the_hangup_handled() {
    if is_child() {
        let cancel = Cancel::install().expect("the cancel");
        let sink = Arc::new(AtomicBool::new(false));
        signal_hook::flag::register(signal_hook::consts::SIGHUP, sink).expect("a handler");
        let (handed, refused) = race(&cancel);
        assert_eq!(handed + refused, RACES);
    }
}

/// The end with a guard started and looked at for real, killed (as root or
/// the OOM killer would) or stopped after its report: at the first kill,
/// the look before the load refuses with nothing loaded, the RAM disk
/// zeroed first; at the zeroing after the load, the look before the reboot
/// call powers off, and unloads first, since the guard that would power off
/// for the image is gone. Neither asks for the reboot.
#[test]
fn a_guard_killed_or_stopped_after_its_report_stops_the_end() {
    let dir = tempfile::tempdir().expect("a directory");
    let body = format!(": > \"$1\" && {} && exec sleep 30 >/dev/null", ready());
    let guard = tool(dir.path(), "guard", &body);
    let mark = dir.path().join("reported");
    let cancel = Cancel::default();
    for (at, sent) in [
        ("kill", Signal::KILL),
        ("kill", Signal::STOP),
        ("zero", Signal::KILL),
        ("zero", Signal::STOP),
    ] {
        let ending = Some((at, sent));
        let mut m = Race {
            cancel: &cancel,
            guard: &guard,
            mark: &mark,
            started: None,
            acts: Vec::new(),
            ending,
        };
        let ended = finish(&mut m);
        let case = format!("{at} {sent:?}");
        let acts = match (at, ended) {
            ("kill", Ended::Refused(why)) => {
                assert!(why.text.contains("stopped before the load"), "{case}: {}", why.text);
                vec!["hold", "guard", "kill", "alive", "zero", "unload"]
            }
            ("zero", Ended::PowerOff(why)) => {
                assert!(why.text.contains("stopped before the restart"), "{case}: {}", why.text);
                let mut acts = vec!["hold", "guard", "kill", "alive", "held", "load", "zero"];
                acts.extend(["kill", "alive", "alive", "unload"]);
                acts
            }
            (_, ended) => panic!("{case}: {ended:?}"),
        };
        assert_eq!(m.acts, acts, "{case}");
        end(m.started.take().expect("a started guard"));
    }
}

/// A report that cannot be read for another reason than its end says that
/// reason: a directory in the pipe's place polls as readable and fails the
/// read.
#[test]
fn a_report_that_cannot_be_read_says_why() {
    let directory = File::open("/").expect("the root directory");
    let report = PipeReader::from(std::os::fd::OwnedFd::from(directory));
    let error = reported(report, REPORT_WITHIN).expect_err("no report");
    assert_eq!(error.raw_os_error(), Some(libc::EISDIR), "{error}");
}

/// Tests that mount a tmpfs in a user and mount namespace.
mod kernel_tests {
    use super::*;
    use nails_core::test_support::Rerun;

    /// The guard reads the kernel's flag: a namespace of its own puts a
    /// file that says a kernel is loaded in its place, which loads none.
    #[test]
    fn the_guard_sees_a_loaded_kernel() {
        let _ = Rerun::new(nails_core::test_path!(the_guard_sees_a_loaded_kernel))
            .in_user_mount_ns()
            .run(|| {
                let flag = Path::new(load::KEXEC_LOADED);
                nix::mount::mount(
                    Some("tmpfs"),
                    flag.parent().expect("/sys/kernel"),
                    Some("tmpfs"),
                    nix::mount::MsFlags::empty(),
                    None::<&str>,
                )
                .expect("mount a tmpfs");
                std::fs::write(flag, "1\n").expect("write");
                assert_eq!(image().ok(), Some(true));
            });
    }
}
