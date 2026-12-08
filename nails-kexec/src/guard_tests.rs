// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::Cancel;
use crate::finish::{Ended, Machine, finish};
use crate::tests_child::{child, is_child, tool};
use nails_enter::guard::{ARM_WITHIN, Act, POLL, decide, watch};
use nails_teardown::whole_root::tools::Outcome;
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
/// [`seen`] and the guard's own [`watch`], with an unload that only records
/// that it was asked. Past the script, logind does not answer; past
/// [`LOOKS`] looks, the test fails.
fn watched(
    script: &[Look],
    unload: io::Result<()>,
    loaded: io::Result<bool>,
) -> (End, usize, bool) {
    let at = Cell::new(0usize);
    let unloaded = Cell::new(false);
    let end = watch(
        || {
            assert!(at.get() < LOOKS, "the guard never ended");
            let (term, state, logind) =
                script.get(at.get()).copied().unwrap_or((false, None, None));
            at.set(at.get() + 1);
            seen(term, state, || logind)
        },
        || {
            unloaded.set(true);
            unload
        },
        || loaded,
        || POLL * u32::try_from(at.get()).expect("a count"),
        || {},
    );
    (end, at.get(), unloaded.get())
}

const RUNNING: Look = (false, Some("running"), Some(false));
const STOPPING: Look = (false, Some("stopping"), None);
const STOPPING_TERM: Look = (true, Some("stopping"), None);

/// The race the flow cell met: the reboot asked, logind stopped before the
/// guard looked, then the session's SIGTERM. The guard arms on systemd's
/// state and leaves on the SIGTERM, however late it looks, and never
/// unloads.
#[test]
fn a_shutdown_that_stops_logind_before_the_first_look_keeps_the_image() {
    let early = Duration::from_millis(300);
    let (armed, act) = decide(false, early, seen(false, Some("stopping"), || None));
    assert_eq!((armed, act), (true, Act::Wait));
    assert_eq!(decide(armed, early, seen(true, Some("stopping"), never)), (true, Act::Leave));
    let late = ARM_WITHIN + Duration::from_secs(5);
    assert_eq!(decide(armed, late, seen(true, Some("stopping"), never)), (true, Act::Leave));
    // Read alone, logind's silence and the SIGTERM would have unloaded.
    assert_eq!(decide(false, late, Seen::NoAnswer), (false, Act::Unload));
    assert_eq!(decide(false, early, Seen::Term), (false, Act::Unload));
    assert_eq!(
        watched(&[RUNNING, STOPPING, STOPPING_TERM], Ok(()), Ok(false)),
        (End::Left, 3, false)
    );
}

/// The session's SIGTERM, and systemd stopping, both before the guard's
/// first look: it arms and leaves in that one look, early or late.
#[test]
fn the_sessions_sigterm_during_the_shutdown_leaves_at_once() {
    assert_eq!(watched(&[STOPPING_TERM], Ok(()), Ok(false)), (End::Left, 1, false));
    for elapsed in [Duration::ZERO, ARM_WITHIN, ARM_WITHIN * 3] {
        let decided = decide(false, elapsed, seen(true, Some("stopping"), never));
        assert_eq!(decided, (true, Act::Leave), "{elapsed:?}");
    }
    let waiting = vec![STOPPING; 150];
    let script = [waiting.as_slice(), &[STOPPING_TERM]].concat();
    assert_eq!(watched(&script, Ok(()), Ok(false)), (End::Left, 151, false));
}

/// A SIGTERM while systemd is not stopping and the guard is not armed
/// unloads, whatever logind would have said.
#[test]
fn before_the_shutdown_a_sigterm_or_no_arming_unloads() {
    assert_eq!(decide(false, Duration::ZERO, seen(true, Some("running"), never)).1, Act::Unload);
    let late = ARM_WITHIN;
    assert_eq!(decide(false, late, seen(false, Some("running"), || Some(false))).1, Act::Unload);
    for state in [Some("running"), Some("degraded"), Some("starting"), None] {
        let script = [RUNNING, (true, state, Some(true))];
        assert_eq!(watched(&script, Ok(()), Ok(false)), (End::Unloaded, 2, true), "{state:?}");
    }
    let script = vec![RUNNING; 200];
    assert_eq!(watched(&script, Ok(()), Ok(false)), (End::Unloaded, 101, true));
}

/// Armed by a stopping system, the guard unloads once systemd no longer
/// reports stopping and logind reports no shutdown: the shutdown was
/// cancelled or failed.
#[test]
fn an_armed_guard_unloads_when_logind_reports_the_shutdown_gone() {
    let script = [STOPPING, STOPPING, (false, Some("running"), Some(false))];
    assert_eq!(watched(&script, Ok(()), Ok(false)), (End::Unloaded, 3, true));
    let script = [(false, Some("running"), Some(true)), (false, Some("degraded"), Some(false))];
    assert_eq!(watched(&script, Ok(()), Ok(false)), (End::Unloaded, 2, true));
}

/// Every way to an unload powers off when the unload fails, or leaves an
/// image loaded, or its result cannot be read.
#[test]
fn every_failed_unload_powers_off() {
    let cancelled = vec![STOPPING, (false, Some("running"), Some(false))];
    let sigterm = vec![(true, Some("running"), None)];
    for script in [cancelled, sigterm, vec![RUNNING; 101]] {
        let busy = watched(&script, Err(io::Error::other("busy")), Ok(false));
        assert_eq!(busy, (End::PowerOff, script.len(), true), "{script:?}");
        assert_eq!(watched(&script, Ok(()), Ok(true)).0, End::PowerOff, "{script:?}");
        let unreadable = watched(&script, Ok(()), Err(io::Error::other("unreadable")));
        assert_eq!(unreadable.0, End::PowerOff, "{script:?}");
    }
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
/// `stopping`. `state_first` reads the flag after the state, as the guard
/// once did. Returns how it ended, whether it unloaded, and how many state
/// queries it made.
fn sigterm_during_the_query(
    first: &str,
    logind: Option<bool>,
    state_first: bool,
) -> (End, bool, usize) {
    let term = Cell::new(false);
    let queries = Cell::new(0usize);
    let paused = Cell::new(0u32);
    let unloaded = Cell::new(false);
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
        || {
            unloaded.set(true);
            Ok(())
        },
        || Ok(false),
        || POLL * paused.get(),
        || paused.set(paused.get() + 1),
    );
    (end, unloaded.get(), queries.get())
}

/// The shutdown begins during a look: PID 1 answers, and the session's
/// SIGTERM lands before `systemctl` has ended. The flag, read before the
/// query, is still clear: the guard waits (armed when the answer was
/// `stopping` or logind's `true`), sees the SIGTERM with `stopping` in the
/// next look, and leaves. Whatever PID 1 and logind answered, it never
/// unloads.
#[test]
fn a_sigterm_that_lands_during_the_state_query_never_unloads() {
    for first in ["stopping", "running", "degraded"] {
        for logind in [None, Some(true), Some(false)] {
            let ended = sigterm_during_the_query(first, logind, false);
            assert_eq!(ended, (End::Left, false, 2), "{first} {logind:?}");
        }
    }
}

/// Why the flag comes first: read after the state, the same SIGTERM meets
/// the `running` PID 1 answered before the shutdown began, and the guard
/// unloads the image the shutdown is about to boot.
#[test]
fn read_after_the_state_the_same_sigterm_would_have_unloaded() {
    for logind in [None, Some(true), Some(false)] {
        let ended = sigterm_during_the_query("running", logind, true);
        assert_eq!(ended, (End::Unloaded, true, 1), "{logind:?}");
    }
    assert_eq!(sigterm_during_the_query("stopping", None, true), (End::Left, false, 1));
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
        report_in().expect("reported");
        out_is_null();
    }
}

#[test]
#[ignore = "the_report_comes_only_from_a_group_of_its_own_and_ends_the_pipe runs it in a child"]
fn child_does_not_report_in() {
    if is_child() {
        report_in().expect_err("in the test program's group");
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
        self.acts.push("zero");
    }
    fn unbind_network(&mut self) -> io::Result<()> {
        self.act("unbind");
        Ok(())
    }
    fn reboot(&mut self) -> Outcome {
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
                assert_eq!(m.acts, ["guard", "zero", "unload"], "{}", why.text);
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
/// zeroed first; at the unbind, after the load, the look before the reboot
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
        ("unbind", Signal::KILL),
        ("unbind", Signal::STOP),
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
                vec!["guard", "kill", "alive", "zero", "unload"]
            }
            ("unbind", Ended::PowerOff(why)) => {
                assert!(why.text.contains("stopped before the restart"), "{case}: {}", why.text);
                let mut acts = vec!["guard", "kill", "alive", "load", "zero", "unbind", "kill"];
                acts.extend(["alive", "alive", "unload"]);
                acts
            }
            (_, ended) => panic!("{case}: {ended:?}"),
        };
        assert_eq!(m.acts, acts, "{case}");
        end(m.started.take().expect("a started guard"));
    }
}
