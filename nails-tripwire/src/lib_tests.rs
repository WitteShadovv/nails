// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::cell::{Cell, RefCell};
use std::path::PathBuf;

pub(crate) const DISK: DevNum = DevNum { major: 252, minor: 0 };
pub(crate) const D0: DevNum = DevNum { major: 253, minor: 0 };

/// A `stat` line with `written` and `discarded` sectors.
fn line(written: u64, discarded: u64) -> String {
    format!("1 0 8 0 3 0 {written} 0 0 4 4 0 0 {discarded} 0 2 1")
}

fn c(written: u64) -> Counters {
    Counters { written, discarded: 0 }
}

pub(crate) fn base() -> Baseline {
    Baseline { disk: (DISK, c(1000)), d0: (D0, c(10)) }
}

/// A quiet sample with `disk` and `d0` sectors written since the
/// baseline.
fn quiet(disk: u64, d0: u64) -> Sample {
    Sample {
        d0: [c(10 + d0); 2],
        in_flight: [0, 0],
        disk: c(1000 + disk),
        max_sectors_kb: 128,
        counted: true,
    }
}

/// A sample under load: `in_flight` writes of `d0` at both reads.
fn busy(disk: u64, d0: u64, in_flight: u64) -> Sample {
    Sample { in_flight: [in_flight; 2], ..quiet(disk, d0) }
}

#[test]
fn stat_reads_written_and_discarded_sectors() {
    assert_eq!(stat(&line(77, 5)).unwrap(), Counters { written: 77, discarded: 5 });
    assert_eq!(stat(&format!("  {}\n", line(1, 0))).unwrap(), c(1));
}

#[test]
fn a_missing_or_bad_field_is_an_error_never_zero() {
    // The 11 fields of kernels before 4.18 and the 15 before 5.5.
    let short = "1 0 8 0 3 0 77 0 0 4 4";
    assert!(stat(short).is_err());
    assert!(stat("1 0 8 0 3 0 77 0 0 4 4 0 0 0 0").is_err());
    assert!(stat(&format!("{} 9", line(1, 0))).is_err());
    assert!(stat(&line(1, 0).replacen('8', "x", 1)).is_err());
    assert!(stat("").is_err());
    assert!(stat(&line(1, 0).replace('3', "-3")).is_err());
}

#[test]
fn in_flight_reads_the_writes_and_needs_both_fields() {
    assert_eq!(writes_in_flight("       3        7\n").unwrap(), 7);
    assert!(writes_in_flight("3").is_err());
    assert!(writes_in_flight("3 7 1").is_err());
    assert!(writes_in_flight("3 x").is_err());
}

#[test]
fn the_baseline_is_the_disk_then_d0() {
    let text = format!("252:0 {}\n253:0 {}\n", line(1000, 0), line(10, 0));
    assert_eq!(baseline(&text).unwrap(), base());
    assert!(baseline(&format!("252:0 {}\n", line(1000, 0))).is_err());
    assert!(baseline(&format!("{text}253:1 {}\n", line(0, 0))).is_err());
    assert!(baseline(&format!("252:0 {}\n253:0 1 2 3\n", line(1000, 0))).is_err());
    assert!(baseline(&format!("x {}\n253:0 {}\n", line(1000, 0), line(10, 0))).is_err());
}

#[test]
fn a_quiet_sample_needs_the_excess_exactly_zero() {
    let start = Seen::start(&base());
    let seen = judge(&base(), &start, &quiet(4096, 4096)).unwrap();
    assert_eq!(seen, Seen { disk: c(5096), d0: c(4106) });
    assert_eq!(judge(&base(), &start, &quiet(4097, 4096)), Err(Alarm::Excess));
    assert_eq!(judge(&base(), &start, &quiet(1, 0)), Err(Alarm::Excess));
    // The disk behind d0 cannot be: the counters can no longer tell.
    assert_eq!(judge(&base(), &start, &quiet(0, 8)), Err(Alarm::Excess));
}

#[test]
fn under_load_the_excess_is_bounded_by_the_writes_in_flight() {
    let start = Seen::start(&base());
    // Two writes in flight of at most 128 KiB each: 512 sectors.
    // Two writes in flight, each up to WRITE_FLOOR sectors: dm does not
    // split a write to the queue's 128 KiB.
    assert!(judge(&base(), &start, &busy(4096 + 64, 64, 2)).is_ok());
    assert_eq!(judge(&base(), &start, &busy(4097 + 64, 64, 2)), Err(Alarm::Excess));
    // The measured case: one 128 KiB write on a queue of 32 KiB requests
    // put 192 sectors on the disk ahead of d0.
    let small = Sample { max_sectors_kb: 32, ..busy(192, 0, 1) };
    assert!(judge(&base(), &start, &small).is_ok());
    // A queue whose requests pass the floor bounds by its own limit.
    let large = Sample { max_sectors_kb: 4096, ..busy(8192, 0, 1) };
    assert!(judge(&base(), &start, &large).is_ok());
    let past = Sample { max_sectors_kb: 4096, ..busy(8193, 0, 1) };
    assert_eq!(judge(&base(), &start, &past), Err(Alarm::Excess));
    // The larger of the two in-flight reads bounds it.
    let mixed = Sample { in_flight: [0, 2], ..busy(512, 0, 0) };
    assert!(judge(&base(), &start, &mixed).is_ok());
}

#[test]
fn a_d0_write_between_the_two_reads_makes_the_sample_not_quiet() {
    // d0's write completed between the reads: its sectors are on the disk,
    // and on d0 only at the second read. Not quiet, so not an excess.
    let s = Sample { d0: [c(10), c(18)], ..quiet(8, 0) };
    assert!(!s.clean(&base()));
    let seen = judge(&base(), &Seen::start(&base()), &s).unwrap();
    assert_eq!(seen.d0, c(18));
    // More than it sent is an excess still.
    let more = Sample { d0: [c(10), c(18)], ..quiet(9, 0) };
    assert_eq!(judge(&base(), &Seen::start(&base()), &more), Err(Alarm::Excess));
}

#[test]
fn a_long_write_within_the_bound_never_alarms() {
    let mut seen = Seen::start(&base());
    for tick in 1..3600u64 {
        seen = judge(&base(), &seen, &busy(8 * tick, 8 * tick, 1)).unwrap();
    }
    // The quiet sample after it must show every sector d0 sent, no more.
    assert!(judge(&base(), &seen, &quiet(8 * 3600, 8 * 3600)).is_ok());
    assert_eq!(judge(&base(), &seen, &quiet(8 * 3600 + 1, 8 * 3600)), Err(Alarm::Excess));
}

#[test]
fn discards_counters_going_down_and_uncounted_io_alarm() {
    let start = Seen::start(&base());
    let discard = Sample { disk: Counters { written: 1000, discarded: 8 }, ..quiet(0, 0) };
    assert_eq!(judge(&base(), &start, &discard), Err(Alarm::Discard));
    let d0_discard = Sample { d0: [c(10), Counters { written: 10, discarded: 1 }], ..quiet(0, 0) };
    assert_eq!(judge(&base(), &start, &d0_discard), Err(Alarm::Discard));
    let seen = judge(&base(), &start, &quiet(64, 64)).unwrap();
    assert_eq!(judge(&base(), &seen, &quiet(8, 8)), Err(Alarm::Backwards));
    assert_eq!(judge(&base(), &start, &quiet(0, 0).with_disk(999)), Err(Alarm::Backwards));
    let torn = Sample { d0: [c(20), c(18)], ..quiet(10, 10) };
    assert_eq!(judge(&base(), &start, &torn), Err(Alarm::Backwards));
    let off = Sample { counted: false, ..quiet(0, 0) };
    assert_eq!(judge(&base(), &start, &off), Err(Alarm::Uncounted));
}

impl Sample {
    fn with_disk(self, written: u64) -> Self {
        Self { disk: c(written), ..self }
    }
}

#[test]
fn alarm_numbers_are_distinct_and_the_line_names_only_the_number() {
    let all = [
        Alarm::Unread,
        Alarm::Uncounted,
        Alarm::Backwards,
        Alarm::Discard,
        Alarm::Excess,
        Alarm::Stalled,
    ];
    let numbers: std::collections::BTreeSet<u8> = all.iter().map(|a| a.number()).collect();
    assert_eq!(numbers.len(), all.len());
    assert_eq!(super::line(Alarm::Excess), "nails-init: tripwire 5");
}

/// A hidden system's tree with a sysfs of the two devices, and a script of
/// what each wait does to the counters.
pub(crate) struct World {
    pub(crate) dir: tempfile::TempDir,
    /// The waits so far.
    waits: Cell<u64>,
    /// Told once SIGTERM has come and the counters of that wait are set.
    termed: Cell<Option<std::sync::mpsc::Sender<()>>>,
    /// Whether SIGTERM comes at this wait.
    term_at: u64,
    /// Sectors written to the disk alone at this wait, a bypass.
    breach_at: Option<u64>,
    notes: RefCell<Vec<String>>,
    /// Sectors the disk shows ahead of d0, as writes in flight leave it.
    pub(crate) ahead: Cell<u64>,
    /// The ping from which on the socket refuses, counted from 1; 0 never.
    refuse_from: Cell<u64>,
    /// The wait at which PID 1 becomes systemd-shutdown; 0 never.
    rename_at: Cell<u64>,
    /// The wait at which the world's `later` link moves to this path.
    link_at: RefCell<Option<(u64, PathBuf)>>,
    /// The wait at which the update generator's link goes; 0 never.
    unlink_at: Cell<u64>,
    /// Whether every node opens: a fence that is gone.
    pub(crate) open: Cell<bool>,
}

impl World {
    pub(crate) fn new(term_at: u64, breach_at: Option<u64>) -> Self {
        let w = Self {
            dir: tempfile::tempdir().unwrap(),
            waits: Cell::new(0),
            termed: Cell::new(None),
            term_at,
            breach_at,
            notes: RefCell::default(),
            ahead: Cell::new(0),
            refuse_from: Cell::new(0),
            rename_at: Cell::new(0),
            link_at: RefCell::default(),
            unlink_at: Cell::new(0),
            open: Cell::new(false),
        };
        for (dev, name) in [(DISK, "vda"), (D0, "dm-0")] {
            let dir = w.sys_dir(dev);
            std::fs::create_dir_all(dir.join("queue")).unwrap();
            std::fs::write(dir.join("inflight"), "       0        0\n").unwrap();
            std::fs::write(dir.join("queue/iostats"), "1\n").unwrap();
            std::fs::write(dir.join("queue/max_sectors_kb"), "128\n").unwrap();
            std::fs::create_dir_all(w.dir.path().join("sys/dev/block")).unwrap();
            let link = w.dir.path().join(format!("sys/dev/block/{dev}"));
            std::os::unix::fs::symlink(format!("../../devices/{name}"), link).unwrap();
        }
        for dev in [DISK, D0] {
            std::fs::write(w.sys_dir(dev).join("ro"), "1\n").unwrap();
        }
        let put = |path: &str, text: &str| {
            let path = w.dir.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        put("proc/sys/kernel/kexec_load_disabled", "1\n");
        put("sys/kernel/kexec_loaded", "0\n");
        put("proc/devices", "Character devices:\n  1 mem\n 21 sg\n\nBlock devices:\n252 virtblk\n");
        put("run/systemd/sessions/2", "UID=1000\nSTATE=active\nCLASS=user\n");
        w.set(DISK, 1000);
        w.set(D0, 10);
        let run = w.dir.path().join("run/nails");
        std::fs::create_dir_all(&run).unwrap();
        let text = format!("{DISK} {}\n{D0} {}\n", line(1000, 0), line(10, 0));
        std::fs::write(run.join("baseline"), text).unwrap();
        w
    }

    pub(crate) fn sys_dir(&self, dev: DevNum) -> PathBuf {
        let name = if dev == DISK { "vda" } else { "dm-0" };
        self.dir.path().join("sys/devices").join(name)
    }

    fn set(&self, dev: DevNum, written: u64) {
        std::fs::write(self.sys_dir(dev).join("stat"), format!("{}\n", line(written, 0))).unwrap();
    }
}

impl Watch for World {
    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn wait_term(&self, _: Duration) -> io::Result<bool> {
        let n = self.waits.get() + 1;
        self.waits.set(n);
        // Each second the hidden root writes 8 sectors through d0.
        self.set(DISK, 1000 + 8 * n + self.ahead.get());
        self.set(D0, 10 + 8 * n);
        if n >= self.term_at
            && let Some(termed) = self.termed.take()
        {
            termed.send(()).unwrap();
        }
        if let Some(at) = self.breach_at.filter(|at| n >= *at) {
            self.set(DISK, 1000 + 8 * n + 1);
            assert!(at > 0);
        }
        if self.rename_at.get() == n {
            replace(&self.dir.path().join("proc/1/comm"), "systemd-shutdow\n");
            // systemd-shutdown's first act (257 and later): the kernel
            // answers Ctrl+Alt+Del itself again, with a restart.
            replace(&self.dir.path().join(CAD), "1\n");
        }
        if let Some((_, to)) = self.link_at.borrow().as_ref().filter(|(at, _)| *at == n) {
            std::fs::rename(self.dir.path().join("later"), to).unwrap();
        }
        if self.unlink_at.get() == n {
            let link = self.dir.path().join("run/systemd/generator.early/default.target");
            std::fs::remove_file(link).unwrap();
        }
        Ok(n >= self.term_at)
    }

    fn notify(&self, state: &str) -> io::Result<()> {
        let pings = self.notes.borrow().iter().filter(|n| *n == "WATCHDOG=1").count() as u64;
        if state == "WATCHDOG=1"
            && self.refuse_from.get() > 0
            && pings + 1 >= self.refuse_from.get()
        {
            return Err(io::Error::from_raw_os_error(libc::ECONNREFUSED));
        }
        self.notes.borrow_mut().push(state.to_string());
        Ok(())
    }

    fn open_node(&self, block: bool, dev: DevNum) -> io::Result<()> {
        self.notes.borrow_mut().push(format!("open {block} {dev}"));
        if self.open.get() { Ok(()) } else { Err(io::Error::from_raw_os_error(libc::EPERM)) }
    }

    fn kexec_probe(&self) -> io::Result<()> {
        Err(io::Error::from_raw_os_error(libc::EPERM))
    }
}

#[test]
fn a_clean_session_ends_at_sigterm_after_a_last_sample() {
    let w = World::new(5, None);
    let journal = w.dir.path().join("var/lib/entry/journal");
    std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
    std::fs::write(&journal, "attempted running=a entered=b firmware=c\n").unwrap();
    assert_eq!(watch(&w), Ok(()));
    // The arrival is recorded once, by a thread of its own.
    let text = settled(&journal, "arrived");
    assert_eq!(text.matches("arrived display=0 wifi=0").count(), 1, "{text}");
    let notes = w.notes.borrow().clone();
    let states: Vec<&String> = notes.iter().filter(|n| !n.starts_with("open ")).collect();
    assert_eq!(states.first().map(|s| s.as_str()), Some("READY=1"));
    assert_eq!(notes.iter().filter(|n| *n == "WATCHDOG=1").count(), 4);
    // Each second opens the disk, the control node and sg's fresh node.
    assert!(notes.contains(&"open true 252:0".to_string()));
    assert!(notes.contains(&"open false 10:236".to_string()));
    assert!(notes.contains(&"open false 21:0".to_string()));
}

/// The kernel's switch for Ctrl+Alt+Del, below the world's root.
const CAD: &str = "proc/sys/kernel/ctrl-alt-del";

/// systemd-shutdown turns the kernel's restart at Ctrl+Alt+Del on, then
/// syncs, then sends SIGTERM. The tripwire turns it off again at its next
/// second, and at the latest on the second that takes the signal, also when
/// both come within one second: a restart is no power-off.
#[test]
fn the_kernels_ctrl_alt_del_is_off_again_once_systemd_shutdown_has_signalled() {
    for (renamed, term) in [(3, 5), (4, 4)] {
        let w = World::new(term, None);
        std::fs::create_dir_all(w.dir.path().join("proc/1")).unwrap();
        std::fs::write(w.dir.path().join("proc/1/comm"), "systemd\n").unwrap();
        // systemd stops reading the socket a second before it hands over.
        w.refuse_from.set(renamed - 1);
        w.rename_at.set(renamed);
        assert_eq!(watch(&w), Ok(()), "{renamed} {term}");
        let cad = std::fs::read_to_string(w.dir.path().join(CAD)).unwrap();
        assert_eq!(cad, "0", "{renamed} {term}");
    }
}

#[test]
fn a_bypass_write_alarms_at_the_next_sample() {
    let w = World::new(100, Some(3));
    assert_eq!(watch(&w), Err(Alarm::Excess));
    assert_eq!(w.waits.get(), 3);
}

#[test]
fn a_bypass_in_the_last_second_is_seen_at_sigterm() {
    let w = World::new(4, Some(4));
    assert_eq!(watch(&w), Err(Alarm::Excess));
}

#[test]
fn a_missing_baseline_or_counter_alarms() {
    let w = World::new(5, None);
    std::fs::remove_file(w.dir.path().join("run/nails/baseline")).unwrap();
    assert_eq!(watch(&w), Err(Alarm::Unread));
    let w = World::new(5, None);
    std::fs::remove_file(w.sys_dir(D0).join("inflight")).unwrap();
    assert_eq!(watch(&w), Err(Alarm::Unread));
    let w = World::new(5, None);
    std::fs::write(w.sys_dir(D0).join("queue/iostats"), "0\n").unwrap();
    assert_eq!(watch(&w), Err(Alarm::Uncounted));
}

#[test]
fn the_unit_powers_off_on_every_end_and_runs_the_hidden_roots_copy() {
    for want in [
        "DefaultDependencies=no\n",
        "IgnoreOnIsolate=yes\n",
        "FailureAction=poweroff-force\n",
        "SuccessAction=poweroff-force\n",
        "Type=notify\n",
        "WatchdogSec=5\n",
        "Restart=no\n",
    ] {
        assert!(UNIT_TEXT.contains(want), "{want}");
    }
}

#[test]
fn the_end_needs_a_clean_read() {
    let w = World::new(3, None);
    std::fs::write(w.sys_dir(D0).join("inflight"), "       0        1\n").unwrap();
    // Busy, with the disk ahead of d0 within the bound, from the first
    // sample on: every second passes, the end does not.
    w.ahead.set(4);
    assert_eq!(watch(&w), Err(Alarm::Stalled));
}

#[test]
fn a_read_is_clean_with_no_excess() {
    assert!(quiet(8, 8).clean(&base()));
    assert!(busy(8, 8, 3).clean(&base()));
    assert!(!busy(9, 8, 3).clean(&base()));
    assert!(!busy(7, 8, 3).clean(&base()));
}

#[test]
fn the_end_takes_a_clean_read_that_comes_within_the_wait() {
    let w = World::new(3, None);
    let inflight = w.sys_dir(D0).join("inflight");
    std::fs::write(&inflight, "       0        1\n").unwrap();
    // The disk ahead of d0 within the bound: not clean until it settles.
    w.ahead.set(4);
    let (termed, sigterm) = std::sync::mpsc::channel();
    w.termed.set(Some(termed));
    let (path, d0) = (inflight.clone(), w.sys_dir(D0).join("stat"));
    // The write settles only after SIGTERM, so only the end's wait can see
    // it clean. The settle waits for the World's signal, not for a time, and
    // renames whole files over the old ones, so a read never sees one empty.
    let settle = std::thread::spawn(move || {
        sigterm.recv().unwrap();
        std::thread::sleep(Duration::from_millis(100));
        // The write in flight completes on d0: 10 + 24 + 4 sectors.
        replace(&d0, &format!("{}\n", line(38, 0)));
        replace(&path, "       0        0\n");
    });
    assert_eq!(watch(&w), Ok(()));
    settle.join().unwrap();
}

#[test]
fn a_drop_in_directory_of_the_unit_alarms() {
    for dir in ["etc/systemd/system", "usr/lib/systemd/system", "run/systemd/transient"] {
        let w = World::new(3, None);
        std::fs::create_dir_all(w.dir.path().join(dir).join("nails-tripwire.service.d")).unwrap();
        assert_eq!(watch(&w), Err(Alarm::Overridden), "{dir}");
    }
    let w = World::new(3, None);
    std::fs::create_dir_all(w.dir.path().join("etc/systemd/system/other.service.d")).unwrap();
    assert_eq!(watch(&w), Ok(()));
}

#[test]
fn a_unit_directory_that_cannot_be_read_counts_as_overridden() {
    let w = World::new(3, None);
    std::fs::create_dir_all(w.dir.path().join("etc/systemd")).unwrap();
    std::fs::write(w.dir.path().join("etc/systemd/system"), "").unwrap();
    assert!(overridden(&w).is_err());
    assert_eq!(watch(&w), Err(Alarm::Overridden));
}

/// Write `text` to a new file beside `path` and rename it over `path`, so a
/// reader never sees it empty, as sysfs never shows one.
fn replace(path: &std::path::Path, text: &str) {
    let new = path.with_extension("new");
    std::fs::write(&new, text).unwrap();
    std::fs::rename(new, path).unwrap();
}

#[test]
fn a_failed_ping_while_shutting_down_samples_on_to_sigterm() {
    let w = World::new(5, None);
    w.refuse_from.set(2);
    std::fs::create_dir_all(w.dir.path().join("proc/1")).unwrap();
    std::fs::write(w.dir.path().join("proc/1/comm"), "systemd-shutdow\n").unwrap();
    assert_eq!(watch(&w), Ok(()));
    assert_eq!(w.waits.get(), 5);
}

#[test]
fn a_failed_ping_in_the_session_alarms() {
    let w = World::new(1000, None);
    w.refuse_from.set(2);
    std::fs::create_dir_all(w.dir.path().join("proc/1")).unwrap();
    std::fs::write(w.dir.path().join("proc/1/comm"), "systemd\n").unwrap();
    assert_eq!(watch(&w), Err(Alarm::Unread));
    let w = World::new(1000, None);
    w.refuse_from.set(2);
    assert_eq!(watch(&w), Err(Alarm::Unread));
}

#[test]
fn a_bypass_after_the_hand_over_shows_at_sigterm() {
    let w = World::new(5, Some(4));
    w.refuse_from.set(2);
    std::fs::create_dir_all(w.dir.path().join("proc/1")).unwrap();
    std::fs::write(w.dir.path().join("proc/1/comm"), "systemd-shutdow\n").unwrap();
    assert_eq!(watch(&w), Err(Alarm::Excess));
}

#[test]
fn a_ping_that_fails_well_before_pid_1_is_renamed_is_no_alarm() {
    // A slow disk: systemd-shutdown is read for many seconds after the
    // socket closed.
    let w = World::new(25, None);
    w.refuse_from.set(2);
    w.rename_at.set(20);
    std::fs::create_dir_all(w.dir.path().join("proc/1")).unwrap();
    std::fs::write(w.dir.path().join("proc/1/comm"), "systemd\n").unwrap();
    assert_eq!(watch(&w), Ok(()));
}

#[test]
fn a_ping_that_fails_with_pid_1_staying_systemd_alarms_after_the_hand_over_bound() {
    let w = World::new(1000, None);
    w.refuse_from.set(2);
    std::fs::create_dir_all(w.dir.path().join("proc/1")).unwrap();
    std::fs::write(w.dir.path().join("proc/1/comm"), "systemd\n").unwrap();
    assert_eq!(watch(&w), Err(Alarm::Unread));
    assert_eq!(w.waits.get(), 2 + HAND_OVER);
}

#[test]
fn a_session_past_the_hand_over_bound_with_pid_1_shutting_down_is_no_alarm() {
    // systemd-shutdown's own sync can take longer than the bound.
    let w = World::new(100, None);
    w.refuse_from.set(2);
    std::fs::create_dir_all(w.dir.path().join("proc/1")).unwrap();
    std::fs::write(w.dir.path().join("proc/1/comm"), "systemd-shutdow\n").unwrap();
    assert_eq!(watch(&w), Ok(()));
    assert_eq!(w.waits.get(), 100);
}

#[test]
fn a_fence_that_lets_an_open_through_alarms() {
    let w = World::new(5, None);
    w.open.set(true);
    assert_eq!(watch(&w), Err(Alarm::Effect(2)));
    assert_eq!(super::line(Alarm::Effect(2)), "nails-init: tripwire 7.2");
}

#[test]
fn a_session_with_no_user_powers_off_at_the_arrival_bound() {
    let w = World::new(u64::MAX, None);
    std::fs::remove_file(w.dir.path().join("run/systemd/sessions/2")).unwrap();
    let journal = w.dir.path().join("var/lib/entry/journal");
    std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
    std::fs::write(&journal, "attempted running=a entered=b firmware=c\n").unwrap();
    assert_eq!(watch(&w), Err(Alarm::NoArrival));
    assert_eq!(w.waits.get(), crate::effects::ARRIVAL);
    assert!(std::fs::read_to_string(&journal).unwrap().ends_with("\nno-arrival\n"));
}

/// A world with nobody logged in, whose systemd boots the target `to`
/// through the system-update generator's link, and its journal.
fn update_world(term_at: u64, to: &str) -> (World, PathBuf) {
    let w = World::new(term_at, None);
    std::fs::remove_file(w.dir.path().join("run/systemd/sessions/2")).unwrap();
    let early = w.dir.path().join("run/systemd/generator.early");
    std::fs::create_dir_all(&early).unwrap();
    std::os::unix::fs::symlink(to, early.join("default.target")).unwrap();
    let journal = w.dir.path().join("var/lib/entry/journal");
    std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
    std::fs::write(&journal, "attempted running=a entered=b firmware=c\n").unwrap();
    (w, journal)
}

#[test]
fn an_offline_update_gets_a_longer_limit_that_still_ends() {
    use crate::effects::{ARRIVAL, UPDATE};
    // Debian's, Fedora's and Arch's path of the unit, and NixOS's.
    for to in [
        "/usr/lib/systemd/system/system-update.target",
        "/nix/store/x-systemd-259/example/systemd/system/system-update.target",
    ] {
        // Past the ordinary limit an update that restarts ends clean.
        let (w, journal) = update_world(ARRIVAL + 1, to);
        assert_eq!(watch(&w), Ok(()));
        assert!(settled(&journal, "update").ends_with("\nupdate\n"));
    }
    // One that hangs ends at its own limit, which nothing renews.
    let (w, journal) = update_world(u64::MAX, "/lib/systemd/system/system-update.target");
    assert_eq!(watch(&w), Err(Alarm::NoArrival));
    assert_eq!(w.waits.get(), UPDATE);
    assert_eq!(UPDATE, 2 * 60 * 60);
    let text = std::fs::read_to_string(&journal).unwrap();
    assert!(text.ends_with("\nupdate\n\nno-arrival\n"), "{text}");
}

#[test]
fn a_selinux_relabel_has_the_updates_limit() {
    use crate::effects::{ARRIVAL, UPDATE};
    // Fedora 44's selinux-autorelabel-generator.sh makes this link.
    let to = "/usr/lib/systemd/system/selinux-autorelabel.target";
    let (w, journal) = update_world(ARRIVAL + 1, to);
    assert_eq!(watch(&w), Ok(()));
    assert!(settled(&journal, "update").ends_with("\nupdate\n"));
    let (w, _) = update_world(u64::MAX, to);
    assert_eq!(watch(&w), Err(Alarm::NoArrival));
    assert_eq!(w.waits.get(), UPDATE);
}

#[test]
fn only_the_start_into_the_update_target_gets_the_longer_limit() {
    use crate::effects::ARRIVAL;
    // Another target, one whose name only ends so, and a waiting update's
    // link with no generator's: an ordinary start.
    for to in [
        "/usr/lib/systemd/system/graphical.target",
        "/usr/lib/systemd/system/my-system-update.target",
        "/usr/lib/systemd/system/selinux-autorelabel.service",
        "/usr/lib/systemd/system/system-update.target/x",
    ] {
        let (w, _) = update_world(u64::MAX, to);
        std::os::unix::fs::symlink("/var/x", w.dir.path().join("system-update")).unwrap();
        assert_eq!(watch(&w), Err(Alarm::NoArrival));
        assert_eq!(w.waits.get(), ARRIVAL, "{to}");
    }
}

#[test]
fn a_link_made_during_the_session_renews_no_limit() {
    // The generators run again at every daemon-reload, so the link can come
    // later; the limit is chosen once, at the start.
    let (w, _) = update_world(u64::MAX, "/usr/lib/systemd/system/system-update.target");
    let link = w.dir.path().join("run/systemd/generator.early/default.target");
    std::fs::rename(&link, w.dir.path().join("later")).unwrap();
    w.link_at.replace(Some((5, link)));
    assert_eq!(watch(&w), Err(Alarm::NoArrival));
    assert_eq!(w.waits.get(), crate::effects::ARRIVAL);
}

#[test]
fn an_updates_daemon_reload_does_not_shorten_its_limit() {
    // The update takes its /system-update away first, so the generators'
    // next run makes no link while the packages are still installing.
    let (w, _) =
        update_world(crate::effects::ARRIVAL + 1, "/lib/systemd/system/system-update.target");
    w.unlink_at.set(3);
    assert_eq!(watch(&w), Ok(()));
    assert!(!w.dir.path().join("run/systemd/generator.early/default.target").is_symlink());
}

#[test]
fn a_session_that_ends_before_the_arrival_bound_is_clean() {
    let w = World::new(30, None);
    let session = w.dir.path().join("run/systemd/sessions/2");
    let text = std::fs::read_to_string(&session).unwrap();
    std::fs::write(&session, text.replace("1000", "0")).unwrap();
    assert_eq!(watch(&w), Ok(()));
}

/// The text of `path` once it holds `word`, within two seconds.
fn settled(path: &std::path::Path, word: &str) -> String {
    for _ in 0..200 {
        let text = std::fs::read_to_string(path).unwrap();
        if text.contains(word) {
            return text;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    std::fs::read_to_string(path).unwrap()
}

#[test]
fn a_journal_that_never_takes_the_arrival_holds_no_ping() {
    // A FIFO with no reader: opening it to write blocks, as a write to a
    // disk that is busy for many seconds does.
    let w = World::new(5, None);
    let journal = w.dir.path().join("var/lib/entry/journal");
    std::fs::create_dir_all(journal.parent().unwrap()).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &journal,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )
    .unwrap();
    assert_eq!(watch(&w), Ok(()));
    let pings = w.notes.borrow().iter().filter(|n| *n == "WATCHDOG=1").count();
    assert_eq!(pings, 4);
}
