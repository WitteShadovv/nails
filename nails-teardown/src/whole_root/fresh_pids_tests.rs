// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::fs;
use std::os::unix::fs::symlink;

/// tty1's device number, as `/proc/<pid>/stat` gives it.
const TTY1: i32 = 0x0401;
/// ttyS0's.
const TTYS0: i32 = 0x0440;
/// When a fake process started unless a test says otherwise: a second into
/// the boot, in clock ticks.
const BOOT: u64 = TICKS_PER_SECOND;
/// The task flags of a userspace process (`PF_RANDOMIZE | PF_SUPERPRIV`).
const USER_FLAGS: u64 = 0x0040_0100;

/// `seconds` into the boot, in clock ticks.
fn at(seconds: u64) -> u64 {
    seconds * TICKS_PER_SECOND
}

/// The getty anchor on `tty` with number `pid`.
fn getty(tty: i32, pid: u32) -> Anchor {
    Anchor {
        comm: "agetty".to_string(),
        tty,
        pid,
    }
}

/// The logind anchor with number `pid`.
fn logind(pid: u32) -> Anchor {
    Anchor {
        comm: "systemd-logind".to_string(),
        tty: 0,
        pid,
    }
}

/// A fake procfs with PID 1 rooted in `decoy`, and another root beside it.
struct FakeProc {
    dir: tempfile::TempDir,
}

impl FakeProc {
    fn new() -> Self {
        let fake = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        for path in [fake.proc(), fake.root(), fake.other()] {
            fs::create_dir_all(path).unwrap();
        }
        fake
    }
    fn proc(&self) -> PathBuf {
        self.dir.path().join("proc")
    }
    fn root(&self) -> PathBuf {
        self.dir.path().join("decoy")
    }
    fn other(&self) -> PathBuf {
        self.dir.path().join("other")
    }
    /// A process `pid` named `comm` with `state`, the kernel's task `flags`
    /// and the controlling terminal `tty`, rooted in `root`, started at
    /// [`BOOT`].
    fn add(&self, pid: u32, comm: &str, state: char, flags: u64, tty: i32, root: &Path) {
        let fields =
            format!("{state} 1 {pid} {pid} {tty} -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 {BOOT}");
        self.write(pid, comm, &fields, root);
    }
    /// The files of process `pid` named `comm`, with the `stat` fields after
    /// the name up to its start, rooted in `root`.
    fn write(&self, pid: u32, comm: &str, fields: &str, root: &Path) {
        let dir = self.proc().join(pid.to_string());
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("stat"), format!("{pid} ({comm}) {fields} 0 0\n")).unwrap();
        fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
        symlink(root, dir.join("root")).unwrap();
    }
    fn user(&self, pid: u32, comm: &str, tty: i32) {
        self.user_at(pid, comm, tty, BOOT);
    }
    /// A userspace process rooted where PID 1 is, started `start` clock
    /// ticks into the boot.
    fn user_at(&self, pid: u32, comm: &str, tty: i32, start: u64) {
        let fields =
            format!("S 1 {pid} {pid} {tty} -1 {USER_FLAGS} 0 0 0 0 0 0 0 0 20 0 1 0 {start}");
        self.write(pid, comm, &fields, &self.root());
    }
    /// A fake procfs with PID 1 and the userspace processes `live`, each
    /// `(pid, comm, tty, start)`.
    fn with(live: &[(u32, &str, i32, u64)]) -> Self {
        let fake = Self::new();
        fake.add(1, "systemd", 'S', 0x100, 0, &fake.root());
        for &(pid, comm, tty, start) in live {
            fake.user_at(pid, comm, tty, start);
        }
        fake
    }
    /// Give process `pid` the argv `argv` and the real uid `uid`.
    fn run_as(&self, pid: u32, argv: &[&str], uid: u32) {
        let dir = self.proc().join(pid.to_string());
        let cmdline: String = argv.iter().map(|arg| format!("{arg}\0")).collect();
        fs::write(dir.join("cmdline"), cmdline).unwrap();
        fs::write(
            dir.join("status"),
            format!("Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        )
        .unwrap();
    }
    /// Put process `pid` in the cgroup `path` (`/system.slice/a.service`) of
    /// the hierarchy beside the procfs, and return that cgroup's directory.
    fn in_cgroup(&self, pid: u32, path: &str) -> PathBuf {
        let content = format!("0::{path}\n");
        fs::write(self.proc().join(pid.to_string()).join("cgroup"), content).unwrap();
        let dir = self
            .dir
            .path()
            .join("sys/fs/cgroup")
            .join(path.trim_start_matches('/'));
        fs::create_dir_all(&dir).unwrap();
        dir
    }
}

/// Mark the cgroup at `dir` as systemd marks that of a unit with
/// `SurviveFinalKillSignal=` set, to `value`. False where the filesystem
/// holding the test's directory takes no `user` attributes.
fn mark(dir: &Path, value: &str) -> bool {
    rustix::fs::setxattr(
        dir,
        SURVIVE_XATTRS[0],
        value.as_bytes(),
        rustix::fs::XattrFlags::empty(),
    )
    .is_ok()
}

#[test]
fn a_unit_started_again_after_the_boot_is_no_anchor() {
    // The getty of tty1 was started again after a logout, five minutes into
    // the boot, with a number after everything that ran before it: logind is
    // the anchor.
    let restarted = FakeProc::with(&[
        (388, "systemd-journal", 0, at(3)),
        (590, "systemd-logind", 0, at(5)),
        (1100, "agetty", TTY1, at(300)),
    ]);
    let found = record(&restarted.proc());
    assert_eq!(found.floor, Some(388));
    assert_eq!(found.anchors, [logind(590)]);

    // A getty the boot started is the anchor beside a later one with a lower
    // number, up to the end of the window after the floor's start; logind, a
    // tick later, is none.
    let late = at(3) + START_WINDOW;
    let fake = FakeProc::with(&[
        (388, "systemd-journal", 0, at(3)),
        (590, "systemd-logind", 0, late + 1),
        (600, "agetty", TTY1, at(300)),
        (612, "agetty", TTYS0, late),
    ]);
    assert_eq!(record(&fake.proc()).anchors, [getty(TTYS0, 612)]);
}

#[test]
fn a_root_storage_daemon_is_no_part_of_the_decoys_start() {
    // After a way back: the start it ran began at 2000 seconds, with its
    // journal at 421, logind at 610 and the getty of tty1 at 620. Beside them
    // runs a root storage daemon that every soft-reboot left running, kept
    // from the cold boot with a lower number. The floor and the anchors are
    // the start's own.
    let fake = FakeProc::with(&[
        (300, "iscsid", 0, at(3)),
        (421, "systemd-journal", 0, at(2000)),
        (610, "systemd-logind", 0, at(2004)),
        (620, "agetty", TTY1, at(2005)),
    ]);
    fake.run_as(300, &["@iscsid", "-f"], 0);
    let found = record(&fake.proc());
    assert_eq!(found.floor, Some(421));
    assert_eq!(found.anchors, [getty(TTY1, 620), logind(610)]);

    // A soft-reboot kills any other user's process whatever its argv, and
    // one of root's whose argv[0] does not begin with `@`. Such a process is
    // the start's first: the getty and logind, started long after it, fall
    // outside the window.
    for (case, argv, uid) in [
        ("another user's", ["@iscsid", "-f"], 1000),
        ("root's without the @", ["iscsid", "@-f"], 0),
    ] {
        fake.run_as(300, &argv, uid);
        let found = record(&fake.proc());
        assert_eq!(found.floor, Some(300), "{case}");
        assert!(found.anchors.is_empty(), "{case}");
    }
}

#[test]
fn a_unit_marked_to_survive_a_soft_reboot_is_no_part_of_the_decoys_start() {
    // As above, with a unit kept from the cold boot by
    // SurviveFinalKillSignal=yes, which systemd marks on the unit's cgroup.
    let fake = FakeProc::with(&[
        (310, "storaged", 0, at(4)),
        (421, "systemd-journal", 0, at(2000)),
        (620, "agetty", TTY1, at(2005)),
    ]);
    let cgroup = fake.in_cgroup(310, "/system.slice/storaged.service");
    let found = record(&fake.proc());
    assert_eq!(found.floor, Some(310), "unmarked, it counts");
    assert!(found.anchors.is_empty());
    if !mark(&cgroup, "1") {
        eprintln!("skipped: the test's directory takes no user extended attributes");
        return;
    }
    let found = record(&fake.proc());
    assert_eq!(found.floor, Some(421));
    assert_eq!(found.anchors, [getty(TTY1, 620)]);
    // The mark set to false counts for nothing, as systemd reads it.
    assert!(mark(&cgroup, "0"));
    assert_eq!(record(&fake.proc()).floor, Some(310));
    assert!(mark(&cgroup, "yes"));
    assert_eq!(record(&fake.proc()).floor, Some(421));
}

#[test]
fn the_survivor_mark_reads_as_systemd_reads_a_boolean() {
    for yes in ["1", "yes", "Y", "true", "t", "On"] {
        assert!(is_true(yes.as_bytes()), "{yes}");
    }
    assert!(is_true(b"1\0and more"), "up to a NUL");
    for no in ["0", "no", "off", "", "2", "yess", " 1"] {
        assert!(!is_true(no.as_bytes()), "{no}");
    }
}

#[test]
fn an_anchor_may_sit_up_to_the_span_above_the_floor() {
    // A decoy whose userspace begins at 1500 anchors on its getty at 1600, and
    // on one exactly the span above, but not one further up.
    let fake = FakeProc::with(&[
        (1500, "systemd-journal", 0, BOOT),
        (1600, "agetty", TTY1, BOOT),
        (1500 + ANCHOR_SPAN, "systemd-logind", 0, BOOT),
    ]);
    assert_eq!(
        record(&fake.proc()).anchors,
        [getty(TTY1, 1600), logind(1500 + ANCHOR_SPAN)]
    );
}

#[test]
fn the_record_round_trips_and_an_empty_one_is_left_out() {
    let record = Record {
        floor: Some(388),
        anchors: vec![Anchor {
            comm: "agetty".to_string(),
            tty: TTY1,
            pid: 600,
        }],
        at_switch: Some(9031),
        counter: Some(481),
    };
    let text = serde_json::to_string(&record).unwrap();
    assert_eq!(serde_json::from_str::<Record>(&text).unwrap(), record);
    assert_eq!(
        serde_json::from_str::<Record>("{}").unwrap(),
        Record::default()
    );
}

#[test]
fn the_floor_is_the_lowest_userspace_process_in_pid_1s_root() {
    let fake = FakeProc::new();
    assert_eq!(record(&fake.proc()).floor, None, "no PID 1, no floor");
    fake.add(1, "systemd", 'S', 0x100, 0, &fake.root());
    assert_eq!(record(&fake.proc()).floor, None, "PID 1 alone is no floor");
    assert!(record(&fake.proc()).is_empty());
    // A kernel thread, a process kept from the initrd or in a chroot, a
    // zombie and an entry without its stat say nothing about the boot.
    fake.add(2, "kthreadd", 'S', 0x0020_8040, 0, &fake.root());
    fake.add(150, "plymouthd", 'S', 0x100, 0, &fake.other());
    fake.add(160, "gone", 'Z', 0x100, 0, &fake.root());
    fs::create_dir_all(fake.proc().join("170")).unwrap();
    fs::create_dir_all(fake.proc().join("self")).unwrap();
    fake.user(412, "systemd-udevd", 0);
    fake.user(388, "systemd-journal", 0);
    assert_eq!(record(&fake.proc()).floor, Some(388));
}

#[test]
fn the_entry_anchors_on_the_first_getty_and_logind_near_the_floor() {
    let fake = FakeProc::new();
    fake.add(1, "systemd", 'S', 0x100, 0, &fake.root());
    fake.user(388, "systemd-journal", 0);
    fake.user(590, "systemd-logind", 0);
    fake.user(612, "agetty", TTYS0);
    fake.user(600, "agetty", TTY1);
    let found = record(&fake.proc());
    assert_eq!(found.floor, Some(388));
    assert_eq!(
        found.anchors,
        [
            Anchor {
                comm: "agetty".to_string(),
                tty: TTY1,
                pid: 600,
            },
            Anchor {
                comm: "systemd-logind".to_string(),
                tty: 0,
                pid: 590,
            },
        ]
    );

    // A unit started again long after the boot is no anchor.
    let fake = FakeProc::new();
    fake.add(1, "systemd", 'S', 0x100, 0, &fake.root());
    fake.user(388, "systemd-journal", 0);
    fake.user(388 + ANCHOR_SPAN + 1, "systemd-logind", 0);
    assert!(record(&fake.proc()).anchors.is_empty());
}
