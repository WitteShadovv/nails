// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! One fault at a time in a whole run of one configuration. Each call to the
//! kernel fails once with each error. Each file the run finds, those the
//! kernel makes on the way included, is once missing, once empty and once
//! garbage. Each file and directory the run makes finds its place taken
//! once. Whatever failed, the run stops with a reason, which powers off, or
//! it reaches the switch with the very policy and the very files of a run
//! without a fault.

use super::*;
use crate::tests_fake::{Fake, dev};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The errors the start-up tells apart, two it does not, and 0 for an error
/// without a number.
const ERRORS: [i32; 7] =
    [0, libc::EPERM, libc::ENOENT, libc::EEXIST, libc::ENODEV, libc::EIO, libc::EINVAL];

/// A whole run on a RAM disk with its hidden root, after `change`.
fn whole(change: impl FnOnce(&Fake)) -> (Fake, Why) {
    let fake = Fake::booted();
    fake.hidden_root();
    change(&fake);
    let why = run(&fake, Booted::new());
    (fake, why)
}

/// What a run leaves for the session: every directory, link and file by its
/// path, a file with its content.
type Left = BTreeMap<PathBuf, String>;

/// Everything below the fake's root, links not followed.
fn left(fake: &Fake) -> Left {
    fn below(root: &Path, dir: &Path, found: &mut Left) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let what = if path.is_symlink() {
                let to = std::fs::read_link(&path).unwrap();
                format!("-> {}", to.strip_prefix(root).unwrap_or(&to).display())
            } else if path.is_dir() {
                below(root, &path, found);
                "a directory".to_string()
            } else {
                format!("holds {}", String::from_utf8_lossy(&std::fs::read(&path).unwrap()))
            };
            found.insert(path.strip_prefix(root).unwrap().to_path_buf(), what);
        }
    }
    let (root, mut found) = (at(fake, "/"), Left::new());
    below(&root, &root, &mut found);
    found
}

/// Whether the run reached the switch into the hidden system. If it did, it
/// must have left what the `sound` run left, `but` for the paths that differ
/// by the fault itself, under the same policy.
fn protected(sound: &Fake, fake: &Fake, why: Why, fault: &str, but: &[&Path]) -> bool {
    if !fake.log().iter().any(|line| line.starts_with("switch_root")) {
        return false;
    }
    assert_eq!(why, Why::Switch, "{fault}");
    assert_eq!(fake.policy(), sound.policy(), "{fault}: another policy");
    let (mut want, mut found) = (left(sound), left(fake));
    for path in but {
        want.remove(*path);
        found.remove(*path);
    }
    let differ: Vec<_> = want
        .iter()
        .filter(|(path, what)| found.get(*path) != Some(what))
        .map(|(path, _)| path)
        .chain(found.keys().filter(|path| !want.contains_key(*path)))
        .collect();
    assert!(differ.is_empty(), "{fault}: the session finds other files: {differ:?}");
    true
}

#[test]
fn a_run_without_a_fault_is_protected() {
    let (fake, why) = whole(|_| ());
    assert_eq!(why, Why::Switch);
    for (major, minor) in [(253, 0), (253, 1), (253, 2), (253, 16), (254, 0)] {
        assert!(fake.denies(true, dev(major, minor)), "b{major}:{minor} opens");
    }
    assert!(!fake.denies(true, dev(254, 1)), "the session's root does not open");
    assert!(fake.denies(false, dev(10, 236)), "device-mapper's control opens");
    for disk in ["253:0", "253:16", "254:0"] {
        let ro = std::fs::read_to_string(at(&fake, &format!("/sys/dev/block/{disk}/ro")));
        assert_eq!(ro.unwrap(), "1\n", "{disk} is not read-only");
    }
    let log = fake.log();
    let place = |act: &str| log.iter().position(|line| line.starts_with(act)).unwrap();
    for asked in ["rtc", "kexec", "fds"] {
        assert!(place(asked) < place("switch_root"), "switched without {asked}");
    }
    let there = |path: &str| assert!(at(&fake, path).is_file(), "no {path}");
    there(crate::disk::BASELINE);
    for unit in ["reboot", "kexec", "soft-reboot", "halt"] {
        there(&format!("/run/systemd/system.control/{unit}.target"));
    }
}

/// Run every one of `faults` and name those the run went on after.
fn went_on<T: Sync>(faults: &[T], one: impl Fn(&T) -> Option<String> + Sync) -> Vec<String> {
    let workers = std::thread::available_parallelism().map_or(2, usize::from).min(8);
    let one = &one;
    std::thread::scope(|scope| {
        let run = |from: usize| {
            scope.spawn(move || {
                faults.iter().skip(from).step_by(workers).filter_map(one).collect::<Vec<_>>()
            })
        };
        let running: Vec<_> = (0..workers).map(run).collect();
        let mut all: Vec<_> = running.into_iter().flat_map(|w| w.join().unwrap()).collect();
        all.sort();
        all
    })
}

/// Why a run may go on after the act `what` failed with `errno`, if it may.
fn may_go_on(what: &str, errno: i32) -> Option<&'static str> {
    let is = |act: &str| what.starts_with(act);
    if is("mknod b253:0 ") || is("read 253:0 ") {
        Some("the search for the hidden disk looks again")
    } else if is("mount efivarfs ") {
        let none = [libc::ENODEV, libc::EOPNOTSUPP].contains(&errno);
        none.then_some("the answer of a kernel without EFI variables")
    } else if is("module ") && !is("module lib/modules/rtc-cmos.ko") {
        let fine = [libc::EEXIST, libc::ENODEV, libc::ENOENT].contains(&errno);
        fine.then_some("loaded before or without a device: the denied names are checked next")
    } else if errno == libc::EPERM && (is("open ") || is("mknod c") || is("kexec")) {
        Some("the answer the fence gives")
    } else {
        None
    }
}

#[test]
fn whichever_call_fails_the_run_stops_or_is_protected() {
    let (sound, _) = whole(|_| ());
    let calls = sound.tried();
    assert!(calls > 40, "only {calls} calls");
    let faults: Vec<_> = (0..calls).flat_map(|nth| ERRORS.map(|errno| (nth, errno))).collect();
    let on = went_on(&faults, |&(nth, errno)| {
        let (fake, why) = whole(|fake| fake.fail_nth(nth, errno));
        let what = fake.failed().expect("the fault struck");
        let fault = format!("{what} (call {nth}) failed with errno {errno}");
        let on = protected(&sound, &fake, why, &fault, &[]);
        (on && may_go_on(&what, errno).is_none()).then_some(fault)
    });
    assert!(on.is_empty(), "the run went on, protected, after:\n{}", on.join("\n"));
}

/// The counters of the hidden disk and of the volume's first mapping, which
/// the run hands on in the baseline as they stand: the tripwire alarms at one
/// it cannot parse.
const COUNTERS: [&str; 2] = ["pci0/virtio1/block/vda", "virtual/block/dm-0"];

/// The files the run goes on without, by their device: those it never reads,
/// and those it only writes (`ro` of the drives and of the volume's first
/// mapping, `queue/iostats` of the hidden disk).
const UNREAD: [(&str, &[&str]); 8] = [
    ("pci0/ata1/block/sr0", &["queue/iostats", "ro", "stat"]),
    ("pci0/virtio1/block/vda", &["queue/iostats", "ro"]),
    ("pci0/virtio1/block/vda/vda1", &["queue/iostats", "ro", "stat"]),
    ("pci0/virtio1/block/vda/vda2", &["queue/iostats", "ro", "stat"]),
    ("pci0/virtio2/block/vdb", &["queue/iostats", "ro", "stat"]),
    ("virtual/block/dm-0", &["queue/iostats", "ro", "size"]),
    ("virtual/block/dm-1", &["queue/iostats", "ro", "size", "stat"]),
    ("virtual/block/loop0", &["queue/iostats", "ro", "stat"]),
];

/// Every fault of a file the run goes on after, in order.
fn unread() -> Vec<String> {
    let path = |device: &str, file: &str, how: &str| format!("sys/devices/{device}/{file} {how}");
    let mut all = Vec::new();
    for (device, files) in UNREAD {
        for file in files {
            all.extend(["missing", "empty", "garbage"].map(|how| path(device, file, how)));
        }
    }
    for device in COUNTERS {
        all.extend(["empty", "garbage"].map(|how| path(device, "stat", how)));
    }
    // A PCI function of no class nails-init knows is judged like any other,
    // and one of no vendor it knows is not NVIDIA's.
    for file in ["class", "vendor"] {
        let function = |how| format!("sys/bus/pci/devices/0000:00:02.0/{file} {how}");
        all.extend(["empty", "garbage"].map(function));
    }
    // Without its number a partition counts as none, and the hidden one is
    // found by its number.
    all.push(path("pci0/virtio1/block/vda/vda1", "partition", "missing"));
    all.sort();
    all
}

/// The files a run finds: those there before it, and those the kernel makes
/// for the devices the run maps.
fn found_files(sound: &Fake) -> Vec<PathBuf> {
    let before = {
        let fake = Fake::booted();
        fake.hidden_root();
        left(&fake)
    };
    let made = left(sound).into_iter().filter(|(path, _)| path.starts_with("sys"));
    let files = before.into_iter().chain(made).filter(|(_, what)| what.starts_with("holds "));
    files.map(|(path, _)| path).collect::<BTreeSet<_>>().into_iter().collect()
}

#[test]
fn whichever_file_is_missing_empty_or_garbage_the_run_stops_or_is_protected() {
    let (sound, _) = whole(|_| ());
    let names = found_files(&sound);
    let kinds = [("missing", None), ("empty", Some("")), ("garbage", Some("\u{1}?\n"))];
    let faults: Vec<_> = names.iter().flat_map(|name| kinds.map(|kind| (name, kind))).collect();
    let on = went_on(&faults, |(name, (how, text))| {
        let (fake, why) = whole(|fake| fake.spoil(name, *text));
        let fault = format!("{} {how}", name.display());
        let baseline = Path::new(crate::disk::BASELINE.trim_start_matches('/'));
        let handed_on = [name.as_path(), baseline];
        let but = if COUNTERS.iter().any(|dev| name.ends_with(format!("{dev}/stat"))) {
            &handed_on[..]
        } else {
            &handed_on[..1]
        };
        protected(&sound, &fake, why, &fault, but).then_some(fault)
    });
    assert_eq!(on, unread(), "the faults the run went on after");
}

#[test]
fn whichever_place_is_taken_the_run_stops() {
    let (sound, _) = whole(|_| ());
    let before = {
        let fake = Fake::booted();
        fake.hidden_root();
        left(&fake)
    };
    let made: Vec<_> = left(&sound)
        .into_iter()
        .filter(|(path, _)| path.starts_with("run") || path.starts_with("dev"))
        .filter(|(path, _)| !before.contains_key(path))
        .collect();
    assert!(made.len() > 20, "only {} files made", made.len());
    let on = went_on(&made, |(path, what)| {
        let (fake, why) = whole(|fake| {
            let path = at(fake, "/").join(path);
            if what == "a directory" {
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, "taken").unwrap();
            } else {
                std::fs::create_dir_all(path.join("taken")).unwrap();
            }
        });
        let fault = format!("{} is taken", path.display());
        protected(&sound, &fake, why, &fault, &[]).then_some(fault)
    });
    assert!(on.is_empty(), "the run went on, protected, after:\n{}", on.join("\n"));
}
