// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The holders of the volume, over a made-up `/proc`, and over this system's
//! own with a real child.

use super::*;
use crate::pre_entry::Fd;
use std::os::unix::fs::symlink;

const VOLUME: DevNum = DevNum { major: 253, minor: 3 };
const TABLE: &str = "20 1 8:2 / / rw - ext4 /dev/sda2 rw\n\
                     22 20 253:3 / /mnt/data rw - ext4 /dev/mapper/data rw\n\
                     23 20 0:50 / /net rw - nfs4 server:/ rw\n";

/// A process `pid` in `proc`, in the mount namespace `namespace`, whose links
/// are at `/` but for `links`, with a file open on each mount of `open`.
fn process(
    proc: &Path,
    (pid, name, namespace): (u32, &str, u32),
    links: &[(&str, &str)],
    open: &[i32],
) -> Process {
    let dir = proc.join(pid.to_string());
    let task = dir.join("task").join(pid.to_string());
    std::fs::create_dir_all(&task).unwrap();
    std::fs::create_dir_all(dir.join("ns")).unwrap();
    std::fs::write(dir.join("mountinfo"), TABLE).unwrap();
    symlink(format!("mnt:[{namespace}]"), dir.join("ns/mnt")).unwrap();
    let to = |link: &str| links.iter().find(|(name, _)| *name == link).map_or("/", |(_, to)| *to);
    symlink(to("exe"), dir.join("exe")).unwrap();
    symlink(to("root"), dir.join("root")).unwrap();
    symlink(to("root"), task.join("root")).unwrap();
    symlink(to("cwd"), task.join("cwd")).unwrap();
    let fds = open.iter().map(|id| Fd { mnt_id: Some(*id), ..Fd::default() }).collect();
    Process { pid, name: name.into(), fds, ..Process::default() }
}

#[test]
fn each_way_to_hold_the_volume_is_named_with_its_program() {
    let dir = tempfile::tempdir().unwrap();
    let make = |who, links: &[(&str, &str)], open: &[i32]| process(dir.path(), who, links, open);
    let processes = [
        make((30, "less", 1), &[], &[20, 22]),
        make((10, "bash", 1), &[("cwd", "/mnt/data/new (deleted)")], &[]),
        make((20, "chrooted", 1), &[("root", "/mnt/data")], &[]),
        make((25, "tool", 1), &[("exe", "/mnt/data/tool")], &[]),
        make((40, "other", 1), &[("cwd", "/mnt/database"), ("exe", "/usr/bin/x")], &[20, 9]),
        make((50, "remote", 1), &[("cwd", "/net/gone (deleted)")], &[23]),
        // Its namespace has no process at its root: only its files tell.
        make((60, "boxed", 2), &[("root", "/mnt/data")], &[22]),
    ];
    let found = holders(dir.path(), &processes, VOLUME);
    let expected = [
        (10, "bash", STANDS),
        (20, "chrooted", STANDS),
        (25, "tool", RUNS),
        (30, "less", OPEN),
        (60, "boxed", OPEN),
    ];
    assert_eq!(found, expected.map(|(pid, name, what)| (pid, name.to_owned(), what)));
    let other = DevNum { major: 253, minor: 4 };
    assert!(check(dir.path(), &processes, other).is_none(), "another device holds nothing");
}

/// A lookup through a link of `/proc` can wait for a dead NFS server.
#[test]
fn no_link_of_proc_is_followed() {
    let source = include_str!("holders.rs");
    for call in ["statx", "stat(", "metadata", "canonicalize", "exists(", "File::open", "openat"] {
        assert!(!source.contains(call), "{call}");
    }
}

#[test]
fn a_mapped_library_of_the_volume_counts() {
    let text =
        "55d0-55d1 r--p 00000000 fd:03 42 /mnt/lib.so\n7ffc-7ffd rw-p 00000000 00:00 0 [stack]\n";
    assert!(maps(text, DevNum { major: 253, minor: 3 }));
    assert!(!maps(text, DevNum { major: 253, minor: 4 }));
    assert!(!maps("", DevNum { major: 0, minor: 0 }));
}

#[test]
fn a_real_child_that_stands_on_the_device_is_found() {
    let dir = tempfile::tempdir().unwrap();
    let at = std::fs::canonicalize(dir.path()).unwrap();
    let table = mountinfo::read_mountinfo().unwrap();
    let mount = at.ancestors().find_map(|at| mountinfo::top_mount_at(&table, at)).unwrap();
    let dev = DevNum::parse(&mount.dev).unwrap();
    let mut child = std::process::Command::new("sleep").arg("60").current_dir(&at).spawn().unwrap();
    let process = Process { pid: child.id(), name: "sleep".into(), ..Process::default() };
    let found = holders(Path::new("/proc"), &[process], dev);
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(found, [(child.id(), "sleep".to_owned(), STANDS)]);
}

#[test]
fn the_refusal_names_the_programs_and_the_way_out() {
    assert!(judge(&[]).is_none());
    let one = judge(&[(10, "ba\u{1b}sh".to_owned(), STANDS)]).unwrap();
    assert_eq!(one.id, "volume-busy");
    assert!(one.text.contains("(process 10) stands in a folder of the volume"), "{one}");
    assert!(one.text.contains("`cd /`") && !one.text.contains('\u{1b}'), "{one}");
    let many: Vec<_> = (1..=7).map(|pid| (pid, "sh".to_owned(), OPEN)).collect();
    let many = judge(&many).unwrap();
    assert!(many.text.contains("(process 5)") && many.text.contains(", 2 more;"), "{many}");
    assert!(!many.text.contains("(process 6)"), "{many}");
}
